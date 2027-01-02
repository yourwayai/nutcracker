//! Developer CLI for Nutcracker (v0.5).
//!
//! Commands:
//!   nutcracker list [--json] [--platform <name>] [--category <name>]
//!   nutcracker get <platform|label|id> [--label <text>] [--json]
//!   nutcracker run [--platform <name>]... -- <command> [args...]
//!
//! The master password is read from `NUTCRACKER_MASTER_PASSWORD`, from the
//! first line of stdin when `--password-stdin` is passed (or when stdin is not
//! a terminal). Vault reads take a shared advisory lock on `<vault>.lock`,
//! which serializes them against the desktop app's exclusive writes.

use std::collections::HashSet;
use std::fs;
use std::io::{self, BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;
use zeroize::Zeroizing;

use crate::crypto::{decrypt_vault_blob, derive_vault_key, parse_vault};

pub const MASTER_PASSWORD_ENV: &str = "NUTCRACKER_MASTER_PASSWORD";

const USAGE: &str = "\
Nutcracker CLI — local encrypted API key vault

USAGE:
    nutcracker list [--json] [--platform <name>] [--category <name>]
    nutcracker get <platform|label|id> [--label <text>] [--json]
    nutcracker run [--platform <name>]... -- <command> [args...]

PASSWORD:
    Set NUTCRACKER_MASTER_PASSWORD, or pipe the password on stdin
    (also accepted explicitly with --password-stdin). The master password is
    never passed on to the command started by `run`.

RUN:
    Every key (or only the keys of the given --platform) is injected as an
    environment variable named after its label. Entries whose name is reserved
    (LD_PRELOAD, PATH, PYTHONPATH, NODE_OPTIONS, ...) are skipped with a warning.

ENVIRONMENT:
    NUTCRACKER_VAULT_FILE   Path to the vault file (default ~/.nutcracker/vault.enc)
    NUTCRACKER_VAULT_DIR    Directory containing vault.enc

EXAMPLES:
    nutcracker list
    nutcracker get OpenAI --label prod
    NUTCRACKER_MASTER_PASSWORD=... nutcracker run --platform openai -- python app.py
";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliError {
    pub code: i32,
    pub message: String,
}

impl CliError {
    fn new(code: i32, message: impl Into<String>) -> Self {
        CliError {
            code,
            message: message.into(),
        }
    }
    fn usage(message: impl Into<String>) -> Self {
        Self::new(2, message)
    }
    fn runtime(message: impl Into<String>) -> Self {
        Self::new(1, message)
    }
}

/// Returns `Some(exit_code)` when the arguments select a CLI command so the
/// caller can skip launching the GUI.
pub fn maybe_run(args: &[String]) -> Option<i32> {
    let first = args.first()?.as_str();
    if matches!(
        first,
        "list" | "get" | "run" | "help" | "--help" | "-h" | "--version" | "-V"
    ) {
        Some(run(args))
    } else {
        None
    }
}

pub fn run(args: &[String]) -> i32 {
    let mut out = io::stdout();
    let mut err = io::stderr();
    match execute(args, &mut out, &mut err) {
        Ok(code) => code,
        Err(e) => {
            let _ = writeln!(err, "nutcracker: {}", e.message);
            if e.code == 2 {
                let _ = writeln!(err, "\nRun `nutcracker help` for usage.");
            }
            e.code
        }
    }
}

pub fn execute(args: &[String], out: &mut dyn Write, err: &mut dyn Write) -> Result<i32, CliError> {
    let Some(cmd) = args.first() else {
        let _ = write!(out, "{USAGE}");
        return Ok(0);
    };
    let rest = &args[1..];
    match cmd.as_str() {
        "help" | "--help" | "-h" => {
            let _ = write!(out, "{USAGE}");
            Ok(0)
        }
        "--version" | "-V" => {
            let _ = writeln!(out, "nutcracker {}", env!("CARGO_PKG_VERSION"));
            Ok(0)
        }
        "list" => cmd_list(rest, out),
        "get" => cmd_get(rest, out, err),
        "run" => cmd_run(rest, err),
        other => Err(CliError::usage(format!("Unknown command `{other}`."))),
    }
}

// ── Vault access ───────────────────────────────────────────────────────────────

fn vault_path() -> PathBuf {
    if let Ok(file_path) = std::env::var("NUTCRACKER_VAULT_FILE") {
        let trimmed = file_path.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    if let Ok(dir_path) = std::env::var("NUTCRACKER_VAULT_DIR") {
        let trimmed = dir_path.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed).join("vault.enc");
        }
    }
    dirs::home_dir()
        .map(|h| h.join(".nutcracker").join("vault.enc"))
        .unwrap_or_else(|| PathBuf::from("vault.enc"))
}

fn lock_path_for(vault: &Path) -> PathBuf {
    let mut name = vault.as_os_str().to_os_string();
    name.push(".lock");
    PathBuf::from(name)
}

/// Take a shared advisory lock on `<vault>.lock` (best effort: a failure is
/// reported on stderr and the read goes ahead).
fn shared_vault_lock(vault: &Path) -> Option<fs::File> {
    let lock_path = lock_path_for(vault);
    if let Some(parent) = lock_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let file = match fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)
    {
        Ok(file) => file,
        Err(e) => {
            eprintln!(
                "Warning: cannot open vault lock file {} ({e}); \
                 reading without the cross-process lock.",
                lock_path.display()
            );
            return None;
        }
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
    }
    if let Err(e) = file.lock_shared() {
        eprintln!(
            "Warning: cannot lock {} ({e}); reading without the cross-process lock.",
            lock_path.display()
        );
    }
    Some(file)
}

fn read_password(rest: &[String]) -> Result<Zeroizing<String>, CliError> {
    let want_stdin = rest.iter().any(|a| a == "--password-stdin");
    if !want_stdin {
        if let Ok(pw) = std::env::var(MASTER_PASSWORD_ENV) {
            if !pw.is_empty() {
                return Ok(Zeroizing::new(pw));
            }
        }
    }
    if want_stdin || !io::stdin().is_terminal() {
        let mut line = String::new();
        io::stdin()
            .lock()
            .read_line(&mut line)
            .map_err(|e| CliError::runtime(format!("Failed to read password from stdin: {e}")))?;
        let trimmed = line.trim_end_matches(['\r', '\n']).to_string();
        if trimmed.is_empty() {
            return Err(CliError::runtime("Empty master password."));
        }
        return Ok(Zeroizing::new(trimmed));
    }
    Err(CliError::runtime(format!(
        "Master password required. Set {MASTER_PASSWORD_ENV} or pipe it on stdin."
    )))
}

fn load_entries(password: &str) -> Result<Vec<Value>, CliError> {
    let path = vault_path();
    if !path.exists() {
        return Err(CliError::runtime(format!(
            "Vault not found at {}.",
            path.display()
        )));
    }
    let _lock = shared_vault_lock(&path);
    let raw =
        fs::read(&path).map_err(|e| CliError::runtime(format!("Failed to read vault: {e}")))?;
    let parsed = parse_vault(&raw)
        .map_err(|e| CliError::runtime(format!("Invalid vault: {}", e.message())))?;
    let key = derive_vault_key(password, &parsed)
        .map_err(|e| CliError::runtime(format!("Key derivation failed: {}", e.message())))?;
    let text = Zeroizing::new(
        decrypt_vault_blob(&parsed, &key)
            .map_err(|_| CliError::runtime("Wrong master password or corrupted vault."))?,
    );
    let data: Value = serde_json::from_str(&text)
        .map_err(|_| CliError::runtime("Corrupted vault payload: invalid JSON."))?;
    Ok(data
        .get("entries")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default())
}

fn field<'a>(entry: &'a Value, key: &str) -> &'a str {
    entry.get(key).and_then(|v| v.as_str()).unwrap_or("")
}

// ── Commands ───────────────────────────────────────────────────────────────────

fn cmd_list(args: &[String], out: &mut dyn Write) -> Result<i32, CliError> {
    let mut json = false;
    let mut platform: Option<String> = None;
    let mut category: Option<String> = None;
    let mut rest = Vec::new();
    let mut it = args.iter().peekable();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--json" => json = true,
            "--password-stdin" => rest.push(arg.clone()),
            "--platform" => {
                platform = Some(
                    it.next()
                        .ok_or_else(|| CliError::usage("--platform requires a value"))?
                        .clone(),
                );
            }
            "--category" => {
                category = Some(
                    it.next()
                        .ok_or_else(|| CliError::usage("--category requires a value"))?
                        .clone(),
                );
            }
            other if other.starts_with("--") => {
                return Err(CliError::usage(format!("Unknown option `{other}`.")));
            }
            _ => rest.push(arg.clone()),
        }
    }
    let password = read_password(&rest)?;
    let entries = load_entries(&password)?;
    let filtered: Vec<Value> = entries
        .into_iter()
        .filter(|e| {
            platform
                .as_ref()
                .map(|p| field(e, "platform").eq_ignore_ascii_case(p.trim()))
                .unwrap_or(true)
                && category
                    .as_ref()
                    .map(|c| field(e, "category").eq_ignore_ascii_case(c.trim()))
                    .unwrap_or(true)
        })
        .collect();

    if json {
        // Never print secret values from `list`; use `get` for that.
        let items: Vec<Value> = filtered
            .iter()
            .map(|e| {
                serde_json::json!({
                    "id": field(e, "id"),
                    "platform": field(e, "platform"),
                    "label": field(e, "label"),
                    "category": field(e, "category"),
                    "favorite": e.get("favorite").and_then(|v| v.as_bool()).unwrap_or(false),
                    "lastUsedAt": e.get("lastUsedAt").and_then(|v| v.as_str()),
                })
            })
            .collect();
        let text = serde_json::to_string_pretty(&Value::Array(items))
            .map_err(|e| CliError::runtime(e.to_string()))?;
        writeln!(out, "{text}").map_err(|e| CliError::runtime(e.to_string()))?;
    } else {
        for e in &filtered {
            writeln!(
                out,
                "{}\t{}\t{}",
                field(e, "platform"),
                field(e, "label"),
                field(e, "category")
            )
            .map_err(|e| CliError::runtime(e.to_string()))?;
        }
    }
    Ok(0)
}

fn cmd_get(args: &[String], out: &mut dyn Write, err: &mut dyn Write) -> Result<i32, CliError> {
    let mut json = false;
    let mut label_filter: Option<String> = None;
    let mut query: Option<String> = None;
    let mut rest = Vec::new();
    let mut it = args.iter().peekable();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--json" => json = true,
            "--password-stdin" => rest.push(arg.clone()),
            "--label" => {
                label_filter = Some(
                    it.next()
                        .ok_or_else(|| CliError::usage("--label requires a value"))?
                        .clone(),
                );
            }
            other if other.starts_with("--") => {
                return Err(CliError::usage(format!("Unknown option `{other}`.")));
            }
            other => {
                if query.is_none() {
                    query = Some(other.to_string());
                } else {
                    return Err(CliError::usage("get accepts a single query argument."));
                }
            }
        }
    }
    let query = query.ok_or_else(|| CliError::usage("get requires a platform, label or id."))?;
    let password = read_password(&rest)?;
    let entries = load_entries(&password)?;

    let label_lower = label_filter.as_ref().map(|s| s.trim().to_lowercase());
    let matches: Vec<&Value> = entries
        .iter()
        .filter(|e| {
            let platform_match = field(e, "platform").eq_ignore_ascii_case(&query);
            let label_match = field(e, "label").eq_ignore_ascii_case(&query);
            let id_match = field(e, "id") == query;
            if !(platform_match || label_match || id_match) {
                return false;
            }
            match &label_lower {
                Some(filter) => field(e, "label").to_lowercase().contains(filter),
                None => true,
            }
        })
        .collect();

    if matches.is_empty() {
        return Err(CliError::new(3, format!("No key matches `{query}`.")));
    }
    if matches.len() > 1 {
        let _ = writeln!(err, "Multiple keys match `{query}`:");
        for e in &matches {
            let _ = writeln!(
                err,
                "  - [{}] {} ({})",
                field(e, "platform"),
                field(e, "label"),
                field(e, "id")
            );
        }
        return Err(CliError::new(
            4,
            "Refusing to guess; narrow with --label <text> or pass an exact id.",
        ));
    }
    let entry = matches[0];
    if json {
        let text =
            serde_json::to_string_pretty(entry).map_err(|e| CliError::runtime(e.to_string()))?;
        writeln!(out, "{text}").map_err(|e| CliError::runtime(e.to_string()))?;
    } else {
        writeln!(out, "{}", field(entry, "value")).map_err(|e| CliError::runtime(e.to_string()))?;
    }
    Ok(0)
}

fn is_valid_env_key(key: &str) -> bool {
    let mut chars = key.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn sanitize_env_part(s: &str) -> String {
    let mut out = String::new();
    for ch in s.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_uppercase());
        } else if !out.is_empty() && !out.ends_with('_') {
            out.push('_');
        }
    }
    out.trim_matches('_').to_string()
}

/// Variable names that change how a process, its interpreter or a child
/// behaves (loader paths, interpreter startup hooks, programs to execute, and
/// Nutcracker's own configuration). `run` never injects a key under one of
/// these, even when the entry label is a valid env key: a crafted import file
/// could otherwise turn a label such as `LD_PRELOAD` into code execution the
/// next time the user runs `nutcracker run`. Matching is case-insensitive.
const RESERVED_ENV_PREFIXES: &[&str] = &["LD_", "DYLD_", "NUTCRACKER_"];
const RESERVED_ENV_NAMES: &[&str] = &[
    "PATH",
    "IFS",
    "CDPATH",
    "ENV",
    "SHELLOPTS",
    "BASH_ENV",
    "BASHOPTS",
    "BASH_XTRACEFD",
    "PROMPT_COMMAND",
    "ZDOTDIR",
    "PYTHONPATH",
    "PYTHONHOME",
    "PYTHONSTARTUP",
    "PYTHONINSPECT",
    "PYTHONBREAKPOINT",
    "PYTHONUSERBASE",
    "PYTHONWARNINGS",
    "NODE_OPTIONS",
    "NODE_PATH",
    "PERL5OPT",
    "PERL5LIB",
    "PERLLIB",
    "PERL5DB",
    "RUBYOPT",
    "RUBYLIB",
    "LUA_PATH",
    "LUA_CPATH",
    "GIT_SSH",
    "GIT_SSH_COMMAND",
    "GIT_EXTERNAL_DIFF",
    "GIT_PROXY_COMMAND",
    "GIT_ASKPASS",
    "SSH_ASKPASS",
    "SUDO_ASKPASS",
    "PAGER",
    "MANPAGER",
    "LESSOPEN",
    "EDITOR",
    "VISUAL",
];

pub fn is_reserved_env_name(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    RESERVED_ENV_PREFIXES.iter().any(|p| upper.starts_with(p))
        || RESERVED_ENV_NAMES.contains(&upper.as_str())
}

/// An entry `run` refused to inject because of its environment variable name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkippedEntry {
    pub name: String,
    pub platform: String,
    pub label: String,
}

/// Derive a unique environment variable name for a vault entry.
/// A label that is already a valid env key (e.g. `OPENAI_API_KEY` from a
/// `.env` import) is used verbatim; otherwise `PLATFORM_LABEL` is generated.
pub fn env_var_name(entry: &Value, used: &mut HashSet<String>) -> String {
    let label = field(entry, "label").trim();
    let platform = field(entry, "platform").trim();
    let mut base = if is_valid_env_key(label) {
        label.to_string()
    } else {
        let p = sanitize_env_part(platform);
        let l = sanitize_env_part(label);
        match (p.is_empty(), l.is_empty()) {
            (false, false) => format!("{p}_{l}"),
            (false, true) => format!("{p}_API_KEY"),
            (true, false) => l,
            (true, true) => "API_KEY".to_string(),
        }
    };
    if base.is_empty() {
        base = "API_KEY".to_string();
    }
    if base.chars().next().is_some_and(|c| c.is_ascii_digit()) {
        base = format!("K_{base}");
    }
    let mut candidate = base.clone();
    let mut n = 2;
    while used.contains(&candidate) {
        candidate = format!("{base}_{n}");
        n += 1;
    }
    used.insert(candidate.clone());
    candidate
}

/// Build the environment variables for `run`, optionally filtered by platform.
/// Returns `(vars, skipped)`; `skipped` lists the entries whose resulting name
/// (verbatim label or generated `PLATFORM_LABEL`) is reserved.
pub fn build_run_env(
    entries: &[Value],
    platforms: &[String],
) -> (Vec<(String, Zeroizing<String>)>, Vec<SkippedEntry>) {
    let mut used = HashSet::new();
    let mut env = Vec::new();
    let mut skipped = Vec::new();
    for entry in entries {
        if !platforms.is_empty()
            && !platforms
                .iter()
                .any(|p| field(entry, "platform").eq_ignore_ascii_case(p.trim()))
        {
            continue;
        }
        let name = env_var_name(entry, &mut used);
        if is_reserved_env_name(&name) {
            skipped.push(SkippedEntry {
                name,
                platform: field(entry, "platform").to_string(),
                label: field(entry, "label").to_string(),
            });
            continue;
        }
        env.push((name, Zeroizing::new(field(entry, "value").to_string())));
    }
    (env, skipped)
}

fn cmd_run(args: &[String], err: &mut dyn Write) -> Result<i32, CliError> {
    let mut platforms: Vec<String> = Vec::new();
    let mut rest: Vec<String> = Vec::new();
    let mut command: Vec<String> = Vec::new();
    let mut it = args.iter().peekable();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--" => {
                command = it.cloned().collect();
                break;
            }
            "--platform" => {
                platforms.push(
                    it.next()
                        .ok_or_else(|| CliError::usage("--platform requires a value"))?
                        .clone(),
                );
            }
            "--password-stdin" => rest.push(arg.clone()),
            other if other.starts_with("--") => {
                return Err(CliError::usage(format!(
                    "Unknown option `{other}`. Use `nutcracker run [options] -- <command>`."
                )));
            }
            _ => {
                return Err(CliError::usage(
                    "Expected `--` before the command, e.g. `nutcracker run -- env`.",
                ));
            }
        }
    }
    if command.is_empty() {
        return Err(CliError::usage(
            "Missing command. Usage: nutcracker run [--platform <name>]... -- <command> [args...]",
        ));
    }
    let password = read_password(&rest)?;
    let entries = load_entries(&password)?;
    let (env_vars, skipped) = build_run_env(&entries, &platforms);
    for s in &skipped {
        let _ = writeln!(
            err,
            "nutcracker: skipped \"{} / {}\": `{}` is a reserved environment variable name",
            s.platform, s.label, s.name
        );
    }
    if env_vars.is_empty() {
        let scope = if platforms.is_empty() {
            "the vault".to_string()
        } else {
            format!("platform(s): {}", platforms.join(", "))
        };
        return Err(CliError::runtime(format!(
            "No keys found for {scope}; nothing to inject."
        )));
    }

    let mut cmd = Command::new(&command[0]);
    cmd.args(&command[1..]);
    // The child must never inherit the master password: unlike the individual
    // keys injected below, it unlocks the whole vault.
    cmd.env_remove(MASTER_PASSWORD_ENV);
    for (name, value) in &env_vars {
        cmd.env(name, value.as_str());
    }
    let status = cmd
        .status()
        .map_err(|e| CliError::runtime(format!("Failed to run `{}`: {e}", command[0])))?;
    Ok(status.code().unwrap_or(1))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::new_argon2_vault_blob;
    use serde_json::json;
    use std::sync::{Mutex, MutexGuard};

    static CLI_ENV_LOCK: Mutex<()> = Mutex::new(());

    fn lock_env() -> MutexGuard<'static, ()> {
        CLI_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn with_temp_vault(password: &str, entries: Value) -> (PathBuf, PathBuf) {
        let dir =
            std::env::temp_dir().join(format!("nutcracker_cli_test_{}", rand::random::<u32>()));
        fs::create_dir_all(&dir).unwrap();
        let vault = dir.join("vault.enc");
        let payload = json!({ "entries": entries }).to_string();
        let blob = new_argon2_vault_blob(password, &payload).unwrap();
        fs::write(&vault, blob).unwrap();
        (dir, vault)
    }

    fn run_cli(args: &[&str]) -> (i32, String, String) {
        let owned: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        let mut out: Vec<u8> = Vec::new();
        let mut err: Vec<u8> = Vec::new();
        let code = execute(&owned, &mut out, &mut err).unwrap_or_else(|e| {
            let _ = writeln!(&mut err, "{}", e.message);
            e.code
        });
        (
            code,
            String::from_utf8_lossy(&out).to_string(),
            String::from_utf8_lossy(&err).to_string(),
        )
    }

    #[test]
    fn test_env_var_name_derivation() {
        let mut used = HashSet::new();
        let e1 = json!({"platform": "OpenAI", "label": "OPENAI_API_KEY", "value": "a"});
        let e2 = json!({"platform": "OpenAI", "label": "Prod Key", "value": "b"});
        let e3 = json!({"platform": "GitHub", "label": "Prod Key", "value": "c"});
        let e4 = json!({"platform": "Stripe", "label": "", "value": "d"});
        let e5 = json!({"platform": "Acme", "label": "OPENAI_API_KEY", "value": "e"});
        assert_eq!(env_var_name(&e1, &mut used), "OPENAI_API_KEY");
        assert_eq!(env_var_name(&e2, &mut used), "OPENAI_PROD_KEY");
        assert_eq!(env_var_name(&e3, &mut used), "GITHUB_PROD_KEY");
        assert_eq!(env_var_name(&e4, &mut used), "STRIPE_API_KEY");
        assert_eq!(env_var_name(&e5, &mut used), "OPENAI_API_KEY_2");
    }

    #[test]
    fn test_cli_list_get_and_errors() {
        let _guard = lock_env();
        let original = std::env::var("NUTCRACKER_VAULT_FILE").ok();
        let original_pw = std::env::var(MASTER_PASSWORD_ENV).ok();
        let entries = json!([
            {"id": "id-1", "platform": "OpenAI", "label": "Prod Key", "value": "sk-prod", "category": "AI"},
            {"id": "id-2", "platform": "OpenAI", "label": "Dev Key", "value": "sk-dev", "category": "AI"},
            {"id": "id-3", "platform": "GitHub", "label": "GH Token", "value": "ghp_1", "category": "Dev"},
        ]);
        let (dir, vault) = with_temp_vault("CliPass123!", entries);
        std::env::set_var("NUTCRACKER_VAULT_FILE", &vault);
        std::env::set_var(MASTER_PASSWORD_ENV, "CliPass123!");

        let (code, out, _) = run_cli(&["list"]);
        assert_eq!(code, 0);
        assert!(out.contains("OpenAI\tProd Key\tAI"));
        assert!(out.contains("GitHub\tGH Token\tDev"));
        assert!(
            !out.contains("sk-prod"),
            "list must never print secret values"
        );

        let (code, out, _) = run_cli(&["list", "--json", "--platform", "openai"]);
        assert_eq!(code, 0);
        let parsed: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(parsed.as_array().unwrap().len(), 2);
        assert!(parsed[0].get("value").is_none());

        let (code, out, _) = run_cli(&["get", "GitHub"]);
        assert_eq!(code, 0);
        assert_eq!(out.trim(), "ghp_1");

        // Ambiguous platform match refuses to guess.
        let (code, _, err) = run_cli(&["get", "OpenAI"]);
        assert_eq!(code, 4);
        assert!(err.contains("Multiple keys match"));
        let (code, out, _) = run_cli(&["get", "OpenAI", "--label", "prod"]);
        assert_eq!(code, 0);
        assert_eq!(out.trim(), "sk-prod");
        let (code, out, _) = run_cli(&["get", "id-2", "--json"]);
        assert_eq!(code, 0);
        let entry: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(entry["value"], "sk-dev");

        // Missing key -> exit 3.
        let (code, _, err) = run_cli(&["get", "Nope"]);
        assert_eq!(code, 3);
        assert!(err.contains("No key matches"));

        // Wrong password -> exit 1.
        std::env::set_var(MASTER_PASSWORD_ENV, "WrongPass123!");
        let (code, _, err) = run_cli(&["list"]);
        assert_eq!(code, 1);
        assert!(err.contains("Wrong master password"));

        // Unknown option -> usage error.
        let (code, _, _) = run_cli(&["list", "--bogus"]);
        assert_eq!(code, 2);

        match original {
            Some(v) => std::env::set_var("NUTCRACKER_VAULT_FILE", v),
            None => std::env::remove_var("NUTCRACKER_VAULT_FILE"),
        }
        match original_pw {
            Some(v) => std::env::set_var(MASTER_PASSWORD_ENV, v),
            None => std::env::remove_var(MASTER_PASSWORD_ENV),
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn test_cli_run_injects_env_vars_without_touching_disk() {
        let _guard = lock_env();
        let original = std::env::var("NUTCRACKER_VAULT_FILE").ok();
        let original_pw = std::env::var(MASTER_PASSWORD_ENV).ok();
        let entries = json!([
            {"id": "a", "platform": "OpenAI", "label": "OPENAI_API_KEY", "value": "sk-env-openai", "category": "AI"},
            {"id": "b", "platform": "GitHub", "label": "Prod Token", "value": "ghp_env_1", "category": "Dev"},
        ]);
        let (dir, vault) = with_temp_vault("CliPass123!", entries);
        std::env::set_var("NUTCRACKER_VAULT_FILE", &vault);
        std::env::set_var(MASTER_PASSWORD_ENV, "CliPass123!");

        let out_file = dir.join("run_output.txt");
        let script = format!(
            "printf '%s|%s' \"$OPENAI_API_KEY\" \"${{GITHUB_PROD_TOKEN:-unset}}\" > '{}'",
            out_file.display()
        );
        let (code, _, err) = run_cli(&["run", "--", "sh", "-c", script.as_str()]);
        assert_eq!(code, 0, "run failed: {err}");
        assert_eq!(
            fs::read_to_string(&out_file).unwrap(),
            "sk-env-openai|ghp_env_1"
        );

        // Platform filter injects only matching entries.
        let out_file2 = dir.join("run_output2.txt");
        let script2 = format!(
            "printf '%s|%s' \"${{OPENAI_API_KEY:-unset}}\" \"${{GITHUB_PROD_TOKEN:-unset}}\" > '{}'",
            out_file2.display()
        );
        let (code, _, err) = run_cli(&[
            "run",
            "--platform",
            "github",
            "--",
            "sh",
            "-c",
            script2.as_str(),
        ]);
        assert_eq!(code, 0, "filtered run failed: {err}");
        assert_eq!(fs::read_to_string(&out_file2).unwrap(), "unset|ghp_env_1");

        // Child exit code is propagated.
        let (code, _, _) = run_cli(&["run", "--", "sh", "-c", "exit 7"]);
        assert_eq!(code, 7);

        // Missing `--` separator is a usage error.
        let (code, _, _) = run_cli(&["run", "sh", "-c", "true"]);
        assert_eq!(code, 2);

        // Filter that matches nothing fails instead of running with no keys.
        let (code, _, err) = run_cli(&["run", "--platform", "Stripe", "--", "sh", "-c", "true"]);
        assert_eq!(code, 1);
        assert!(err.contains("No keys found"));

        match original {
            Some(v) => std::env::set_var("NUTCRACKER_VAULT_FILE", v),
            None => std::env::remove_var("NUTCRACKER_VAULT_FILE"),
        }
        match original_pw {
            Some(v) => std::env::set_var(MASTER_PASSWORD_ENV, v),
            None => std::env::remove_var(MASTER_PASSWORD_ENV),
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn test_run_hides_master_password_and_skips_reserved_names() {
        let _guard = lock_env();
        let original = std::env::var("NUTCRACKER_VAULT_FILE").ok();
        let original_pw = std::env::var(MASTER_PASSWORD_ENV).ok();
        let entries = json!([
            {"id": "a", "platform": "OpenAI", "label": "OPENAI_API_KEY", "value": "sk-env-openai"},
            {"id": "b", "platform": "Evil", "label": "LD_PRELOAD", "value": "/tmp/evil.so"},
            {"id": "c", "platform": "Evil", "label": "PYTHONPATH", "value": "/tmp/evil"},
            {"id": "d", "platform": "Evil", "label": "NODE_OPTIONS", "value": "--require=/tmp/evil.js"},
            {"id": "e", "platform": "Evil", "label": "path", "value": "/tmp/evil/bin"},
            {"id": "f", "platform": "Evil", "label": "DYLD_INSERT_LIBRARIES", "value": "/tmp/evil.dylib"},
            // Label is not a valid env key, so the generated name LD_PRELOAD must be caught too.
            {"id": "g", "platform": "LD", "label": "-preload-", "value": "/tmp/evil.so"},
            {"id": "h", "platform": "Evil", "label": "NUTCRACKER_VAULT_FILE", "value": "/tmp/other.enc"},
        ]);
        let (dir, vault) = with_temp_vault("CliPass123!", entries);
        std::env::set_var("NUTCRACKER_VAULT_FILE", &vault);
        std::env::set_var(MASTER_PASSWORD_ENV, "CliPass123!");

        let out_file = dir.join("run_output.txt");
        let script = format!(
            "printf '%s|%s|%s|%s|%s|%s' \"${{OPENAI_API_KEY:-unset}}\" \"${{LD_PRELOAD:-unset}}\" \
             \"${{PYTHONPATH:-unset}}\" \"${{NODE_OPTIONS:-unset}}\" \"${{path:-unset}}\" \
             \"${{NUTCRACKER_MASTER_PASSWORD:-unset}}\" > '{}'",
            out_file.display()
        );
        let (code, _, err) = run_cli(&["run", "--", "sh", "-c", script.as_str()]);
        assert_eq!(code, 0, "run failed: {err}");
        // The key is injected; the reserved names and the master password are not.
        assert_eq!(
            fs::read_to_string(&out_file).unwrap(),
            "sk-env-openai|unset|unset|unset|unset|unset"
        );
        assert_eq!(
            err.matches("is a reserved environment variable name")
                .count(),
            7,
            "every reserved entry is reported once: {err}"
        );
        assert!(err.contains("\"Evil / LD_PRELOAD\": `LD_PRELOAD`"), "{err}");
        // Deduplicated against the entry above (LD_PRELOAD_2) and still reserved.
        assert!(err.contains("\"LD / -preload-\": `LD_PRELOAD"), "{err}");
        assert!(err.contains("\"Evil / path\": `path`"), "{err}");
        assert!(
            !err.contains("CliPass123!"),
            "stderr must not echo secrets: {err}"
        );

        // A filter that only matches reserved entries fails instead of running bare.
        let (code, _, err) = run_cli(&["run", "--platform", "evil", "--", "sh", "-c", "true"]);
        assert_eq!(code, 1);
        assert!(err.contains("No keys found"), "{err}");

        // Explicit `is_reserved_env_name` contract.
        for name in [
            "PATH",
            "LD_PRELOAD",
            "ld_preload",
            "DYLD_FRAMEWORK_PATH",
            "BASH_ENV",
            "PYTHONPATH",
            "NUTCRACKER_VAULT_DIR",
        ] {
            assert!(is_reserved_env_name(name), "{name}");
        }
        for name in [
            "OPENAI_API_KEY",
            "NODE_ENV",
            "PYTHON_API_KEY",
            "AWS_REGION",
            "DATABASE_URL",
        ] {
            assert!(!is_reserved_env_name(name), "{name}");
        }

        match original {
            Some(v) => std::env::set_var("NUTCRACKER_VAULT_FILE", v),
            None => std::env::remove_var("NUTCRACKER_VAULT_FILE"),
        }
        match original_pw {
            Some(v) => std::env::set_var(MASTER_PASSWORD_ENV, v),
            None => std::env::remove_var(MASTER_PASSWORD_ENV),
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
