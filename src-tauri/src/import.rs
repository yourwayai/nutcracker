use std::collections::HashSet;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use serde_json::{json, Map, Value};
use zeroize::Zeroizing;

use crate::crypto::{decrypt, derive_key, VaultError, NONCE_BYTES, PBKDF2_ITERS, SALT_BYTES};

pub const EXPORT_FORMAT: &str = "nutcracker-encrypted-export";
pub const EXPORT_VERSION: u64 = 1;

/// Kept in sync with PLATFORM_PREFIXES in src/server.py.
const PLATFORM_PREFIXES: &[(&str, &str, &str)] = &[
    ("OPENAI", "OpenAI", "AI"),
    ("CHATGPT", "OpenAI", "AI"),
    ("ANTHROPIC", "Anthropic", "AI"),
    ("CLAUDE", "Anthropic", "AI"),
    ("GOOGLE", "Google", "AI"),
    ("GEMINI", "Google", "AI"),
    ("GROQ", "Groq", "AI"),
    ("MISTRAL", "Mistral", "AI"),
    ("COHERE", "Cohere", "AI"),
    ("OPENROUTER", "OpenRouter", "AI"),
    ("HUGGINGFACE", "Hugging Face", "AI"),
    ("HF", "Hugging Face", "AI"),
    ("DEEPSEEK", "DeepSeek", "AI"),
    ("XAI", "xAI", "AI"),
    ("GROK", "xAI", "AI"),
    ("PERPLEXITY", "Perplexity", "AI"),
    ("AWS", "AWS", "Cloud"),
    ("AMAZON", "AWS", "Cloud"),
    ("AZURE", "Azure", "Cloud"),
    ("CLOUDFLARE", "Cloudflare", "Cloud"),
    ("DIGITALOCEAN", "DigitalOcean", "Cloud"),
    ("GITHUB", "GitHub", "Dev"),
    ("GH", "GitHub", "Dev"),
    ("GITLAB", "GitLab", "Dev"),
    ("VERCEL", "Vercel", "Dev"),
    ("NETLIFY", "Netlify", "Dev"),
    ("STRIPE", "Stripe", "Payment"),
    ("PAYPAL", "PayPal", "Payment"),
    ("SLACK", "Slack", "Productivity"),
    ("NOTION", "Notion", "Productivity"),
    ("LINEAR", "Linear", "Productivity"),
    ("SUPABASE", "Supabase", "Database"),
    ("FIREBASE", "Firebase", "Database"),
    ("MONGODB", "MongoDB", "Database"),
    ("MONGO", "MongoDB", "Database"),
    ("TWILIO", "Twilio", "Communication"),
    ("SENDGRID", "SendGrid", "Communication"),
    ("RESEND", "Resend", "Communication"),
];

fn preset_category(platform: &str) -> &'static str {
    let lower = platform.to_lowercase();
    for (_, name, category) in PLATFORM_PREFIXES {
        if name.to_lowercase() == lower {
            return category;
        }
    }
    "Other"
}

fn infer_platform_from_key(env_key: &str) -> (String, &'static str) {
    let prefix = env_key.split('_').next().unwrap_or("").to_uppercase();
    for (key, name, category) in PLATFORM_PREFIXES {
        if *key == prefix {
            return ((*name).to_string(), category);
        }
    }
    let lower = prefix.to_lowercase();
    let mut chars = lower.chars();
    let title = match chars.next() {
        Some(first) => first.to_uppercase().collect::<String>() + chars.as_str(),
        None => "Imported".to_string(),
    };
    (title, "Other")
}

fn now_iso() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (hour, minute, second) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    // Howard Hinnant's civil_from_days algorithm.
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { year + 1 } else { year };
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.000Z",
        year, month, day, hour, minute, second
    )
}

fn new_entry_id() -> String {
    format!(
        "imp_{:016x}{:016x}",
        rand::random::<u64>(),
        rand::random::<u64>()
    )
}

fn is_valid_env_key(key: &str) -> bool {
    let mut chars = key.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Parse one `.env` value starting at byte offset `start` in `text`.
/// Mirrors `_parse_env_value` in src/server.py. Returns `(value, next_index)`;
/// `value == None` marks an unterminated quoted value.
fn parse_env_value(text: &str, start: usize, next_line: usize) -> (Option<String>, usize) {
    let bytes = text.as_bytes();
    let n = bytes.len();
    let mut i = start;
    while i < n && (bytes[i] == b' ' || bytes[i] == b'\t') {
        i += 1;
    }
    if i < n && (bytes[i] == b'"' || bytes[i] == b'\'') {
        let quote = bytes[i];
        i += 1;
        let mut out = String::new();
        let mut closed = false;
        while i < n {
            let ch = bytes[i];
            if quote == b'"' && ch == b'\\' && i + 1 < n {
                match bytes[i + 1] {
                    b'n' => {
                        out.push('\n');
                        i += 2;
                        continue;
                    }
                    b't' => {
                        out.push('\t');
                        i += 2;
                        continue;
                    }
                    b'r' => {
                        out.push('\r');
                        i += 2;
                        continue;
                    }
                    b'"' => {
                        out.push('"');
                        i += 2;
                        continue;
                    }
                    b'\\' => {
                        out.push('\\');
                        i += 2;
                        continue;
                    }
                    _ => {
                        out.push('\\');
                        i += 1;
                        continue;
                    }
                }
            }
            if ch == quote {
                closed = true;
                i += 1;
                break;
            }
            let c = text[i..].chars().next().unwrap();
            out.push(c);
            i += c.len_utf8();
        }
        if !closed {
            return (None, next_line);
        }
        // Ignore trailing spaces and an optional comment after the closing quote.
        let adv = text[i..].find('\n').map(|o| i + o + 1).unwrap_or(n);
        return (Some(out), adv);
    }
    let line_end = text[i..].find('\n').map(|o| i + o).unwrap_or(n);
    let mut raw = &text[i..line_end];
    // Strip an inline comment only when '#' is preceded by whitespace, so
    // tokens such as "abc#def" or base64 "a=b#c" stay intact.
    let raw_bytes = raw.as_bytes();
    for j in 1..raw_bytes.len() {
        if raw_bytes[j] == b'#' && (raw_bytes[j - 1] == b' ' || raw_bytes[j - 1] == b'\t') {
            raw = &raw[..j];
            break;
        }
    }
    let value = raw.trim_end_matches([' ', '\t', '\r']).to_string();
    (Some(value), if line_end < n { line_end + 1 } else { n })
}

/// Parse `.env` text into raw entries; returns (entries, skipped_lines).
pub fn parse_env_entries(text: &str) -> (Vec<Value>, usize) {
    let mut entries = Vec::new();
    let mut skipped = 0usize;
    let bytes = text.as_bytes();
    let n = bytes.len();
    let mut pos = 0usize;
    while pos < n {
        let line_end = text[pos..].find('\n').map(|o| pos + o).unwrap_or(n);
        let next_line = if line_end < n { line_end + 1 } else { n };
        let line = &text[pos..line_end];
        let line_start = pos;
        pos = next_line;
        let lb = line.as_bytes();
        let mut cursor = 0usize;
        while cursor < lb.len() && (lb[cursor] == b' ' || lb[cursor] == b'\t') {
            cursor += 1;
        }
        if cursor >= lb.len() || lb[cursor] == b'#' {
            continue;
        }
        if line[cursor..].starts_with("export ") {
            cursor += 7;
            while cursor < lb.len() && (lb[cursor] == b' ' || lb[cursor] == b'\t') {
                cursor += 1;
            }
        }
        let Some(eq_rel) = line[cursor..].find('=') else {
            skipped += 1;
            continue;
        };
        let eq = cursor + eq_rel;
        let key = line[cursor..eq].trim();
        if key.is_empty() || !is_valid_env_key(key) {
            skipped += 1;
            continue;
        }
        let (value, next_pos) = parse_env_value(text, line_start + eq + 1, next_line);
        let Some(value) = value else {
            skipped += 1;
            continue;
        };
        if value.is_empty() {
            skipped += 1;
            continue;
        }
        pos = next_pos;
        let (platform, category) = infer_platform_from_key(key);
        entries.push(json!({
            "id": new_entry_id(),
            "platform": platform,
            "label": key,
            "value": value,
            "category": category,
            "notes": "",
            "createdAt": now_iso(),
        }));
    }
    (entries, skipped)
}

fn str_field<'a>(obj: &'a Map<String, Value>, keys: &[&str]) -> Option<&'a str> {
    for key in keys {
        if let Some(s) = obj.get(*key).and_then(|v| v.as_str()) {
            if !s.trim().is_empty() {
                return Some(s);
            }
        }
    }
    None
}

fn normalize_import_entry(raw: &Value) -> Option<Value> {
    let obj = raw.as_object()?;
    let value = str_field(obj, &["value", "key"])?.trim().to_string();
    let platform = str_field(obj, &["platform"])
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|| "Imported".to_string());
    let label = str_field(obj, &["label", "title"])
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    let notes = obj
        .get("notes")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let category = match str_field(obj, &["category"]) {
        Some(c) => c.trim().to_string(),
        None => preset_category(&platform).to_string(),
    };
    let id = match str_field(obj, &["id"]) {
        Some(s) => s.trim().to_string(),
        None => new_entry_id(),
    };
    let created_at = match str_field(obj, &["createdAt"]) {
        Some(s) => s.trim().to_string(),
        None => now_iso(),
    };

    let mut entry = Map::new();
    entry.insert("id".to_string(), json!(id));
    entry.insert("platform".to_string(), json!(platform));
    entry.insert("label".to_string(), json!(label));
    entry.insert("value".to_string(), json!(value));
    entry.insert("category".to_string(), json!(category));
    entry.insert("notes".to_string(), json!(notes));
    entry.insert("createdAt".to_string(), json!(created_at));
    if obj.get("favorite").and_then(|v| v.as_bool()) == Some(true) {
        entry.insert("favorite".to_string(), json!(true));
    }
    if let Some(last_used) = str_field(obj, &["lastUsedAt"]) {
        entry.insert("lastUsedAt".to_string(), json!(last_used.trim()));
    }
    Some(Value::Object(entry))
}

fn decrypt_export_envelope(
    envelope: &Map<String, Value>,
    master_password: &str,
    passphrase: &str,
) -> Result<Value, VaultError> {
    if envelope.get("version").and_then(|v| v.as_u64()) != Some(EXPORT_VERSION) {
        return Err(VaultError::invalid_argument("Unsupported export version."));
    }
    if envelope.get("kdf").and_then(|v| v.as_str()) != Some("pbkdf2-sha256")
        || envelope.get("cipher").and_then(|v| v.as_str()) != Some("aes-256-gcm")
    {
        return Err(VaultError::invalid_argument(
            "Unsupported export KDF or cipher.",
        ));
    }
    if envelope.get("iterations").and_then(|v| v.as_u64()) != Some(u64::from(PBKDF2_ITERS)) {
        return Err(VaultError::invalid_argument(
            "Unsupported export KDF parameters.",
        ));
    }
    let decode = |field: &str| -> Result<Vec<u8>, VaultError> {
        let text = envelope
            .get(field)
            .and_then(|v| v.as_str())
            .ok_or_else(|| VaultError::invalid_argument("Malformed export envelope."))?;
        BASE64
            .decode(text)
            .map_err(|_| VaultError::invalid_argument("Malformed export envelope."))
    };
    let salt = decode("salt")?;
    let nonce = decode("nonce")?;
    let ciphertext = decode("ciphertext")?;
    if salt.len() != SALT_BYTES || nonce.len() != NONCE_BYTES || ciphertext.len() < 16 {
        return Err(VaultError::invalid_argument("Malformed export envelope."));
    }
    let mut blob = Vec::with_capacity(nonce.len() + ciphertext.len());
    blob.extend_from_slice(&nonce);
    blob.extend_from_slice(&ciphertext);
    let secret = if passphrase.is_empty() {
        master_password
    } else {
        passphrase
    };
    let key = derive_key(secret, &salt);
    let text = Zeroizing::new(decrypt(&blob, &key).map_err(|_| {
        VaultError::auth_failed("Wrong export passphrase or corrupted export file.")
    })?);
    let data: Value = serde_json::from_str(&text)
        .map_err(|_| VaultError::corrupted("Corrupted export payload: invalid JSON."))?;
    if data.get("entries").and_then(|v| v.as_array()).is_none() {
        return Err(VaultError::invalid_argument(
            "Export payload does not contain a valid entries list.",
        ));
    }
    Ok(data)
}

/// Detect the import format and return `(format, normalized_entries, invalid_count)`.
pub fn parse_import(
    payload_text: &str,
    master_password: &str,
    passphrase: &str,
) -> Result<(String, Vec<Value>, usize), VaultError> {
    let stripped = payload_text.trim_start_matches(|c: char| c == '\u{feff}' || c.is_whitespace());
    if stripped.is_empty() {
        return Err(VaultError::invalid_argument("Import file is empty."));
    }
    let (format, raw_entries, invalid) = if stripped.starts_with('{') || stripped.starts_with('[') {
        let parsed: Value = serde_json::from_str(stripped)
            .map_err(|_| VaultError::invalid_argument("Invalid JSON import file."))?;
        if parsed.get("format").and_then(|v| v.as_str()) == Some(EXPORT_FORMAT) {
            let obj = parsed
                .as_object()
                .ok_or_else(|| VaultError::invalid_argument("Malformed export envelope."))?;
            let data = decrypt_export_envelope(obj, master_password, passphrase)?;
            let entries = data["entries"].as_array().cloned().unwrap_or_default();
            ("ncexport".to_string(), entries, 0usize)
        } else if let Some(entries) = parsed.get("entries").and_then(|v| v.as_array()) {
            ("json".to_string(), entries.clone(), 0usize)
        } else {
            return Err(VaultError::invalid_argument(
                "Unrecognized JSON format. Expected a Nutcracker export or {\"entries\": [...]}.",
            ));
        }
    } else {
        let (entries, skipped) = parse_env_entries(stripped);
        if entries.is_empty() {
            return Err(VaultError::invalid_argument(
                "No KEY=VALUE pairs found in .env file.",
            ));
        }
        ("env".to_string(), entries, skipped)
    };

    let mut normalized = Vec::with_capacity(raw_entries.len());
    let mut invalid = invalid;
    for raw in &raw_entries {
        match normalize_import_entry(raw) {
            Some(entry) => normalized.push(entry),
            None => invalid += 1,
        }
    }
    if normalized.is_empty() {
        return Err(VaultError::invalid_argument(
            "No valid entries found in import file.",
        ));
    }
    Ok((format, normalized, invalid))
}

/// Apply normalized import entries to the existing vault entries.
/// Returns `(result_entries, imported_count, skipped_count)`.
pub fn apply_import(
    existing: &[Value],
    imported: Vec<Value>,
    mode: &str,
) -> (Vec<Value>, usize, usize) {
    if mode == "replace" {
        let mut used_ids = HashSet::new();
        let mut result = Vec::with_capacity(imported.len());
        for mut entry in imported {
            let id = entry["id"].as_str().unwrap_or("").to_string();
            if id.is_empty() || used_ids.contains(&id) {
                entry["id"] = json!(new_entry_id());
            }
            if let Some(id) = entry["id"].as_str() {
                used_ids.insert(id.to_string());
            }
            result.push(entry);
        }
        let imported_count = result.len();
        return (result, imported_count, 0);
    }

    let mut result: Vec<Value> = existing.to_vec();
    let mut used_ids: HashSet<String> = existing
        .iter()
        .filter_map(|e| e.get("id").and_then(|v| v.as_str()).map(|s| s.to_string()))
        .collect();
    let mut seen: HashSet<(String, String)> = existing
        .iter()
        .map(|e| {
            (
                e.get("platform")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim()
                    .to_lowercase(),
                e.get("value")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
            )
        })
        .collect();

    let mut imported_count = 0usize;
    let mut skipped_count = 0usize;
    for mut entry in imported {
        let platform = entry["platform"].as_str().unwrap_or("").to_lowercase();
        let value = entry["value"].as_str().unwrap_or("").to_string();
        let signature = (platform, value);
        if seen.contains(&signature) {
            skipped_count += 1;
            continue;
        }
        let id = entry["id"].as_str().unwrap_or("").to_string();
        if id.is_empty() || used_ids.contains(&id) {
            let fresh = new_entry_id();
            entry["id"] = json!(fresh);
        }
        if let Some(id) = entry["id"].as_str() {
            used_ids.insert(id.to_string());
        }
        seen.insert(signature);
        result.push(entry);
        imported_count += 1;
    }
    (result, imported_count, skipped_count)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{encrypt, PBKDF2_ITERS};

    fn build_envelope(payload: &str, passphrase: &str) -> Value {
        let salt = [0x42u8; SALT_BYTES];
        let key = derive_key(passphrase, &salt);
        let blob = encrypt(payload, &key).unwrap();
        let (nonce, ciphertext) = blob.split_at(NONCE_BYTES);
        json!({
            "format": EXPORT_FORMAT,
            "version": EXPORT_VERSION,
            "kdf": "pbkdf2-sha256",
            "iterations": PBKDF2_ITERS,
            "cipher": "aes-256-gcm",
            "salt": BASE64.encode(salt),
            "nonce": BASE64.encode(nonce),
            "ciphertext": BASE64.encode(ciphertext),
        })
    }

    #[test]
    fn test_parse_env_entries_and_platform_inference() {
        let text = "# comment\n\nOPENAI_API_KEY=sk-openai-123\nANTHROPIC_API_KEY='sk-ant-456'\nexport GITHUB_TOKEN=ghp_789 # inline\nMYAPP_SECRET=\"s3cr3t\"\nBROKEN LINE\nEMPTY=\n";
        let (entries, skipped) = parse_env_entries(text);
        assert_eq!(entries.len(), 4);
        assert_eq!(skipped, 2);
        assert_eq!(entries[0]["platform"], "OpenAI");
        assert_eq!(entries[0]["category"], "AI");
        assert_eq!(entries[0]["value"], "sk-openai-123");
        assert_eq!(entries[1]["platform"], "Anthropic");
        assert_eq!(entries[1]["value"], "sk-ant-456");
        assert_eq!(entries[2]["platform"], "GitHub");
        assert_eq!(entries[2]["category"], "Dev");
        assert_eq!(entries[2]["value"], "ghp_789");
        assert_eq!(entries[3]["platform"], "Myapp");
        assert_eq!(entries[3]["category"], "Other");
        assert_eq!(entries[3]["value"], "s3cr3t");
    }

    #[test]
    fn test_parse_env_quotes_comments_equals_and_multiline() {
        // Mirrors test_parse_env_edge_cases in tests/test_import.py
        let text = concat!(
            "FOO=\"a#b\"\n",
            "BAR=\"a#b\" # trailing comment\n",
            "TOKEN=abc==\n",
            "HASH=abc#def\n",
            "UNQUOTED=value # comment\n",
            "SINGLE='x # y'\n",
            "OPENAI_MULTI=\"line1\nline2\"\n",
            "ESC=\"line\\nnext \\\"quoted\\\"\"\n",
            "BROKEN=\"unterminated\n",
            "OPENAI_AFTER=still-parsed\n",
        );
        let (entries, skipped) = parse_env_entries(text);
        let find = |label: &str| {
            entries
                .iter()
                .find(|e| e["label"] == label)
                .unwrap_or_else(|| panic!("missing entry {label}"))
        };
        assert_eq!(find("FOO")["value"], "a#b");
        assert_eq!(find("BAR")["value"], "a#b");
        assert_eq!(find("TOKEN")["value"], "abc==");
        assert_eq!(find("HASH")["value"], "abc#def");
        assert_eq!(find("UNQUOTED")["value"], "value");
        assert_eq!(find("SINGLE")["value"], "x # y");
        assert_eq!(find("OPENAI_MULTI")["value"], "line1\nline2");
        assert_eq!(find("OPENAI_MULTI")["platform"], "OpenAI");
        assert_eq!(find("ESC")["value"], "line\nnext \"quoted\"");
        assert_eq!(find("OPENAI_AFTER")["value"], "still-parsed");
        assert_eq!(skipped, 1);
        assert_eq!(entries.len(), 9);
    }

    #[test]
    fn test_parse_import_encrypted_export_and_errors() {
        let payload = json!({
            "entries": [{"id": "a1", "platform": "OpenAI", "label": "Prod", "value": "sk-secret", "category": "AI"}]
        })
        .to_string();
        let envelope = build_envelope(&payload, "ExportPass123!");
        let (format, entries, invalid) =
            parse_import(&envelope.to_string(), "MasterPass123!", "ExportPass123!").unwrap();
        assert_eq!(format, "ncexport");
        assert_eq!(entries.len(), 1);
        assert_eq!(invalid, 0);
        assert_eq!(entries[0]["value"], "sk-secret");

        // Blank passphrase falls back to the master password.
        let fallback = build_envelope(&payload, "MasterPass123!");
        let (_, entries, _) = parse_import(&fallback.to_string(), "MasterPass123!", "").unwrap();
        assert_eq!(entries.len(), 1);

        // Wrong passphrase fails with AUTH_FAILED.
        let err = parse_import(&envelope.to_string(), "MasterPass123!", "WrongPass!").unwrap_err();
        assert_eq!(err.code(), "AUTH_FAILED");

        // Plain JSON export.
        let (format, entries, _) = parse_import(&payload, "MasterPass123!", "").unwrap();
        assert_eq!(format, "json");
        assert_eq!(entries[0]["label"], "Prod");

        // Malformed / empty / unrecognized inputs.
        assert_eq!(
            parse_import("{not json", "x", "").unwrap_err().code(),
            "INVALID_ARGUMENT"
        );
        assert_eq!(
            parse_import("   ", "x", "").unwrap_err().code(),
            "INVALID_ARGUMENT"
        );
        assert_eq!(
            parse_import("{\"foo\": 1}", "x", "").unwrap_err().code(),
            "INVALID_ARGUMENT"
        );
        assert_eq!(
            parse_import("JUST_A_KEY", "x", "").unwrap_err().code(),
            "INVALID_ARGUMENT"
        );
    }

    #[test]
    fn test_apply_import_merge_and_replace() {
        let existing = vec![json!({
            "id": "e1", "platform": "OpenAI", "label": "Prod", "value": "sk-same", "category": "AI"
        })];
        let imported = vec![
            json!({"id": "e1", "platform": "OpenAI", "label": "Dup", "value": "sk-same", "category": "AI"}),
            json!({"id": "e1", "platform": "Anthropic", "label": "Claude", "value": "sk-ant", "category": "AI"}),
            json!({"id": "n2", "platform": "GitHub", "label": "Token", "value": "ghp_1", "category": "Dev"}),
        ];
        let (merged, imported_count, skipped) = apply_import(&existing, imported.clone(), "merge");
        assert_eq!(merged.len(), 3);
        assert_eq!(imported_count, 2);
        assert_eq!(skipped, 1);
        // Existing entry id is preserved; imported id collision is regenerated.
        assert_eq!(merged[0]["id"], "e1");
        assert_ne!(merged[1]["id"], "e1");
        assert_eq!(merged[2]["id"], "n2");

        // Replacing discards the old vault content.
        let (replaced, imported_count, skipped) = apply_import(&existing, imported, "replace");
        assert_eq!(replaced.len(), 3);
        assert_eq!(imported_count, 3);
        assert_eq!(skipped, 0);
    }
}
