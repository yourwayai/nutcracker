/* ═══════════════════════════════════════════════
   Nutcracker — Password Strength & Generator
   Pure helpers shared by the renderer and tests.
   ═══════════════════════════════════════════════ */
'use strict';

const PASSWORD_TOOLS = (() => {
  const LABELS = ['Very weak', 'Weak', 'Fair', 'Strong', 'Very strong'];
  const COMMON_WORDS = [
    'password', 'passw0rd', 'qwerty', 'letmein', 'welcome', 'admin',
    'iloveyou', 'monkey', 'dragon', 'football', 'abc123', 'nutcracker',
    'secret', 'changeme', 'master', 'login', 'root',
  ];
  const SEQUENCES = [
    '0123', '1234', '2345', '3456', '4567', '5678', '6789',
    'abcd', 'bcde', 'cdef', 'qwerty', 'asdf', 'zxcv',
  ];

  // Characters that are easy to read aloud and type, avoiding ambiguous glyphs
  // (l / I / O / 0 / 1) and quote-like symbols that break shells or configs.
  const LOWER = 'abcdefghijkmnopqrstuvwxyz';
  const UPPER = 'ABCDEFGHJKLMNPQRSTUVWXYZ';
  const DIGITS = '23456789';
  const SYMBOLS = '!@#$%^&*-_=+?';
  const GROUPS = [LOWER, UPPER, DIGITS, SYMBOLS];
  const ALL = GROUPS.join('');

  function secureRandomInt(max) {
    if (!Number.isInteger(max) || max <= 0) {
      throw new Error('secureRandomInt: max must be a positive integer');
    }
    const cryptoObj = typeof globalThis !== 'undefined' ? globalThis.crypto : null;
    if (!cryptoObj || !cryptoObj.getRandomValues) {
      throw new Error('Secure random source unavailable');
    }
    const buf = new Uint32Array(1);
    const limit = Math.floor(0x100000000 / max) * max;
    let value;
    do {
      cryptoObj.getRandomValues(buf);
      value = buf[0];
    } while (value >= limit);
    return value % max;
  }

  /**
   * Estimate password strength from character pool size, length and obvious
   * weak patterns. Returns a score from 0 (very weak) to 4 (very strong).
   */
  function estimatePasswordStrength(password) {
    const pw = String(password == null ? '' : password);
    if (!pw) {
      return { score: 0, label: '', entropyBits: 0, feedback: [] };
    }

    const pools = [
      /[a-z]/.test(pw) ? 26 : 0,
      /[A-Z]/.test(pw) ? 26 : 0,
      /[0-9]/.test(pw) ? 10 : 0,
      /[^A-Za-z0-9]/.test(pw) ? 33 : 0,
    ].filter(Boolean);
    const classCount = pools.length;
    const poolSize = pools.reduce((sum, size) => sum + size, 0) || 1;

    let entropy = pw.length * Math.log2(poolSize);
    const lower = pw.toLowerCase();
    const uniqueRatio = new Set(pw).size / pw.length;
    const feedback = [];

    if (/^(.)\1+$/.test(pw)) {
      entropy = Math.min(entropy, 6);
    }
    if (uniqueRatio < 0.5) {
      entropy *= 0.7;
      feedback.push('Avoid repeated characters');
    }
    if (SEQUENCES.some(seq => lower.includes(seq))) {
      entropy -= 12;
      feedback.push('Avoid common sequences like "1234" or "qwerty"');
    }
    if (COMMON_WORDS.some(word => lower.includes(word))) {
      entropy = Math.min(entropy, 24);
      feedback.push('Avoid common words or phrases');
    }
    if (pw.length < 12) {
      feedback.push('Use at least 12 characters');
    }
    if (classCount < 3) {
      feedback.push('Mix uppercase, lowercase, numbers and symbols');
    }

    entropy = Math.max(0, Math.round(entropy));

    let score;
    if (entropy < 28) score = 0;
    else if (entropy < 45) score = 1;
    else if (entropy < 65) score = 2;
    else if (entropy < 85) score = 3;
    else score = 4;

    return {
      score,
      label: LABELS[score],
      entropyBits: entropy,
      feedback: feedback.slice(0, 2),
    };
  }

  /**
   * Generate a cryptographically random password containing at least one
   * character from each group (lowercase, uppercase, digits, symbols).
   */
  function generatePassword(length = 20) {
    const len = Math.max(8, Math.floor(Number(length) || 20));
    const chars = GROUPS.map(group => group[secureRandomInt(group.length)]);
    while (chars.length < len) {
      chars.push(ALL[secureRandomInt(ALL.length)]);
    }
    // Fisher-Yates shuffle so guaranteed characters are not at fixed positions.
    for (let i = chars.length - 1; i > 0; i--) {
      const j = secureRandomInt(i + 1);
      const tmp = chars[i];
      chars[i] = chars[j];
      chars[j] = tmp;
    }
    return chars.join('');
  }

  return { estimatePasswordStrength, generatePassword, secureRandomInt };
})();

if (typeof module !== 'undefined' && module.exports) {
  module.exports = PASSWORD_TOOLS;
}
