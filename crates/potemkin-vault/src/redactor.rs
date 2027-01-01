use base64::Engine as _;
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use zeroize::{Zeroize, Zeroizing};

use crate::VaultError;

/// RFC 3986 unreserved characters (`ALPHA / DIGIT / "-" / "." / "_" / "~"`).
const RFC3986_UNRESERVED: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

/// `application/x-www-form-urlencoded` safe characters (space mapped separately to `+`).
const FORM_URLENCODED_SET: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'*');

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum MatchMode {
    Exact,
    AsciiCaseInsensitive,
    PercentEscapeCaseInsensitive,
    JsonUnicodeEscapeCaseInsensitive,
}

#[derive(Clone)]
struct CompiledNeedle {
    bytes: Zeroizing<Vec<u8>>,
    replacement: String,
    match_mode: MatchMode,
}

/// Outbound LLM egress redactor replacing raw and encoded secrets with `[REDACTED:<KEY_NAME>]` (Phase 1 `P1.20`).
#[derive(Clone)]
pub struct SecretRedactor {
    needles: Vec<CompiledNeedle>,
    by_first_byte: [Vec<usize>; 256],
    max_needle_len: usize,
    rule_count: usize,
}

impl Default for SecretRedactor {
    fn default() -> Self {
        Self::new()
    }
}

impl SecretRedactor {
    /// Create an empty [`SecretRedactor`].
    pub fn new() -> Self {
        Self {
            needles: Vec::new(),
            by_first_byte: std::array::from_fn(|_| Vec::new()),
            max_needle_len: 0,
            rule_count: 0,
        }
    }

    /// Register a `ProtectedSecret` value for redaction, rejecting empty or `< 4`-byte values.
    pub fn register_secret(&mut self, name: &str, value: &str) -> Result<(), VaultError> {
        self.register_secret_with_options(name, value, false)
    }

    /// Register a `ProtectedSecret` value with explicit opt-in for `< 4`-byte secrets (`allow_short`).
    pub fn register_secret_with_options(
        &mut self,
        name: &str,
        value: &str,
        allow_short: bool,
    ) -> Result<(), VaultError> {
        self.register(name, value, allow_short)
    }

    /// Register a secret value for redaction across raw, Base64, URL, hex, and JSON-escaped forms.
    pub fn register(
        &mut self,
        name: &str,
        value: &str,
        allow_short: bool,
    ) -> Result<(), VaultError> {
        if name.is_empty() {
            return Err(VaultError::InvalidSecret(
                "secret name must not be empty".to_owned(),
            ));
        }
        if value.is_empty() || (!allow_short && value.len() < 4) {
            return Err(VaultError::InvalidSecret(format!(
                "secret {name} is empty or shorter than 4 bytes"
            )));
        }

        let replacement = format!("[REDACTED:{name}]");
        let variants = precompute_variants(value);

        for (mut variant, match_mode) in variants {
            if variant.is_empty() {
                continue;
            }
            let bytes = std::mem::take(&mut *variant).into_bytes();
            self.max_needle_len = self.max_needle_len.max(bytes.len());
            self.needles.push(CompiledNeedle {
                bytes: Zeroizing::new(bytes),
                replacement: replacement.clone(),
                match_mode,
            });
        }

        self.rule_count += 1;
        self.rebuild_index();
        Ok(())
    }

    fn rebuild_index(&mut self) {
        self.needles.sort_by(|a, b| {
            b.bytes
                .len()
                .cmp(&a.bytes.len())
                .then_with(|| a.bytes.cmp(&b.bytes))
        });
        for bucket in &mut self.by_first_byte {
            bucket.clear();
        }
        for (idx, needle) in self.needles.iter().enumerate() {
            if let Some(&first) = needle.bytes.first() {
                if needle.match_mode == MatchMode::AsciiCaseInsensitive
                    && first.is_ascii_alphabetic()
                {
                    self.by_first_byte[usize::from(first.to_ascii_lowercase())].push(idx);
                    self.by_first_byte[usize::from(first.to_ascii_uppercase())].push(idx);
                } else {
                    self.by_first_byte[usize::from(first)].push(idx);
                }
            }
        }
    }

    fn match_at(&self, slice: &[u8]) -> Option<&CompiledNeedle> {
        let &first = slice.first()?;
        for &idx in &self.by_first_byte[usize::from(first)] {
            let needle = &self.needles[idx];
            let matched = match needle.match_mode {
                MatchMode::Exact => slice.starts_with(&needle.bytes),
                MatchMode::AsciiCaseInsensitive => slice
                    .get(..needle.bytes.len())
                    .is_some_and(|sub| sub.eq_ignore_ascii_case(&needle.bytes)),
                MatchMode::PercentEscapeCaseInsensitive => {
                    eq_percent_escape_ci(&needle.bytes, slice)
                }
                MatchMode::JsonUnicodeEscapeCaseInsensitive => {
                    eq_json_unicode_ci(&needle.bytes, slice)
                }
            };
            if matched {
                return Some(needle);
            }
        }
        None
    }

    /// Redact all registered secrets from a complete string using single-pass leftmost-longest matching.
    pub fn redact_str(&self, input: &str) -> String {
        if self.needles.is_empty() || input.is_empty() {
            return input.to_owned();
        }

        let bytes = input.as_bytes();
        let mut out = String::with_capacity(input.len());
        let mut last_flushed = 0usize;
        let mut pos = 0usize;

        while pos < bytes.len() {
            if let Some(needle) = self.match_at(&bytes[pos..]) {
                out.push_str(&input[last_flushed..pos]);
                out.push_str(&needle.replacement);
                pos += needle.bytes.len();
                last_flushed = pos;
            } else if let Some(ch) = input[pos..].chars().next() {
                pos += ch.len_utf8();
            } else {
                break;
            }
        }

        out.push_str(&input[last_flushed..]);
        out
    }

    /// Create a stateful streaming redactor preserving match & UTF-8 boundaries across chunks.
    pub fn stream(&self) -> RedactorStream {
        RedactorStream {
            redactor: self.clone(),
            pending: Vec::new(),
        }
    }
}

impl std::fmt::Debug for SecretRedactor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretRedactor")
            .field("rule_count", &self.rule_count)
            .field("needle_count", &self.needles.len())
            .finish()
    }
}

/// Stateful streaming redactor for incremental stdout/stderr/event chunks (Phase 1 `P1.20`).
pub struct RedactorStream {
    redactor: SecretRedactor,
    pending: Vec<u8>,
}

impl RedactorStream {
    /// Push a raw byte chunk into the stream, emitting any safely redacted UTF-8 prefix.
    ///
    /// Retains up to `max_needle_len - 1` trailing bytes as an overlap window plus any incomplete
    /// trailing multi-byte UTF-8 sequence until completed by subsequent chunks or [`Self::finish`].
    pub fn push_bytes(&mut self, chunk: &[u8]) -> String {
        self.pending.extend_from_slice(chunk);
        if self.pending.is_empty() {
            return String::new();
        }

        let overlap = self.redactor.max_needle_len.saturating_sub(1);
        let safe_end = self.pending.len().saturating_sub(overlap);
        let mut pos = 0usize;
        let mut out = String::new();

        while pos < safe_end {
            if let Some(needle) = self.redactor.match_at(&self.pending[pos..]) {
                out.push_str(&needle.replacement);
                pos += needle.bytes.len();
                continue;
            }

            let byte = self.pending[pos];
            if byte < 0x80 {
                out.push(char::from(byte));
                pos += 1;
                continue;
            }

            match std::str::from_utf8(&self.pending[pos..]) {
                Ok(valid) => {
                    if let Some(ch) = valid.chars().next() {
                        out.push(ch);
                        pos += ch.len_utf8();
                    } else {
                        break;
                    }
                }
                Err(err) => {
                    if err.valid_up_to() > 0 {
                        let valid_prefix = &self.pending[pos..pos + err.valid_up_to()];
                        if let Ok(valid) = std::str::from_utf8(valid_prefix)
                            && let Some(ch) = valid.chars().next()
                        {
                            out.push(ch);
                            pos += ch.len_utf8();
                        } else {
                            out.push('\u{FFFD}');
                            pos += 1;
                        }
                    } else if let Some(bad_len) = err.error_len() {
                        out.push('\u{FFFD}');
                        pos += bad_len;
                    } else {
                        // Incomplete trailing UTF-8 sequence: wait for subsequent bytes or finish().
                        break;
                    }
                }
            }
        }

        if pos > 0 {
            self.pending[..pos].zeroize();
            self.pending.drain(..pos);
        }

        out
    }

    /// Push a UTF-8 string slice into the stream, emitting any safely redacted prefix.
    pub fn push_str(&mut self, chunk: &str) -> String {
        self.push_bytes(chunk.as_bytes())
    }

    /// Flush and redact the remaining buffered tail at EOF, replacing any truncated trailing UTF-8
    /// sequence with `U+FFFD`.
    pub fn finish(mut self) -> String {
        if self.pending.is_empty() {
            return String::new();
        }

        let mut pos = 0usize;
        let mut out = String::with_capacity(self.pending.len());

        while pos < self.pending.len() {
            if let Some(needle) = self.redactor.match_at(&self.pending[pos..]) {
                out.push_str(&needle.replacement);
                pos += needle.bytes.len();
                continue;
            }

            let byte = self.pending[pos];
            if byte < 0x80 {
                out.push(char::from(byte));
                pos += 1;
                continue;
            }

            match std::str::from_utf8(&self.pending[pos..]) {
                Ok(valid) => {
                    if let Some(ch) = valid.chars().next() {
                        out.push(ch);
                        pos += ch.len_utf8();
                    } else {
                        break;
                    }
                }
                Err(err) => {
                    if err.valid_up_to() > 0 {
                        let valid_prefix = &self.pending[pos..pos + err.valid_up_to()];
                        if let Ok(valid) = std::str::from_utf8(valid_prefix)
                            && let Some(ch) = valid.chars().next()
                        {
                            out.push(ch);
                            pos += ch.len_utf8();
                        } else {
                            out.push('\u{FFFD}');
                            pos += 1;
                        }
                    } else {
                        out.push('\u{FFFD}');
                        pos += err.error_len().unwrap_or(self.pending.len() - pos);
                    }
                }
            }
        }

        self.pending.zeroize();
        out
    }
}

impl Drop for RedactorStream {
    fn drop(&mut self) {
        self.pending.zeroize();
    }
}

fn eq_percent_escape_ci(pat: &[u8], slice: &[u8]) -> bool {
    if slice.len() < pat.len() {
        return false;
    }
    let sub = &slice[..pat.len()];
    let mut i = 0usize;
    while i < pat.len() {
        if pat[i] == b'%'
            && i + 2 < pat.len()
            && pat[i + 1].is_ascii_hexdigit()
            && pat[i + 2].is_ascii_hexdigit()
        {
            if sub[i] != b'%'
                || !sub[i + 1].eq_ignore_ascii_case(&pat[i + 1])
                || !sub[i + 2].eq_ignore_ascii_case(&pat[i + 2])
            {
                return false;
            }
            i += 3;
        } else {
            if sub[i] != pat[i] {
                return false;
            }
            i += 1;
        }
    }
    true
}

fn eq_json_unicode_ci(pat: &[u8], slice: &[u8]) -> bool {
    if slice.len() < pat.len() {
        return false;
    }
    let sub = &slice[..pat.len()];
    let mut i = 0usize;
    while i < pat.len() {
        if pat[i] == b'\\' && i + 1 < pat.len() {
            if pat[i + 1] == b'u'
                && i + 6 <= pat.len()
                && pat[i + 2..i + 6].iter().all(u8::is_ascii_hexdigit)
            {
                if sub[i] != b'\\'
                    || sub[i + 1] != b'u'
                    || !sub[i + 2..i + 6].eq_ignore_ascii_case(&pat[i + 2..i + 6])
                {
                    return false;
                }
                i += 6;
            } else {
                if sub[i] != pat[i] || sub[i + 1] != pat[i + 1] {
                    return false;
                }
                i += 2;
            }
        } else {
            if sub[i] != pat[i] {
                return false;
            }
            i += 1;
        }
    }
    true
}

fn precompute_variants(value: &str) -> Vec<(Zeroizing<String>, MatchMode)> {
    let raw_bytes = value.as_bytes();
    let mut out: Vec<(Zeroizing<String>, MatchMode)> = Vec::with_capacity(16);

    // 1. Raw value (exact case-sensitive match)
    out.push((Zeroizing::new(value.to_owned()), MatchMode::Exact));

    // 2. Standard and URL-safe Base64 (padded + unpadded, case-sensitive)
    out.push((
        Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(raw_bytes)),
        MatchMode::Exact,
    ));
    out.push((
        Zeroizing::new(base64::engine::general_purpose::STANDARD_NO_PAD.encode(raw_bytes)),
        MatchMode::Exact,
    ));
    out.push((
        Zeroizing::new(base64::engine::general_purpose::URL_SAFE.encode(raw_bytes)),
        MatchMode::Exact,
    ));
    out.push((
        Zeroizing::new(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw_bytes)),
        MatchMode::Exact,
    ));

    // 3. Hex (lowercase/uppercase/mixed-case matched case-insensitively)
    out.push((
        Zeroizing::new(hex::encode(raw_bytes)),
        MatchMode::AsciiCaseInsensitive,
    ));

    // 4. Percent-encoding (`NON_ALPHANUMERIC`, RFC 3986 unreserved, form-urlencoded) with
    //    case-insensitive `%XX` escape matching for lower/upper/mixed-case escapes.
    let pct_non_alnum = utf8_percent_encode(value, NON_ALPHANUMERIC).to_string();
    out.push((
        Zeroizing::new(pct_non_alnum),
        MatchMode::PercentEscapeCaseInsensitive,
    ));

    let pct_rfc3986 = utf8_percent_encode(value, RFC3986_UNRESERVED).to_string();
    out.push((
        Zeroizing::new(pct_rfc3986),
        MatchMode::PercentEscapeCaseInsensitive,
    ));

    if value.contains(' ') {
        let mut form_encoded = String::with_capacity(value.len());
        for part in value.split(' ') {
            if !form_encoded.is_empty() {
                form_encoded.push('+');
            }
            for chunk in utf8_percent_encode(part, FORM_URLENCODED_SET) {
                form_encoded.push_str(chunk);
            }
        }
        out.push((
            Zeroizing::new(form_encoded),
            MatchMode::PercentEscapeCaseInsensitive,
        ));
    }

    // 5. JSON-escaped string bodies (`serde_json`, `\/`, Python `ensure_ascii`, HTML-safe `<`/`>`/`&`)
    if let Ok(json_str) = serde_json::to_string(value) {
        let json_str = Zeroizing::new(json_str);
        if json_str.len() >= 2 {
            let std_body = &json_str[1..json_str.len() - 1];
            let ensure_ascii_body = Zeroizing::new(json_escape_non_ascii(std_body));

            let mut json_bodies: Vec<Zeroizing<String>> = Vec::with_capacity(8);
            json_bodies.push(Zeroizing::new(std_body.to_owned()));
            if ensure_ascii_body.as_str() != std_body {
                json_bodies.push(ensure_ascii_body.clone());
            }

            if std_body.contains('<') || std_body.contains('>') || std_body.contains('&') {
                json_bodies.push(Zeroizing::new(json_escape_html_chars(std_body)));
                if ensure_ascii_body.as_str() != std_body {
                    json_bodies.push(Zeroizing::new(json_escape_html_chars(&ensure_ascii_body)));
                }
            }

            let slash_variants: Vec<Zeroizing<String>> = json_bodies
                .iter()
                .filter(|b| b.contains('/'))
                .map(|b| Zeroizing::new(b.replace('/', "\\/")))
                .collect();
            json_bodies.extend(slash_variants);

            for body in json_bodies {
                out.push((body, MatchMode::JsonUnicodeEscapeCaseInsensitive));
            }
        }
    }

    // Sort longest-first and deduplicate identical `(pattern, match_mode)` pairs.
    out.sort_by(|a, b| {
        b.0.len()
            .cmp(&a.0.len())
            .then_with(|| a.0.as_str().cmp(b.0.as_str()))
            .then_with(|| a.1.cmp(&b.1))
    });
    out.dedup_by(|a, b| a.0.as_str() == b.0.as_str() && a.1 == b.1);
    out
}

fn json_escape_non_ascii(body: &str) -> String {
    let mut out = String::with_capacity(body.len());
    let mut utf16_buf = [0u16; 2];
    for ch in body.chars() {
        if ch.is_ascii() {
            out.push(ch);
        } else {
            for unit in &*ch.encode_utf16(&mut utf16_buf) {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{unit:04x}");
            }
        }
    }
    out
}

fn json_escape_html_chars(body: &str) -> String {
    let mut out = String::with_capacity(body.len());
    for ch in body.chars() {
        match ch {
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '&' => out.push_str("\\u0026"),
            other => out.push(other),
        }
    }
    out
}
