//! More ways to write a known key and its value in text: quoted or escaped (`\"password\": \"a\"`), with `=>` or a line
//! break between them, a value with spaces and commas on a line of its own, and the credentials of a
//! URL (`scheme://user:password@host`).

use zotz_spec::SensitiveKind;

use crate::mask_detect::{
    CREDENTIAL_KEYS, SERIAL_KEYS, Span, camel_boundary, is_json_literal, is_secret_key, is_word, key_at_end, key_kind,
    skip_spaces, starts_with_ignore_case, value_extent,
};
use crate::mask_nested::{backslashes, is_space, quote_at, string_end};
use crate::mask_xml::Prefixes;

/// Longest text before a key that is read to tell whether the key opens its line.
const MAX_LINE_PREFIX: usize = 128;
/// Longest name of the pair that ends a value with spaces.
const MAX_NAME_BYTES: usize = 64;
/// Most spaces between that name and its separator.
const MAX_PAIR_SPACES: usize = 8;
/// What a longer name can have after a secret key (`password.value=a`).
const VALUE_SUFFIXES: &[&str] = &[".value", ".val", ".text", ".content", ".data"];
const PIN: &str = "pin";
/// Fewest characters of a PIN.
const MIN_PIN: usize = 4;
/// Longest index between a key and its separator (`password[0]=`).
const MAX_INDEX_BYTES: usize = 16;

pub(crate) fn find_text_forms(data: &[u8], prefixes: &Prefixes<'_>, spans: &mut Vec<Span>) {
    find_url_credentials(data, spans);
    find_pins(data, spans);
    let mut index = 0;
    while index < data.len() {
        let Some((length, kind)) = key_at(data, index) else {
            index += 1;
            continue;
        };
        let secret = is_secret_key(&data[index..index + length]);
        let suffix = if secret { value_suffix(data, index + length) } else { 0 };
        let key = Key {
            data,
            start: index,
            end: index + length + suffix,
            kind,
            secret,
        };
        index += length + suffix;
        if prefixes.ends_at(data, key.end) {
            continue;
        }
        let value = key
            .quoted_value()
            .or_else(|| key.line_value())
            .or_else(|| key.folded_value());
        match value {
            Some((start, end)) => {
                spans.push(Span { start, end, kind });
                // Not over a key that ends the value: its own value is still to come.
                let last_key = key_at_end(&data[start..end], CREDENTIAL_KEYS);
                index = last_key.map_or(end, |at| start + at).max(index);
            }
            None => key.command_values(spans),
        }
    }
}

/// The longest known key at `index`, when a word starts there.
fn key_at(data: &[u8], index: usize) -> Option<(usize, SensitiveKind)> {
    let starts =
        data[index].is_ascii_alphabetic() && (index == 0 || !is_word(data[index - 1]) || camel_boundary(data, index));
    if !starts {
        return None;
    }
    let longest = |keys: &[&str]| {
        keys.iter()
            .filter(|key| starts_with_ignore_case(data, index, key))
            .map(|key| key.len())
            .max()
    };
    longest(CREDENTIAL_KEYS)
        .map(|length| (length, SensitiveKind::Credential))
        .or_else(|| longest(SERIAL_KEYS).map(|length| (length, SensitiveKind::Serial)))
}

/// The length of the [`VALUE_SUFFIXES`] that ends a name at `index`.
fn value_suffix(data: &[u8], index: usize) -> usize {
    VALUE_SUFFIXES
        .iter()
        .filter(|suffix| starts_with_ignore_case(data, index, suffix))
        .map(|suffix| suffix.len())
        .find(|length| !data.get(index + length).copied().is_some_and(is_word))
        .unwrap_or(0)
}

/// Whether the value of a `pin` is a secret, and not the number or name of a pin of a chip (`13`, `GPIO13`, `PB_12`) or
/// what it does (`output`).
pub(crate) fn is_pin(value: &[u8]) -> bool {
    let letters = value.iter().take_while(|byte| !byte.is_ascii_digit()).count();
    let number = &value[letters..];
    value.len() >= MIN_PIN && !number.is_empty() && !(number.len() < 3 && number.iter().all(u8::is_ascii_digit))
}

/// Whether the name is `pin`, or ends with it as a word (`user_pin`, `userPin`).
pub(crate) fn is_pin_name(name: &[u8]) -> bool {
    let Some(at) = name.len().checked_sub(PIN.len()) else {
        return false;
    };
    name[at..].eq_ignore_ascii_case(PIN.as_bytes()) && (at == 0 || !is_word(name[at - 1]) || camel_boundary(name, at))
}

/// `PIN=1234`, `"pin": "1234"`. The word has other uses, so the value has to look like one.
fn find_pins(data: &[u8], spans: &mut Vec<Span>) {
    let mut index = 0;
    while index < data.len() {
        let end = index + PIN.len();
        if !starts_with_ignore_case(data, index, PIN)
            || index > 0 && is_word(data[index - 1]) && !camel_boundary(data, index)
        {
            index += 1;
            continue;
        }
        let kind = SensitiveKind::Credential;
        let key = Key {
            data,
            start: index,
            end,
            kind,
            secret: false,
        };
        let value = key.quoted_value().or_else(|| {
            let (start, _) = key.plain_start()?;
            value_extent(data, start)
        });
        if let Some((start, end)) = value.filter(|(start, end)| is_pin(&data[*start..*end])) {
            spans.push(Span { start, end, kind });
        }
        index = end;
    }
}

struct Key<'a> {
    data: &'a [u8],
    start: usize,
    end: usize,
    kind: SensitiveKind,
    secret: bool,
}

impl Key<'_> {
    fn value(&self, start: usize, end: usize) -> Option<(usize, usize)> {
        (start < end).then_some((start, end))
    }

    /// `"password" : "a"`, with line breaks around the separator and with the quotes of a document inside a string.
    fn quoted_value(&self) -> Option<(usize, usize)> {
        let data = self.data;
        let level = backslashes(data, self.end);
        quote_at(data, self.end, level)?;
        let separator = skip_blank(data, self.end + level + 1);
        let start = skip_blank(data, after_separator(data, separator)?);
        if let Some(quote) = quote_at(data, start, level) {
            let start = start + level + 1;
            let end = string_end(data, start, quote, level).unwrap_or(data.len());
            return self.value(start, end);
        }
        let length = data[start..]
            .iter()
            .position(|byte| is_space(*byte) || *byte < b' ' || b"{}[],;&\"'\\".contains(byte))
            .unwrap_or(data.len() - start);
        let end = start + length;
        self.value(start, end).filter(|_| !is_json_literal(&data[start..end]))
    }

    /// Where the value starts in `password: a`, `password = a`, `password => a` and `password[0]=a`, and whether the
    /// separator is a colon.
    fn plain_start(&self) -> Option<(usize, bool)> {
        let data = self.data;
        let mut at = self.end;
        if data.get(at) == Some(&b'[') {
            let length = data[at + 1..]
                .iter()
                .take(MAX_INDEX_BYTES)
                .take_while(|byte| byte.is_ascii_alphanumeric())
                .count();
            if data.get(at + 1 + length) == Some(&b']') {
                at += length + 2;
            }
        }
        let separator = skip_spaces(data, at);
        let start = after_separator(data, separator)?;
        Some((skip_spaces(data, start), data[separator] == b':'))
    }

    /// A value that is not quoted, up to a delimiter; when the key opens its line, up to the end of the line or to the
    /// next pair.
    fn line_value(&self) -> Option<(usize, usize)> {
        let data = self.data;
        let (start, colon) = self.plain_start()?;
        let (inner, end) = value_extent(data, start)?;
        if inner != start || is_json_literal(&data[start..end]) {
            return self.value(inner, end).filter(|_| inner != start);
        }
        let opens = self
            .line_prefix()
            .is_some_and(|prefix| self.secret || !prefix.contains(&b' '));
        let whole = (self.kind == SensitiveKind::Credential && opens)
            .then(|| self.end_of_line_value(start, colon))
            .flatten();
        self.value(start, whole.map_or(end, |whole| whole.max(end)))
    }

    /// What comes before the key on its line, when it is only names, each followed by a colon (`X-Api-Key:`,
    /// `httpAuth: user:`).
    fn line_prefix(&self) -> Option<&[u8]> {
        let before = &self.data[self.start.saturating_sub(MAX_LINE_PREFIX)..self.start];
        let line = before
            .iter()
            .rposition(|byte| *byte < b' ' && *byte != b'\t')
            .map(|at| at + 1);
        let prefix = match line {
            Some(at) => &before[at..],
            None if before.len() == self.start => before,
            None => return None,
        };
        let prefix = prefix.trim_ascii_start();
        let only_names = prefix.iter().enumerate().all(|(at, byte)| match byte {
            b' ' | b'\t' => matches!(prefix[at - 1], b':' | b' ' | b'\t'),
            b':' | b'.' | b'_' | b'-' => true,
            _ => is_word(*byte),
        });
        only_names.then_some(prefix)
    }

    fn end_of_line_value(&self, start: usize, colon: bool) -> Option<usize> {
        let data = self.data;
        let line = data[start..]
            .iter()
            .position(|byte| *byte < b' ' && *byte != b'\t')
            .map_or(data.len(), |offset| start + offset);
        let first_word = data[start..line]
            .split(|byte| matches!(byte, b' ' | b'\t'))
            .next()
            .unwrap_or_default();
        // `auth: user: bob`: the value of the second key is not this one's.
        if matches!(first_word.last(), Some(b':' | b'=')) && key_at_end(first_word, CREDENTIAL_KEYS).is_some() {
            return None;
        }
        let spaces = colon || self.secret;
        let mut end = start;
        while end < line {
            let byte = data[end];
            let space = matches!(byte, b' ' | b'\t');
            if space && !spaces || !self.secret && b"\"'{}[]()".contains(&byte) {
                break;
            }
            let delimiter = space || matches!(byte, b',' | b';' | b'&');
            if end == start && names_a_key(&data[start..line]) || delimiter && pair_at(&data[end + 1..line]) {
                break;
            }
            end += 1;
        }
        let kept = data[start..end]
            .iter()
            .rposition(|byte| !b" \t,;&\"'}])".contains(byte))?;
        Some(start + kept + 1)
    }

    /// `password:` at the end of a line and the value on the next one, which starts with a space.
    fn folded_value(&self) -> Option<(usize, usize)> {
        let data = self.data;
        if !self.secret || self.line_prefix().is_none() || data.get(self.end) != Some(&b':') {
            return None;
        }
        let mut at = skip_spaces(data, self.end + 1);
        at += usize::from(data.get(at) == Some(&b'\r'));
        if data.get(at) != Some(&b'\n') {
            return None;
        }
        let start = skip_spaces(data, at + 1);
        let end = data[start..]
            .iter()
            .position(|byte| *byte < b' ' && *byte != b'\t')
            .map_or(data.len(), |offset| start + offset);
        let line = data[start..end].trim_ascii_end();
        if start == at + 1 || pair_at(line) || line.ends_with(b":") {
            return None;
        }
        self.value(start, start + line.len())
    }

    /// `PASS a b` (the password goes to the end of the line) and `LOGIN user password`, also after the tag of IMAP.
    fn command_values(&self, spans: &mut Vec<Span>) {
        let data = self.data;
        let name = &data[self.start..self.end];
        if !matches!(name, b"PASS" | b"LOGIN") || data.get(self.end) != Some(&b' ') {
            return;
        }
        let before = &data[self.start.saturating_sub(MAX_LINE_PREFIX)..self.start];
        let line = before
            .iter()
            .rposition(|byte| *byte < b' ')
            .map_or(before, |at| &before[at + 1..]);
        let tagged = line.len() > 1 && line.ends_with(b" ") && line[..line.len() - 1].iter().all(|byte| is_word(*byte));
        if !(line.is_empty() || tagged && name == b"LOGIN") {
            return;
        }
        let start = self.end + 1;
        let end = data[start..]
            .iter()
            .position(|byte| *byte < b' ')
            .map_or(data.len(), |offset| start + offset);
        let mut add = |from: usize, to: usize| {
            if from < to {
                let (start, end, kind) = (from, to, self.kind);
                spans.push(Span { start, end, kind });
            }
        };
        if name == b"PASS" {
            if !data[start..end].contains(&b'=') {
                add(start, end);
            }
            return;
        }
        let mut words = Vec::new();
        let mut at = start;
        while at < end && words.len() < 3 {
            let quoted = data[at] == b'"';
            let from = at + usize::from(quoted);
            let to = if quoted {
                string_end(&data[..end], from, b'"', 0).unwrap_or(end)
            } else {
                let length = data[from..end].iter().position(|byte| *byte == b' ');
                length.map_or(end, |length| from + length)
            };
            words.push((from, to));
            at = to + usize::from(quoted) + 1;
        }
        if let [(user, user_end), (password, password_end)] = words[..]
            && !data[user..user_end].contains(&b'=')
        {
            add(user, user_end);
            add(password, password_end);
        }
    }
}

/// After `:`, `=`, `=>` or `:=`.
fn after_separator(data: &[u8], at: usize) -> Option<usize> {
    match (data.get(at)?, data.get(at + 1)) {
        (b'=', Some(b'>')) | (b':', Some(b'=')) => Some(at + 2),
        (b':' | b'=', _) => Some(at + 1),
        _ => None,
    }
}

fn skip_blank(data: &[u8], mut at: usize) -> usize {
    while data.get(at).copied().is_some_and(is_space) {
        at += 1;
    }
    at
}

/// The name at the start of `text` when a separator follows it (`mode=`, `mode: `, `"mode": `).
fn pair_name(text: &[u8]) -> Option<&[u8]> {
    let quoted = usize::from(text.first() == Some(&b'"'));
    let text = &text[quoted..];
    let length = text
        .iter()
        .take(MAX_NAME_BYTES)
        .take_while(|byte| is_word(**byte) || matches!(byte, b'_' | b'-' | b'.'))
        .count();
    let after = &text[length..];
    let after = &after[usize::from(quoted == 1 && after.first() == Some(&b'"'))..];
    // Bounded: this runs at each space of a value.
    let spaces = after
        .iter()
        .take(MAX_PAIR_SPACES)
        .take_while(|byte| **byte == b' ')
        .count();
    let separator = &after[spaces..];
    let is_pair = match separator.first() {
        // `a b = c` is a value with spaces, unless `b` is a key.
        Some(b'=' | b':') if spaces > 0 => key_kind(&text[..length]).is_some(),
        Some(b'=') => true,
        // `12:30` and `a:b` are values, not pairs.
        Some(b':') => after.get(1).is_none_or(|byte| b" \t\"'".contains(byte)),
        _ => false,
    };
    (length > 0 && is_pair).then_some(&text[..length])
}

fn pair_at(text: &[u8]) -> bool {
    pair_name(text).is_some()
}

fn names_a_key(text: &[u8]) -> bool {
    pair_name(text).is_some_and(|name| key_kind(name).is_some())
}

/// `scheme://user:password@host`, with the slashes of a JSON string too (`:\/\/`).
fn find_url_credentials(data: &[u8], spans: &mut Vec<Span>) {
    let mut index = 0;
    while index < data.len() {
        let slashes = [&b"://"[..], br":\/\/"]
            .into_iter()
            .find(|slashes| data[index..].starts_with(slashes));
        let Some(slashes) = slashes.filter(|_| index > 0 && is_word(data[index - 1])) else {
            index += 1;
            continue;
        };
        let start = index + slashes.len();
        let end = data[start..]
            .iter()
            .position(|byte| *byte <= b' ' || b"/?#\"'<>\\`".contains(byte))
            .map_or(data.len(), |offset| start + offset);
        index = start;
        let Some(at) = data[start..end].iter().rposition(|byte| *byte == b'@') else {
            continue;
        };
        let at = start + at;
        let colon = data[start..at]
            .iter()
            .position(|byte| *byte == b':')
            .map_or(at, |offset| start + offset);
        for (start, end) in [(start, colon), (colon + 1, at)] {
            if start < end {
                let kind = SensitiveKind::Credential;
                spans.push(Span { start, end, kind });
            }
        }
        index = at;
    }
}
