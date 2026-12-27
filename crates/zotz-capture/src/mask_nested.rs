//! Values inside JSON lists and objects: under a known key (`"password": ["a", "b"]`, `"token": {"value": "a"}`) and in
//! name and value pairs (`{"name": "password", "value": "a"}`). The JSON can be inside a string of another document
//! (`{\"password\": ...}`), cut, or surrounded by other bytes: nothing is parsed as a document.

use zotz_spec::SensitiveKind;

use crate::mask_detect::{AUTH_HEADERS, COOKIE_HEADERS, Span, is_json_literal, is_secret_key};
use crate::mask_guarded::Guard;
use crate::mask_xml::element_kind;

/// Backslashes before each quote: in the document itself, and in a string inside it, once to three times.
const LEVELS: [usize; 4] = [0, 1, 3, 7];

/// Deepest list or object that is read as one. Below it everything is a value.
const MAX_NESTING: usize = 512;

/// Longest name read before a list or an object.
const MAX_NAME_BYTES: usize = 128;

/// Entries that carry the value in an object named by a key that has other uses (`"key": {"id": "a", "size": 2}`).
const VALUE_NAMES: &[&str] = &["value", "values", "val", "data", "text", "content", "name", "id"];
/// Entries with the name and with the value in a pair.
pub(crate) const PAIR_NAMES: &[&str] = &[
    "name",
    "key",
    "id",
    "field",
    "param",
    "parameter",
    "attribute",
    "property",
];
pub(crate) const PAIR_VALUES: &[&str] = &["value", "values", "val", "data", "text", "content"];

/// What is masked in a list or an object.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mode {
    /// Only what its own names say.
    Named,
    /// The items of a list and the entries in [`VALUE_NAMES`].
    Values(SensitiveKind),
    /// The same, when they look like the value of the key.
    Guarded(Guard),
    /// Every string and number, at any depth.
    All(SensitiveKind),
}

impl Mode {
    /// The class of a value that is masked in this mode.
    pub(crate) fn kind_of(self, value: &[u8]) -> Option<SensitiveKind> {
        match self {
            Self::Named => None,
            Self::Values(kind) | Self::All(kind) => Some(kind),
            Self::Guarded(guard) => guard.accepts(value).then_some(SensitiveKind::Credential),
        }
    }
}

struct Frame {
    object: bool,
    mode: Mode,
    /// The key of the entry being read, and whether its separator was seen.
    key: Option<(usize, usize)>,
    after_separator: bool,
    /// For a pair: what its name says about the value, and the values seen.
    pair: Option<Mode>,
    pair_values: Vec<(usize, usize)>,
}

impl Frame {
    fn new(object: bool, mode: Mode) -> Self {
        Self {
            object,
            mode,
            key: None,
            after_separator: false,
            pair: None,
            pair_values: Vec::new(),
        }
    }

    fn key_in(&self, data: &[u8], names: &[&str]) -> bool {
        self.key.is_some_and(|(start, end)| is_one_of(&data[start..end], names))
    }

    /// The mode of what the current entry holds. `holds_more` is whether it is a list or an object, which can have a
    /// plural name (`"passwords": [...]`; `"tokens": 5` is a count).
    fn inner(&self, data: &[u8], holds_more: bool) -> Mode {
        if matches!(self.mode, Mode::All(_)) {
            return self.mode;
        }
        let own = self.key.and_then(|(start, end)| {
            let name = &data[start..end];
            if holds_more { mode_of_many(name) } else { mode_of(name) }
        });
        let pair = self.pair.filter(|_| self.key_in(data, PAIR_VALUES));
        let inherited = !self.object || self.key_in(data, VALUE_NAMES);
        own.or(pair).unwrap_or(if inherited { self.mode } else { Mode::Named })
    }

    /// A string or a bare word was read.
    fn token(&mut self, data: &[u8], start: usize, end: usize, spans: &mut Vec<Span>) {
        if self.object && !self.after_separator {
            self.key = Some((start, end));
            return;
        }
        if let Some(kind) = self.inner(data, false).kind_of(&data[start..end]) {
            spans.push(Span { start, end, kind });
        }
        if self.object {
            if self.key_in(data, PAIR_NAMES) {
                self.pair = self.pair.or(mode_of(&data[start..end]));
            }
            if self.key_in(data, PAIR_VALUES) {
                self.pair_values.push((start, end));
            }
        }
        self.end_entry();
    }

    fn end_entry(&mut self) {
        self.key = None;
        self.after_separator = false;
    }

    fn close(self, data: &[u8], spans: &mut Vec<Span>) {
        if let Some(mode) = self.pair {
            spans.extend(self.pair_values.into_iter().filter_map(|(start, end)| {
                let kind = mode.kind_of(&data[start..end])?;
                Some(Span { start, end, kind })
            }));
        }
    }
}

pub(crate) fn is_one_of(name: &[u8], names: &[&str]) -> bool {
    names.iter().any(|known| name.eq_ignore_ascii_case(known.as_bytes()))
}

/// What a name says about the list or object it holds; `None` when it is not a known key.
pub(crate) fn mode_of(name: &[u8]) -> Option<Mode> {
    if name.len() > MAX_NAME_BYTES {
        return None;
    }
    if is_one_of(name, AUTH_HEADERS) || is_one_of(name, COOKIE_HEADERS) {
        return Some(Mode::All(SensitiveKind::Credential));
    }
    let Some(kind) = element_kind(name) else {
        return Guard::of(name).map(Mode::Guarded);
    };
    if is_secret_key(name) {
        Some(Mode::All(kind))
    } else {
        // `key1` and `user_2` number other things too.
        (!name.last().is_some_and(u8::is_ascii_digit)).then_some(Mode::Values(kind))
    }
}

/// [`mode_of`] for the name of a list or an object. A plural counts only for secrets: `users` and `keys` name many other
/// things.
fn mode_of_many(name: &[u8]) -> Option<Mode> {
    let singular = name.strip_suffix(b"s").or(name.strip_suffix(b"S"));
    mode_of(name).or_else(|| mode_of(singular?).filter(|mode| matches!(mode, Mode::All(_))))
}

pub(crate) fn is_space(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\r' | b'\n')
}

/// How many backslashes start at `index`.
pub(crate) fn backslashes(data: &[u8], index: usize) -> usize {
    data[index.min(data.len())..]
        .iter()
        .take_while(|byte| **byte == b'\\')
        .count()
}

/// The end of the string that starts at `start`, after its opening `quote` with `level` backslashes before it: where the
/// closing one (its backslashes included) starts. `None` when nothing closes it. In a document inside `level`
/// backslashes, each escaped character takes `level + 1` more of them.
pub(crate) fn string_end(data: &[u8], start: usize, quote: u8, level: usize) -> Option<usize> {
    let mut index = start;
    while index < data.len() {
        let run = backslashes(data, index);
        index += run;
        match data.get(index) {
            // Fewer backslashes: the string around this document ends here.
            Some(byte) if *byte == quote && (run < level || run % (2 * (level + 1)) == level) => {
                return Some(index - run.min(level));
            }
            _ => index += 1,
        }
    }
    None
}

/// The quote of a string at `index`, when it has exactly `level` backslashes before it.
pub(crate) fn quote_at(data: &[u8], index: usize, level: usize) -> Option<u8> {
    let quote = *data.get(index + level)?;
    (matches!(quote, b'"' | b'\'') && backslashes(data, index) == level).then_some(quote)
}

/// Adds the values inside the lists and objects of `data`.
pub(crate) fn find_json_containers(data: &[u8], spans: &mut Vec<Span>) {
    for level in LEVELS {
        let mut index = 0;
        while let Some(offset) = data[index..].iter().position(|byte| matches!(byte, b'{' | b'[')) {
            let open = index + offset;
            index = match mode_at(data, open, level) {
                Some(mode) => walk(data, open, level, mode, spans),
                None => open + 1,
            };
        }
    }
}

/// How to read the list or object that opens at `open`, or `None` when it is not one to read at this level.
fn mode_at(data: &[u8], open: usize, level: usize) -> Option<Mode> {
    let mut first = open + 1;
    while data.get(first).copied().is_some_and(is_space) {
        first += 1;
    }
    let quoted = quote_at(data, first, level).is_some();
    if let Some((name, name_level)) = name_before(data, open)
        && let Some(mode) = mode_of_many(name)
    {
        let same_level = name_level.map_or(quoted || level == 0, |found| found == level);
        return same_level.then_some(mode);
    }
    (data[open] == b'{' && quoted).then_some(Mode::Named)
}

/// The name before `open` (`"name": {`, `name=[`) and the backslashes before its quote, when it has one.
fn name_before(data: &[u8], open: usize) -> Option<(&[u8], Option<usize>)> {
    let trimmed = |mut end: usize| {
        while end > 0 && is_space(data[end - 1]) {
            end -= 1;
        }
        end
    };
    let mut end = trimmed(open);
    let separator = end;
    while end > 0 && matches!(data[end - 1], b':' | b'=' | b'>') && separator - end < 2 {
        end -= 1;
    }
    if end == separator {
        return None;
    }
    end = trimmed(end);
    let level = (end > 0 && matches!(data[end - 1], b'"' | b'\'')).then(|| {
        end -= 1;
        let run = data[..end].iter().rev().take_while(|byte| **byte == b'\\').count();
        end -= run;
        run
    });
    let length = data[..end]
        .iter()
        .rev()
        .take(MAX_NAME_BYTES)
        .take_while(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
        .count();
    Some((&data[end - length..end], level))
}

/// Reads the list or object at `open` and returns where to go on: after it closes, or where it stops being one.
fn walk(data: &[u8], open: usize, level: usize, mode: Mode, spans: &mut Vec<Span>) -> usize {
    let mut frames = vec![Frame::new(data[open] == b'{', mode)];
    let mut index = open + 1;
    // Lists and objects open below the deepest frame.
    let mut deeper = 0usize;
    loop {
        let depth = frames.len();
        let Some(frame) = frames.last_mut() else { break };
        let Some(byte) = data.get(index).copied() else { break };
        match byte {
            b'{' | b'[' => {
                if deeper > 0 || depth == MAX_NESTING {
                    frame.object = false;
                    deeper += 1;
                    index += 1;
                    continue;
                }
                let inner = frame.inner(data, true);
                frame.end_entry();
                frames.push(Frame::new(byte == b'{', inner));
                index += 1;
            }
            b'}' | b']' if deeper > 0 => {
                deeper -= 1;
                index += 1;
            }
            b'}' | b']' => {
                if let Some(frame) = frames.pop() {
                    frame.close(data, spans);
                }
                index += 1;
            }
            b',' => {
                frame.end_entry();
                index += 1;
            }
            b':' | b'=' => {
                frame.after_separator = true;
                index += 1;
            }
            b'"' | b'\'' | b'\\' => {
                let run = backslashes(data, index);
                let quoted = matches!(data.get(index + run), Some(b'"' | b'\''));
                if quoted && run < level {
                    // The end of the string that this document is in.
                    break;
                }
                if !quoted || run != level {
                    // An escaped line break between two entries, or a stray byte.
                    index += run + 1;
                    continue;
                }
                let start = index + level + 1;
                let Some(end) = string_end(data, start, data[index + level], level) else {
                    // Cut: the rest is the string. What comes after can still be another document.
                    frame.token(data, start, data.len(), spans);
                    index = start;
                    break;
                };
                frame.token(data, start, end, spans);
                index = end + backslashes(data, end) + 1;
            }
            _ if is_space(byte) => index += 1,
            _ => {
                let length = data[index..]
                    .iter()
                    .position(|byte| is_space(*byte) || b"{}[],:=\"\\".contains(byte))
                    .unwrap_or(data.len() - index);
                let end = index + length;
                if frame.object && !frame.after_separator || !is_json_literal(&data[index..end]) {
                    frame.token(data, index, end, spans);
                } else {
                    frame.end_entry();
                }
                index = end;
            }
        }
    }
    for frame in frames {
        frame.close(data, spans);
    }
    index.min(data.len())
}
