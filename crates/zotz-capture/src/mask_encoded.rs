//! Percent-encoded text (`password%3Da`, `%22password%22%3A%5B%22a%22%5D`) and names with the codes of JSON
//! (`"pass\u0077ord"`): decoded, so that the other detectors read it.

use crate::mask_nested::backslashes;

/// How many times a text can be encoded (`password%253Da`).
pub(crate) const MAX_DEPTH: usize = 2;

/// A decoded text and what it takes to find its bytes in the original.
pub(crate) struct Decoded {
    pub text: Vec<u8>,
    start: usize,
    /// The text has [`NOT_A_LINE`] before what was decoded.
    marked: bool,
    /// The places in the text that were codes, and how many bytes the original has more than the text after each.
    codes: Vec<(usize, usize)>,
}

/// Goes before a text that does not start a line in the original, so that a key at its start does not open one
/// (`key%20features`). It can be part of a name.
const NOT_A_LINE: u8 = b'-';

impl Decoded {
    /// The length of the mark at the start of the text; `outer` is the one of the text it was decoded from.
    pub(crate) fn mark(&self, outer: usize) -> usize {
        match self.start {
            0 => outer,
            _ => usize::from(self.marked),
        }
    }

    /// The next byte of the text is a code, `longer` bytes longer in the original.
    fn add_code(&mut self, longer: usize) {
        let before = self.codes.last().map_or(0, |(_, longer)| *longer);
        self.codes.push((self.text.len(), before + longer));
    }

    /// The original range of a range of the text.
    pub(crate) fn original(&self, start: usize, end: usize) -> (usize, usize) {
        let place = |at: usize| {
            let codes = self.codes.partition_point(|(code, _)| *code < at);
            let longer = codes.checked_sub(1).map_or(0, |last| self.codes[last].1);
            self.start + at.saturating_sub(usize::from(self.marked)) + longer
        };
        (place(start), place(end))
    }
}

fn is_part(byte: u8) -> bool {
    byte > b' ' && !b"&\"'<>".contains(&byte)
}

/// The byte that a code at `index` stands for.
fn code_at(data: &[u8], index: usize) -> Option<u8> {
    let digit = |at: usize| char::from(*data.get(at)?).to_digit(16);
    if data[index] != b'%' {
        return None;
    }
    u8::try_from(digit(index + 1)? * 16 + digit(index + 2)?).ok()
}

/// Decodes each run of bytes without spaces, quotes, `&`, `<` and `>` that has a code. A `+` is a space.
pub(crate) fn decode_runs(data: &[u8]) -> Vec<Decoded> {
    let mut runs = Vec::new();
    let mut start = 0;
    while start < data.len() {
        let length = data[start..].iter().take_while(|byte| is_part(**byte)).count();
        let end = start + length;
        if (start..end).any(|index| code_at(&data[..end], index).is_some()) {
            let marked = start > 0 && data[start - 1] != b'\n';
            let mut decoded = Decoded {
                text: Vec::with_capacity(length + 1),
                start,
                marked,
                codes: Vec::new(),
            };
            decoded.text.extend(marked.then_some(NOT_A_LINE));
            let mut index = start;
            while index < end {
                let code = code_at(&data[..end], index);
                if code.is_some() {
                    decoded.add_code(2);
                }
                decoded.text.push(match data[index] {
                    b'+' => b' ',
                    byte => code.unwrap_or(byte),
                });
                index += if code.is_some() { 3 } else { 1 };
            }
            runs.push(decoded);
        }
        start = end + 1;
    }
    runs
}

/// The letter, digit or `_` that `\u0077` at `index` stands for and the length of the code. In a document inside a string
/// the code has more backslashes.
fn name_code_at(data: &[u8], index: usize) -> Option<(u8, usize)> {
    let slashes = backslashes(data, index);
    let digits = data.get(index + slashes + 1..index + slashes + 5)?;
    if slashes == 0 || data[index + slashes] != b'u' || !digits.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    let byte = u8::from_str_radix(std::str::from_utf8(digits).ok()?, 16).ok()?;
    (byte.is_ascii_alphanumeric() || byte == b'_').then_some((byte, slashes + 5))
}

/// Decodes the codes of letters, digits and `_` in all of `data`; `None` when it has none. The other codes stay, so the
/// quotes and brackets are the same.
pub(crate) fn decode_names(data: &[u8]) -> Option<Decoded> {
    let mut decoded = Decoded {
        text: Vec::new(),
        start: 0,
        marked: false,
        codes: Vec::new(),
    };
    let mut index = 0;
    let mut copied = 0;
    while index < data.len() {
        if data[index] != b'\\' {
            index += 1;
            continue;
        }
        let Some((byte, length)) = name_code_at(data, index) else {
            index += backslashes(data, index);
            continue;
        };
        decoded.text.extend_from_slice(&data[copied..index]);
        decoded.add_code(length - 1);
        decoded.text.push(byte);
        index += length;
        copied = index;
    }
    decoded.text.extend_from_slice(&data[copied..]);
    (!decoded.codes.is_empty()).then_some(decoded)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_range_of_the_text_is_found_in_the_original() {
        let data = b"a%3Db\nx %22c%25+d%4 e";
        let runs = decode_runs(data);
        assert_eq!(runs.len(), 2);
        assert_eq!(runs[0].text, b"a=b");
        assert_eq!(runs[0].original(1, 3), (1, 5));
        assert_eq!(runs[1].text, b"-\"c% d%4");
        assert_eq!(runs[1].original(0, 2), (8, 11));
        assert_eq!(runs[1].original(2, 4), (11, 15));
        assert_eq!(runs[1].original(4, 8), (15, 19));
    }

    #[test]
    fn only_the_codes_of_a_name_are_decoded() {
        let data = br#"{"p\u0061\\u0073s\u0022":"\u006"}"#;
        let decoded = decode_names(data).unwrap();
        assert_eq!(decoded.text, br#"{"pass\u0022":"\u006"}"#);
        assert_eq!(decoded.original(2, 6), (2, 17));
        assert_eq!(decoded.original(6, 7), (17, 18));
        assert!(decode_names(br#"{"a\n":"\u00e9 \\"}"#).is_none());
    }
}
