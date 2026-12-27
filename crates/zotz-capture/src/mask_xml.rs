//! Values of XML elements named by a known key (`<Password>`, `<wsse:Password Type="...">`, `<AuthToken>`), found in any
//! bytes without parsing the document.

use std::collections::HashSet;

use zotz_spec::SensitiveKind;

use crate::mask_detect::{Span, camel_boundary, key_kind};

/// Longest element name that is read.
const MAX_NAME_BYTES: usize = 128;

const COMMENT: (&[u8], &[u8]) = (b"<!--", b"-->");
const CDATA: (&[u8], &[u8]) = (b"<![CDATA[", b"]]>");

const DECLARATION: &[u8] = b"xmlns:";

/// The namespace prefixes that the data declares (`xmlns:auth="..."`). In `<auth:Body>` such a prefix is not a key with
/// the value `Body`.
pub(crate) struct Prefixes<'a>(HashSet<&'a [u8]>);

impl<'a> Prefixes<'a> {
    pub(crate) fn declared_in(data: &'a [u8]) -> Self {
        let mut declared = HashSet::new();
        let mut from = 0;
        while let Some(at) = find(data, from, DECLARATION) {
            from = at + DECLARATION.len();
            declared.insert(name_at(data, from));
        }
        Self(declared)
    }

    /// Whether the word that ends at `end` is a prefix in the name of a tag: `<auth:` when it is declared, `</auth:`
    /// always, and `xmlns:auth=` itself.
    pub(crate) fn ends_at(&self, data: &[u8], end: usize) -> bool {
        let separator = data.get(end);
        if !matches!(separator, Some(b':' | b'=')) {
            return false;
        }
        let length = data[..end]
            .iter()
            .rev()
            .take(MAX_NAME_BYTES)
            .take_while(|byte| is_name(**byte))
            .count();
        let before = &data[..end - length];
        if separator == Some(&b'=') {
            return before.ends_with(DECLARATION);
        }
        before.ends_with(b"</") || (before.ends_with(b"<") && self.0.contains(&data[end - length..end]))
    }
}

/// A byte of an element name or of its prefix, without the `:` between them.
fn is_name(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.')
}

fn name_at(data: &[u8], start: usize) -> &[u8] {
    let length = data[start..]
        .iter()
        .take(MAX_NAME_BYTES)
        .take_while(|byte| is_name(**byte))
        .count();
    &data[start..start + length]
}

/// Adds the text directly inside each element whose local name is a key, without the space around it.
pub(crate) fn find_xml_values(data: &[u8], spans: &mut Vec<Span>) {
    let last_comment_end = rfind(data, COMMENT.1);
    let mut index = 0;
    while let Some(open) = find(data, index, b"<") {
        index = open + 1;
        let mut local = name_at(data, index);
        index += local.len();
        if data.get(index) == Some(&b':') {
            local = name_at(data, index + 1);
            index += 1 + local.len();
        }
        if let Some(kind) = element_kind(local)
            && let Some(content) = content_start(data, index)
        {
            index = text_of(data, content, last_comment_end, kind, spans);
        }
    }
}

/// The class of the key that the name is or ends with, as in `Password`, `new_password`, `user.password`, `AuthToken`
/// and `Password1`.
pub(crate) fn element_kind(name: &[u8]) -> Option<SensitiveKind> {
    let number = name
        .iter()
        .rev()
        .take_while(|byte| byte.is_ascii_digit() || matches!(byte, b'_' | b'-'))
        .count();
    let name = &name[..name.len() - number];
    key_kind(name).or_else(|| {
        (1..name.len())
            .filter(|at| name[at - 1] == b'.' || camel_boundary(name, *at))
            .find_map(|at| key_kind(&name[at..]))
    })
}

/// Where the content starts, given the end of the name; `None` for an empty element or something that is not a tag. A
/// `<` is not valid inside a tag, not even between quotes, so the scan never goes past the next one.
fn content_start(data: &[u8], name_end: usize) -> Option<usize> {
    if !matches!(data.get(name_end), Some(b'>' | b' ' | b'\t' | b'\r' | b'\n')) {
        return None;
    }
    let mut quote = None;
    for (offset, byte) in data[name_end..].iter().enumerate() {
        match (quote, byte) {
            (_, b'<') => return None,
            (Some(open), _) if open == *byte => quote = None,
            (Some(_), _) => {}
            (None, b'"' | b'\'') => quote = Some(*byte),
            (None, b'>') if data[name_end + offset - 1] == b'/' => return None,
            (None, b'>') => return Some(name_end + offset + 1),
            _ => {}
        }
    }
    None
}

/// Adds the text and the CDATA sections from `index` to the next tag and returns where it stopped. Text that no closing
/// tag ends (data that was cut, or `<password>` as a placeholder in a sentence) counts up to the end of its line.
fn text_of(
    data: &[u8],
    mut index: usize,
    last_comment_end: Option<usize>,
    kind: SensitiveKind,
    spans: &mut Vec<Span>,
) -> usize {
    while index < data.len() {
        let rest = &data[index..];
        if rest.starts_with(COMMENT.0) {
            let body = index + COMMENT.0.len();
            if last_comment_end.is_none_or(|last| last < body) {
                return body;
            }
            index = find(data, body, COMMENT.1).map_or(data.len(), |end| end + COMMENT.1.len());
        } else if rest.starts_with(CDATA.0) {
            let start = index + CDATA.0.len();
            let close = find(data, start, CDATA.1);
            push_trimmed(data, start, close.unwrap_or(data.len()), kind, spans);
            index = close.map_or(data.len(), |end| end + CDATA.1.len());
        } else if rest[0] == b'<' {
            break;
        } else {
            let end = find(data, index, b"<").unwrap_or(data.len());
            let markup = &data[end..];
            let closed = markup.starts_with(b"</") || markup.starts_with(b"<!");
            let text_end = if closed { end } else { line_end(data, index, end) };
            push_trimmed(data, index, text_end, kind, spans);
            index = end;
        }
    }
    index
}

/// The end of the first line with text between `start` and `end`.
fn line_end(data: &[u8], start: usize, end: usize) -> usize {
    let text = &data[start..end];
    let blank = text.len() - text.trim_ascii_start().len();
    text[blank..]
        .iter()
        .position(|byte| matches!(byte, b'\r' | b'\n'))
        .map_or(end, |offset| start + blank + offset)
}

fn push_trimmed(data: &[u8], start: usize, end: usize, kind: SensitiveKind, spans: &mut Vec<Span>) {
    let text = &data[start..end];
    let start = start + (text.len() - text.trim_ascii_start().len());
    let end = start + text.trim_ascii().len();
    if start < end {
        spans.push(Span { start, end, kind });
    }
}

fn find(data: &[u8], from: usize, pattern: &[u8]) -> Option<usize> {
    data.get(from..)?
        .windows(pattern.len())
        .position(|window| window == pattern)
        .map(|offset| from + offset)
}

fn rfind(data: &[u8], pattern: &[u8]) -> Option<usize> {
    data.windows(pattern.len()).rposition(|window| window == pattern)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn found(text: &str) -> Vec<&str> {
        let mut spans = Vec::new();
        find_xml_values(text.as_bytes(), &mut spans);
        spans.iter().map(|span| &text[span.start..span.end]).collect()
    }

    #[test]
    fn the_text_of_a_key_element_is_the_value() {
        let text = "<Auth><User>alice</User>\n<wsse:Password Type=\"a>b\">\n s3 cret \n</wsse:Password></Auth>";
        assert_eq!(found(text), ["alice", "s3 cret"]);
        assert_eq!(
            found("<AuthToken>t1</AuthToken><session_token>t2</session_token>"),
            ["t1", "t2"]
        );
        for name in [
            "DeviceSerialNumber",
            "APIToken",
            "WPAKey",
            "oauth2Token",
            "user.password",
            "Password1",
            "pwd_2",
        ] {
            assert_eq!(found(&format!("<{name}>S1</{name}>")), ["S1"], "{name}");
        }
    }

    #[test]
    fn comments_and_cdata_do_not_hide_the_value() {
        assert_eq!(found("<Password><![CDATA[a<b]]></Password>"), ["a<b"]);
        assert_eq!(found("<Password><!-- > -->x<![CDATA[y]]>z</Password>"), ["x", "y", "z"]);
    }

    #[test]
    fn data_that_was_cut_is_masked_to_the_end_of_the_line() {
        assert_eq!(found("<Token>abc"), ["abc"]);
        assert_eq!(found("<Token><![CDATA[abc"), ["abc"]);
        assert!(found("<Token").is_empty());
        assert_eq!(found("<Token><!-- abc <Token>def</Token>"), ["def"]);
        assert_eq!(found("usage: <user> <password> [host]\r\nOK 200\r\n"), ["[host]"]);
        assert_eq!(found("<Password>two\nlines</Password>"), ["two\nlines"]);
    }

    #[test]
    fn other_elements_are_left_alone() {
        let text = "<Monkey>a</Monkey><LoginResponse>b</LoginResponse><Token/><Token a='1' />c<Token> </Token>";
        assert!(found(text).is_empty(), "{:?}", found(text));
        assert!(found("From: <user@example.com> hi, 1 < 2").is_empty());
    }

    #[test]
    fn crafted_text_does_not_make_the_scan_slow() {
        let started = std::time::Instant::now();
        for piece in [
            "aB",
            "<key ",
            "<key \"",
            "<key><!--",
            "<key><![CDATA[",
            "<key>a ",
            "xmlns:",
            "<key:key",
        ] {
            let data = format!("<{}", piece.repeat(200_000));
            Prefixes::declared_in(data.as_bytes());
            find_xml_values(data.as_bytes(), &mut Vec::new());
        }
        assert!(started.elapsed().as_secs() < 20, "{:?}", started.elapsed());
    }
}
