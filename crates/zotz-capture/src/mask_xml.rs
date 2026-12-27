//! Values of XML elements named by a known key (`<Password>`, `<wsse:Password Type="...">`, `<AuthToken>`) and of name
//! and value pairs, in attributes (`<param name="password" value="a"/>`) and in elements
//! (`<name>password</name><value>a</value>`), found in any bytes without parsing the document.

use std::collections::HashSet;

use zotz_spec::SensitiveKind;

use crate::mask_detect::{Span, camel_boundary, is_secret_key, key_kind};
use crate::mask_nested::{PAIR_NAMES, PAIR_VALUES, backslashes, is_one_of, is_space, pair_kind, quote_at, string_end};
use crate::mask_text::{is_pin, is_pin_name};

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
    // What the element before this one says about its value, and where this one has to start.
    let mut named: Option<(Named, usize)> = None;
    while let Some(open) = find(data, index, b"<") {
        index = open + 1;
        let mut local = name_at(data, index);
        index += local.len();
        if data.get(index) == Some(&b':') {
            local = name_at(data, index + 1);
            index += 1 + local.len();
        }
        let before = named.take().filter(|(_, at)| *at == open).map(|(named, _)| named);
        let attributes = pair_in_attributes(data, index, spans);
        let Some(content) = content_start(data, index) else {
            continue;
        };
        if let Some(kind) = element_kind(local) {
            index = text_of(data, content, last_comment_end, kind, spans);
            let child = skip_spaces_and_breaks(data, content);
            if index == child && is_secret_key(local) {
                named = Some((Named::Secret(kind), child));
            }
        } else if let Some(by) = before.filter(|_| is_one_of(local, PAIR_VALUES)).or(attributes) {
            let mut found = Vec::new();
            index = text_of(data, content, last_comment_end, by.kind(), &mut found);
            spans.extend(found.into_iter().filter(|span| by.accepts(&data[span.start..span.end])));
        } else if is_one_of(local, PAIR_NAMES) {
            let end = content + data[content..].iter().position(|byte| *byte == b'<').unwrap_or(0);
            let closed = data[end..].starts_with(b"</").then(|| find(data, end, b">")).flatten();
            if let (Some(by), Some(closed)) = (Named::by(data[content..end].trim_ascii()), closed) {
                named = Some((by, skip_spaces_and_breaks(data, closed + 1)));
                index = closed + 1;
            }
        }
    }
}

/// What a name says about the value of its pair.
#[derive(Clone, Copy)]
enum Named {
    Secret(SensitiveKind),
    Pin,
}

impl Named {
    fn by(name: &[u8]) -> Option<Self> {
        if name.len() > MAX_NAME_BYTES {
            return None;
        }
        pair_kind(name)
            .map(Self::Secret)
            .or_else(|| is_pin_name(name).then_some(Self::Pin))
    }

    fn kind(self) -> SensitiveKind {
        match self {
            Self::Secret(kind) => kind,
            Self::Pin => SensitiveKind::Credential,
        }
    }

    fn accepts(self, value: &[u8]) -> bool {
        match self {
            Self::Secret(_) => true,
            Self::Pin => is_pin(value),
        }
    }
}

fn skip_spaces_and_breaks(data: &[u8], mut at: usize) -> usize {
    while data.get(at).copied().is_some_and(is_space) {
        at += 1;
    }
    at
}

/// Adds the value of a tag with a name and a value (`<param name="password" value="a"/>`), given the end of the name of
/// the tag. Without a value in the attributes, returns what a `name` that is a secret says about the text of the element.
fn pair_in_attributes(data: &[u8], name_end: usize, spans: &mut Vec<Span>) -> Option<Named> {
    let mut at = name_end;
    // A `<` is not valid in an attribute: a tag with one was cut before it.
    let tag_end = find(data, name_end, b"<").unwrap_or(data.len());
    let mut by = None;
    let mut of_text = None;
    let mut values = Vec::new();
    while data.get(at).copied().is_some_and(is_space) {
        at = skip_spaces_and_breaks(data, at);
        let mut name = name_at(data, at);
        at += name.len();
        if data.get(at) == Some(&b':') {
            name = name_at(data, at + 1);
            at += 1 + name.len();
        }
        at = skip_spaces_and_breaks(data, at);
        if name.is_empty() || data.get(at) != Some(&b'=') {
            break;
        }
        at = skip_spaces_and_breaks(data, at + 1);
        let level = backslashes(data, at);
        let Some(quote) = quote_at(data, at, level) else { break };
        let start = at + level + 1;
        let end = string_end(&data[..tag_end], start, quote, level).unwrap_or(tag_end);
        let value = &data[start..end];
        if is_one_of(name, PAIR_NAMES) {
            by = by.or_else(|| Named::by(value));
            if name.eq_ignore_ascii_case(b"name") && is_secret_key(value) {
                of_text = by;
            }
        } else if is_one_of(name, PAIR_VALUES) && start < end {
            values.push((start, end));
        }
        at = end + level + 1;
        if at >= tag_end {
            break;
        }
    }
    if values.is_empty() {
        return of_text;
    }
    let by = by?;
    let found = values
        .into_iter()
        .filter(|(start, end)| by.accepts(&data[*start..*end]));
    spans.extend(found.map(|(start, end)| Span {
        start,
        end,
        kind: by.kind(),
    }));
    None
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
    fn a_name_beside_the_value_counts() {
        for (text, expected) in [
            (r#"<param name="password" value="S1"/>"#, &["S1"][..]),
            (
                r#"<tt:SimpleItem tt:Value='S1' Type="a" Name='userPassword' />"#,
                &["S1"],
            ),
            (r#"<param name=\"token\" value=\"S1\"/>"#, &["S1"]),
            ("<item>\n <name>jwt</name>\n <type>a</type><value>x</value></item>", &[]),
            ("<item>\n <name> token </name>\n <Value>S1</Value></item>", &["S1"]),
            (r#"<param name="password">S1</param>"#, &["S1"]),
            ("<Token><Value>S1</Value><Expires>9</Expires></Token>", &["S1"]),
            (
                r#"<param name="pin" value="4821"/><param name="pin" value="13"/>"#,
                &["4821"],
            ),
            (
                "<name>pin</name><value>4821</value><name>pin</name><value>13</value>",
                &["4821"],
            ),
            (r#"<param name="password" value="S1<"#, &["S1"]),
            (r#"<param name="password" value="<a b="c""#, &[]),
            (r#"<param name="mode" value="fast"/><value>1</value>"#, &[]),
            (r#"<a name="login">Sign in</a><div id="password">Help</div>"#, &[]),
            ("<name>password</name>text<value>1</value>", &[]),
        ] {
            assert_eq!(found(text), expected, "{text}");
        }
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
            "<name>key</name>",
            "<name>a</",
            "<a name=\"key\" ",
            "a='b' ",
        ] {
            let data = format!("<{}", piece.repeat(200_000));
            Prefixes::declared_in(data.as_bytes());
            find_xml_values(data.as_bytes(), &mut Vec::new());
        }
        assert!(started.elapsed().as_secs() < 20, "{:?}", started.elapsed());
    }
}
