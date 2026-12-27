//! Values of XML elements named by a known key (`<Password>`, `<wsse:Password Type="...">`, `<AuthToken>`) and of name
//! and value pairs, in attributes (`<param name="password" value="a"/>`) and in elements
//! (`<name>password</name><value>a</value>`), found in any bytes without parsing the document.

use std::collections::HashSet;

use zotz_spec::SensitiveKind;

use crate::mask_detect::{Span, camel_boundary, is_secret_key, key_kind};
use crate::mask_guarded::Guard;
use crate::mask_nested::{
    Mode, PAIR_NAMES, PAIR_VALUES, backslashes, is_one_of, is_space, mode_of, quote_at, string_end,
};

/// Longest element name that is read.
const MAX_NAME_BYTES: usize = 128;

const COMMENT: (&[u8], &[u8]) = (b"<!--", b"-->");
const CDATA: (&[u8], &[u8]) = (b"<![CDATA[", b"]]>");

/// Attribute values that are a setting (`<control name="auth" value="enabled"/>`).
const STATES: &[&str] = &["enabled", "disabled", "true", "false", "on", "off", "yes", "no"];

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

/// Adds the text directly inside each element whose local name is a key, without the space around it, and the values of
/// name and value pairs.
pub(crate) fn find_xml_values(data: &[u8], spans: &mut Vec<Span>) {
    let last_comment_end = rfind(data, COMMENT.1);
    let mut index = 0;
    let mut named: Option<Named> = None;
    // The text of an element that was read and not masked ends here. The scan goes on inside it, because it can hold
    // other elements (a CDATA section that was cut), without reading it again for each of them.
    let mut read = 0;
    while let Some(open) = find(data, index, b"<") {
        index = open + 1;
        if data.get(index) == Some(&b'/') {
            named = named.and_then(Named::closed);
            continue;
        }
        let mut local = name_at(data, index);
        index += local.len();
        if data.get(index) == Some(&b':') {
            local = name_at(data, index + 1);
            index += 1 + local.len();
        }
        if local.is_empty() {
            continue;
        }
        let tag = &data[open + 1..index];
        let of_text = pair_in_attributes(data, index, spans);
        let Some(content) = content_start(data, index) else {
            continue;
        };
        let beside = named.filter(|named| named.depth == 0);
        named = named.map(Named::opened);
        if is_one_of(local, PAIR_VALUES)
            && let Some(by) = beside
        {
            if content >= read {
                let mut found = Vec::new();
                read = add_text(data, content, last_comment_end, by.mode, &mut found);
                index = if found.is_empty() { content } else { read };
                spans.append(&mut found);
            }
            continue;
        }
        if is_one_of(local, PAIR_NAMES) {
            let length = data[content..].iter().position(|byte| *byte == b'<').unwrap_or(0);
            let name = data[content..content + length].trim_ascii();
            let mode = mode_of(name).filter(|_| !is_one_of(local, &["id"]) || is_guarded_or_secret(name));
            // The name of another pair, unless this is the name of the element around it.
            if mode.is_some() || beside.is_some_and(|named| !named.around) {
                named = mode.map(|mode| Named {
                    mode,
                    depth: 1,
                    around: false,
                });
            }
        }
        let own = element_kind(local)
            .map(Mode::Values)
            .or_else(|| Guard::of(local).map(Mode::Guarded));
        if let Some(mode @ Mode::Values(_)) = own {
            index = add_text(data, content, last_comment_end, mode, spans);
        } else if let Some(mode) = own.or(of_text)
            && content >= read
        {
            let mut found = Vec::new();
            read = add_text(data, content, last_comment_end, mode, &mut found);
            // After an attribute, only when the element holds nothing else: `<input name="token">` is never closed.
            let whole = data[read..].strip_prefix(b"</").is_some_and(|end| end.starts_with(tag));
            if !found.is_empty() && (own.is_some() || whole) {
                spans.append(&mut found);
                index = read;
            } else {
                index = content;
            }
        }
        let secret = is_secret_key(local) || matches!(own, Some(Mode::Guarded(_)));
        if let Some(mode) = own.filter(|_| secret).or(of_text) {
            named = Some(Named {
                mode,
                depth: 0,
                around: true,
            });
        }
    }
}

/// What a name says about the elements that follow it, until the element around them ends.
#[derive(Clone, Copy)]
struct Named {
    mode: Mode,
    /// Elements open between the name and here.
    depth: usize,
    /// It is the name of the element around, not of one beside the value.
    around: bool,
}

impl Named {
    fn opened(self) -> Self {
        Self {
            depth: self.depth + 1,
            ..self
        }
    }

    fn closed(self) -> Option<Self> {
        let depth = self.depth.checked_sub(1)?;
        Some(Self { depth, ..self })
    }
}

/// [`text_of`] for the values that are masked in `mode`.
fn add_text(data: &[u8], index: usize, last_comment_end: Option<usize>, mode: Mode, spans: &mut Vec<Span>) -> usize {
    let mut found = Vec::new();
    let end = text_of(data, index, last_comment_end, SensitiveKind::Credential, &mut found);
    spans.extend(found.into_iter().filter_map(|span| {
        let kind = mode.kind_of(&data[span.start..span.end])?;
        Some(Span { kind, ..span })
    }));
    end
}

/// Whether the name is of a secret and not of something like a user, which names other things too.
fn is_guarded_or_secret(name: &[u8]) -> bool {
    is_secret_key(name) || Guard::of(name).is_some()
}

fn skip_blank(data: &[u8], mut at: usize) -> usize {
    while data.get(at).copied().is_some_and(is_space) {
        at += 1;
    }
    at
}

/// Adds the value of a tag with a name and a value (`<param name="password" value="a"/>`), given the end of the name of
/// the tag. Without a value in the attributes, returns what the name of a secret says about what the element holds.
fn pair_in_attributes(data: &[u8], name_end: usize, spans: &mut Vec<Span>) -> Option<Mode> {
    let mut at = name_end;
    // A `<` is not valid in an attribute: a tag with one was cut before it.
    let tag_end = find(data, name_end, b"<").unwrap_or(data.len());
    let data = &data[..tag_end];
    let mut by = None;
    let mut of_text = None;
    let mut values = Vec::new();
    while data.get(at).copied().is_some_and(is_space) {
        at = skip_blank(data, at);
        let mut name = name_at(data, at);
        at += name.len();
        if data.get(at) == Some(&b':') {
            name = name_at(data, at + 1);
            at += 1 + name.len();
        }
        if name.is_empty() {
            break;
        }
        let separator = skip_blank(data, at);
        if data.get(separator) != Some(&b'=') {
            // An attribute without a value (`disabled`).
            continue;
        }
        at = skip_blank(data, separator + 1);
        let level = backslashes(data, at);
        let Some(quote) = quote_at(data, at, level) else { break };
        let start = at + level + 1;
        let end = string_end(data, start, quote, level).unwrap_or(tag_end);
        let value = &data[start..end];
        if is_one_of(name, PAIR_NAMES) {
            let secret = is_guarded_or_secret(value);
            // An `id` names the element too (`<button id="login" value="Sign in">`).
            let mode = mode_of(value).filter(|_| secret || !name.eq_ignore_ascii_case(b"id"));
            by = by.or(mode);
            if secret && (name.eq_ignore_ascii_case(b"name") || name.eq_ignore_ascii_case(b"key")) {
                of_text = by;
            }
        } else if is_one_of(name, PAIR_VALUES) && start < end {
            values.push((start, end));
        }
        at = end + level + 1;
    }
    if values.is_empty() {
        return of_text;
    }
    let by = by?;
    spans.extend(values.into_iter().filter_map(|(start, end)| {
        let value = &data[start..end];
        let kind = by.kind_of(value).filter(|_| !is_one_of(value, STATES))?;
        Some(Span { start, end, kind })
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
            (
                "<name>password</name>\\n<!-- a --><type>b</type><value>S1</value>",
                &["S1"],
            ),
            ("<item><name>password</name></item><value>1</value>", &[]),
            ("<name>token</name><name>mode</name><value>1</value>", &[]),
            ("<key>password</key><value>S1</value>", &["password", "S1"]),
            (
                r#"<entry key="password">S1</entry><input name="token">Text</b>"#,
                &["S1"],
            ),
            (r#"<property name="password"><value>S1</value></property>"#, &["S1"]),
            (r#"<input disabled name="password" value="S1">"#, &["S1"]),
            ("<Token><Type>a</Type><Value>S1</Value></Token>", &["S1"]),
            ("<pin><![CDATA[13\n<Password>S1</Password>", &["S1"]),
            ("<input name=\"token\"><![CDATA[x\n<Password>S1</Password>", &["S1"]),
            ("<id>login</id><text>Welcome</text>", &[]),
            ("<pin>4821</pin><pin>13</pin><key1>S1</key1>", &["4821", "S1"]),
            (
                r#"<control name="auth" value="enabled"/><button id="login" value="Go">"#,
                &[],
            ),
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
            "<pin><![CDATA[",
            "<b name=\"token\"><![CDATA[",
            "<name>token</name><value><!--",
            "a='b' ",
        ] {
            let data = format!("<{}", piece.repeat(200_000));
            Prefixes::declared_in(data.as_bytes());
            find_xml_values(data.as_bytes(), &mut Vec::new());
        }
        assert!(started.elapsed().as_secs() < 20, "{:?}", started.elapsed());
    }
}
