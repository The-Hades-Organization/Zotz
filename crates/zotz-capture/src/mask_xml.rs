//! Values of XML elements named by a known key (`<Password>`, `<wsse:Password Type="...">`, `<AuthToken>`), found in any
//! bytes without parsing the document.

use zotz_spec::SensitiveKind;

use crate::mask_detect::{Span, camel_boundary, key_kind};

/// Longest start tag that is read, so that an unclosed quote does not make the scan quadratic.
const MAX_TAG_BYTES: usize = 4096;

/// Adds the text directly inside each element whose local name is a key, without the space around it.
pub(crate) fn find_xml_values(data: &[u8], spans: &mut Vec<Span>) {
    let mut index = 0;
    while let Some(open) = find(data, index, b"<") {
        index = open + 1;
        let length = data[index..]
            .iter()
            .take_while(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.' | b':'))
            .count();
        let name = &data[index..index + length];
        let local = name.rsplit(|byte| *byte == b':').next().unwrap_or(name);
        if let (Some(kind), Some(content)) = (element_kind(local), content_start(data, index + length)) {
            index = text_of(data, content, kind, spans);
        }
    }
}

/// The class of the key that the name is or ends with, as in `Password`, `new_password` and `AuthToken`.
fn element_kind(name: &[u8]) -> Option<SensitiveKind> {
    key_kind(name).or_else(|| {
        (1..name.len())
            .filter(|at| camel_boundary(name, *at))
            .find_map(|at| key_kind(&name[at..]))
    })
}

/// Where the content starts, given the end of the name; `None` for an empty element or something that is not a tag.
fn content_start(data: &[u8], name_end: usize) -> Option<usize> {
    if !matches!(data.get(name_end), Some(b'>' | b' ' | b'\t' | b'\r' | b'\n')) {
        return None;
    }
    let mut quote = None;
    for (offset, byte) in data[name_end..].iter().take(MAX_TAG_BYTES).enumerate() {
        match (quote, byte) {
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

/// Adds the text and the CDATA sections from `index` to the next tag, or to the end of data that was cut, and returns
/// where it stopped.
fn text_of(data: &[u8], mut index: usize, kind: SensitiveKind, spans: &mut Vec<Span>) -> usize {
    const COMMENT: (&[u8], &[u8]) = (b"<!--", b"-->");
    const CDATA: (&[u8], &[u8]) = (b"<![CDATA[", b"]]>");
    while index < data.len() {
        let rest = &data[index..];
        if rest.starts_with(COMMENT.0) {
            index = find(data, index + COMMENT.0.len(), COMMENT.1).map_or(data.len(), |end| end + COMMENT.1.len());
        } else if rest.starts_with(CDATA.0) {
            let start = index + CDATA.0.len();
            let close = find(data, start, CDATA.1);
            push_trimmed(data, start, close.unwrap_or(data.len()), kind, spans);
            index = close.map_or(data.len(), |end| end + CDATA.1.len());
        } else if rest[0] == b'<' {
            break;
        } else {
            let end = find(data, index, b"<").unwrap_or(data.len());
            push_trimmed(data, index, end, kind, spans);
            index = end;
        }
    }
    index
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
        assert_eq!(found("<DeviceSerialNumber>S1</DeviceSerialNumber>"), ["S1"]);
    }

    #[test]
    fn comments_and_cdata_do_not_hide_the_value() {
        assert_eq!(found("<Password><![CDATA[a<b]]></Password>"), ["a<b"]);
        assert_eq!(found("<Password><!-- > -->x<![CDATA[y]]>z</Password>"), ["x", "y", "z"]);
    }

    #[test]
    fn data_that_was_cut_is_masked_to_the_end() {
        assert_eq!(found("<Token>abc"), ["abc"]);
        assert_eq!(found("<Token><![CDATA[abc"), ["abc"]);
        assert!(found("<Token").is_empty());
        assert!(found("<Token><!-- abc").is_empty());
    }

    #[test]
    fn other_elements_are_left_alone() {
        let text = "<Monkey>a</Monkey><LoginResponse>b</LoginResponse><Token/><Token a='1' />c<Token> </Token>";
        assert!(found(text).is_empty(), "{:?}", found(text));
        assert!(found("From: <user@example.com> hi, 1 < 2").is_empty());
    }
}
