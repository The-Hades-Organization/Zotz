//! Free text (ids, names, paths, notes) on its way to a person. It comes from a file or from a capture, so it can carry
//! terminal sequences, line breaks and characters that hide or reorder what is around them.

use std::borrow::Cow;
use std::fmt::Write as _;

/// Characters that end a line in some target language, that its compiler refuses in a comment, or that change how the
/// text around them is shown: controls, line and paragraph separators, direction marks and invisible characters. The
/// two joiners (U+200C, U+200D) stay: words of several scripts and emoji are written with them.
pub fn is_unprintable(character: char) -> bool {
    character.is_control()
        || matches!(
            character,
            '\u{ad}'
                | '\u{61c}'
                | '\u{180e}'
                | '\u{200b}'
                | '\u{200e}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}'
                | '\u{feff}'
                | '\u{fff9}'..='\u{fffb}'
                | '\u{fffe}'..='\u{ffff}'
                | '\u{e0000}'..='\u{e007f}'
        )
}

/// The text on one line: each unprintable character becomes its code point (`[U+000A]`).
pub fn one_line(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for character in text.chars() {
        if is_unprintable(character) {
            let _ = write!(out, "[U+{:04X}]", u32::from(character));
        } else {
            out.push(character);
        }
    }
    out
}

/// A whole output on its way to a terminal: line breaks and tabs stay, and any other unprintable character becomes
/// `\u001b`. JSON writes them the same way, so a JSON document is still the same document.
pub fn for_terminal(text: &str) -> Cow<'_, str> {
    let escaped = |character: char| !matches!(character, '\n' | '\t') && is_unprintable(character);
    if !text.contains(escaped) {
        return Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len() + 16);
    for character in text.chars() {
        if escaped(character) {
            for unit in character.encode_utf16(&mut [0; 2]) {
                let _ = write!(out, "\\u{unit:04x}");
            }
        } else {
            out.push(character);
        }
    }
    Cow::Owned(out)
}

/// The words as a command line to read or paste, on one line: quoted for a POSIX shell where they need it. A word with
/// an unprintable character takes the `$'...'` form, which bash, zsh and ksh read.
pub fn shell_line<'a>(words: impl IntoIterator<Item = &'a str>) -> String {
    words.into_iter().map(shell_word).collect::<Vec<_>>().join(" ")
}

/// One word of [`shell_line`].
pub fn shell_word(word: &str) -> String {
    let plain = |c: char| c.is_ascii_alphanumeric() || "-_./:=@,+%".contains(c);
    if !word.is_empty() && word.chars().all(plain) {
        return word.to_owned();
    }
    if !word.contains(is_unprintable) {
        return format!("'{}'", word.replace('\'', r"'\''"));
    }
    let mut out = String::from("$'");
    for character in word.chars() {
        match character {
            '\'' | '\\' => {
                out.push('\\');
                out.push(character);
            }
            other if is_unprintable(other) => {
                // Bytes, in octal: the same in every shell and locale, and a digit after them is not taken in.
                for byte in other.encode_utf8(&mut [0; 4]).bytes() {
                    let _ = write!(out, "\\{byte:03o}");
                }
            }
            other => out.push(other),
        }
    }
    out.push('\'');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn whatever_ends_a_line_or_hides_text_becomes_a_code_point() {
        assert_eq!(one_line("a\nb\r\nc"), "a[U+000A]b[U+000D][U+000A]c");
        assert_eq!(one_line("a\u{85}b\u{2028}c\u{2029}d"), "a[U+0085]b[U+2028]c[U+2029]d");
        assert_eq!(one_line("a\u{202e}b\0"), "a[U+202E]b[U+0000]");
    }

    #[test]
    fn a_terminal_gets_lines_and_no_sequence() {
        let table = "id\tação\n\t読む\u{200c}\n";
        assert!(matches!(for_terminal(table), Cow::Borrowed(same) if same == table));
        assert_eq!(for_terminal("a\u{1b}]52;c;x\u{7}\n"), "a\\u001b]52;c;x\\u0007\n");
        assert_eq!(
            for_terminal("\u{9b}2J\r\u{7f}\u{202e}"),
            "\\u009b2J\\u000d\\u007f\\u202e"
        );
    }

    #[test]
    fn a_json_document_is_still_the_same_document() {
        let value = serde_json::json!({ "id": "a\u{9b}2J\u{7f}\u{e0041}\n" });
        let shown = for_terminal(&serde_json::to_string_pretty(&value).unwrap()).into_owned();
        assert!(!shown.contains('\u{9b}') && !shown.contains('\u{e0041}'));
        assert_eq!(serde_json::from_str::<serde_json::Value>(&shown).unwrap(), value);
    }

    #[test]
    fn a_command_line_is_quoted_and_stays_on_one_line() {
        assert_eq!(shell_line(["/bin/sh", "-c", "id > x"]), "/bin/sh -c 'id > x'");
        assert_eq!(shell_line(["", "it's", "a;b", "$(id)"]), r"'' 'it'\''s' 'a;b' '$(id)'");
        assert_eq!(shell_word("a\n1'\\\u{1b}"), r"$'a\0121\'\\\033'");
    }
}
