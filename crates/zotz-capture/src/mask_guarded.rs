//! Keys that also name things that are not secret, so that the value has to look like one: `pin` (`PIN=4821`, but not
//! `"pin": 13`) and `jwt` (but not `jwt: enabled`).

use zotz_spec::SensitiveKind;

use crate::mask_detect::{Span, camel_boundary, is_word, skip_spaces, starts_with_ignore_case, value_extent};
use crate::mask_text::guarded_value;

/// Fewest characters of a PIN.
const MIN_PIN: usize = 4;
/// Fewest digits of a PIN written in groups (`123-45-678`); fewer can be a range.
const MIN_GROUPED_PIN: usize = 6;
/// Fewest characters of a web token.
const MIN_JWT: usize = 10;

const NAMES: &[(&str, Guard)] = &[
    ("pin", Guard::Pin),
    ("pincode", Guard::Pin),
    ("pin_code", Guard::Pin),
    ("pin-code", Guard::Pin),
    ("jwt", Guard::Jwt),
];

/// What the value of such a key has to look like.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Guard {
    Pin,
    Jwt,
}

impl Guard {
    /// The guard of a name that is one of the keys or ends with it as a word (`user_pin`, `userPin`).
    pub(crate) fn of(name: &[u8]) -> Option<Self> {
        NAMES.iter().find_map(|(key, guard)| {
            let at = name.len().checked_sub(key.len())?;
            (starts_with_ignore_case(name, at, key) && word_starts(name, at)).then_some(*guard)
        })
    }

    /// The part of a value without quotes that is the code: `4821` in `PIN: 4821.` and `PIN=4821</p>`, and what follows
    /// `Bearer`.
    fn narrow(self, data: &[u8], start: usize, end: usize) -> (usize, usize) {
        if start > 0 && matches!(data[start - 1], b'"' | b'\'') {
            return (start, end);
        }
        let value = &data[start..end];
        match self {
            Self::Pin => {
                let is_part = |byte: u8| byte.is_ascii_alphanumeric() || byte == b'-';
                let length = value.iter().take_while(|byte| is_part(**byte)).count();
                // `P0.13`, `13.5mm`, `PB_12` and `D13/A0` are one word.
                let goes_on = value.get(length).is_some_and(|byte| b"._/".contains(byte))
                    && value.get(length + 1).copied().is_some_and(is_part);
                (start, if goes_on { end } else { start + length })
            }
            Self::Jwt if value.eq_ignore_ascii_case(b"Bearer") => {
                value_extent(data, skip_spaces(data, end)).unwrap_or((start, end))
            }
            Self::Jwt => (start, end),
        }
    }

    pub(crate) fn accepts(self, value: &[u8]) -> bool {
        match self {
            Self::Pin => is_pin(value),
            Self::Jwt => value.len() >= MIN_JWT,
        }
    }
}

fn word_starts(data: &[u8], index: usize) -> bool {
    index == 0 || !is_word(data[index - 1]) || camel_boundary(data, index)
}

/// Whether the value is a code, and not the number or the name of a pin of a chip (`13`, `GPIO100`, `PB_12`, `P0.13`),
/// a range of them or what a pin does (`output`).
fn is_pin(value: &[u8]) -> bool {
    let digits = value.iter().filter(|byte| byte.is_ascii_digit()).count();
    if value.contains(&b'-') {
        return digits >= MIN_GROUPED_PIN && value.iter().all(|byte| byte.is_ascii_digit() || *byte == b'-');
    }
    let letters = value.iter().take_while(|byte| byte.is_ascii_alphabetic()).count();
    let numbered = letters > 0 && value[letters..].iter().all(u8::is_ascii_digit);
    value.len() >= MIN_PIN && digits > 0 && !numbered && value.iter().all(u8::is_ascii_alphanumeric)
}

/// Adds the values after these keys in text and in the strings and numbers of JSON.
pub(crate) fn find_guarded(data: &[u8], spans: &mut Vec<Span>) {
    let mut index = 0;
    while index < data.len() {
        let key = NAMES
            .iter()
            .filter(|(key, _)| starts_with_ignore_case(data, index, key))
            .max_by_key(|(key, _)| key.len())
            .filter(|_| word_starts(data, index));
        let Some((key, guard)) = key else {
            index += 1;
            continue;
        };
        let end = index + key.len();
        let Some((start, value_end)) = guarded_value(data, index, end) else {
            index = end;
            continue;
        };
        let (code, code_end) = guard.narrow(data, start, value_end);
        if guard.accepts(&data[code..code_end]) {
            spans.push(Span {
                start: code,
                end: code_end,
                kind: SensitiveKind::Credential,
            });
        }
        let value = &data[start..value_end];
        // Past the value, except when it ends with another of these keys: the value of that one is still to come.
        let name = value.strip_suffix(b":").or(value.strip_suffix(b"=")).unwrap_or(value);
        index = NAMES
            .iter()
            .filter_map(|(key, _)| name.len().checked_sub(key.len()).map(|at| (at, key)))
            .find(|(at, key)| starts_with_ignore_case(name, *at, key) && word_starts(name, *at))
            .map_or(value_end, |(at, _)| start + at)
            .max(end);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pin_of_a_chip_is_not_a_code() {
        for code in ["4821", "00000000", "123-45-678", "1A2B", "Zq7secretVal"] {
            assert!(Guard::Pin.accepts(code.as_bytes()), "{code}");
        }
        for other in [
            "13", "GPIO13", "GPIO100", "PB_12", "P0.13", "13,14", "10-13", "output", "D13/A0", "13.5mm", "",
        ] {
            assert!(!Guard::Pin.accepts(other.as_bytes()), "{other}");
        }
    }

    #[test]
    fn the_key_can_end_a_longer_name() {
        for name in ["pin", "PIN", "user_pin", "userPin", "PinCode", "pin_code"] {
            assert_eq!(Guard::of(name.as_bytes()), Some(Guard::Pin), "{name}");
        }
        for name in ["spin", "pins", "pinout", ""] {
            assert_eq!(Guard::of(name.as_bytes()), None, "{name}");
        }
    }
}
