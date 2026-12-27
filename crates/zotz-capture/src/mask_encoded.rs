//! Percent-encoded text (`password%3Da`, `%22password%22%3A%5B%22a%22%5D`): decoded, so that the other detectors read it.

/// How many times a text can be encoded (`password%253Da`).
pub(crate) const MAX_DEPTH: usize = 2;

/// A decoded text and where each of its bytes starts in the original, plus the end of the last one.
pub(crate) struct Decoded {
    pub text: Vec<u8>,
    places: Vec<usize>,
}

impl Decoded {
    /// The original range of a range of the text.
    pub(crate) fn original(&self, start: usize, end: usize) -> (usize, usize) {
        (self.places[start], self.places[end])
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
            let mut decoded = Decoded {
                text: Vec::with_capacity(length),
                places: Vec::with_capacity(length + 1),
            };
            let mut index = start;
            while index < end {
                decoded.places.push(index);
                let code = code_at(&data[..end], index);
                decoded.text.push(match data[index] {
                    b'+' => b' ',
                    byte => code.unwrap_or(byte),
                });
                index += if code.is_some() { 3 } else { 1 };
            }
            decoded.places.push(end);
            runs.push(decoded);
        }
        start = end + 1;
    }
    runs
}
