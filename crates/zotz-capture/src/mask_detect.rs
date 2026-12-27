//! Detectores embutidos de valores sensíveis em bytes de texto: credenciais depois de uma chave, cabeçalhos de
//! autenticação, seriais depois de uma chave de identificação, MACs e endereços IPv4. Cada detector devolve trechos
//! `[start, end)` que cobrem só o valor, nunca a chave.

use zotz_spec::SensitiveKind;

use crate::mask_encoded::{MAX_DEPTH, decode_names, decode_runs};
use crate::mask_guarded::find_guarded;
use crate::mask_nested::find_json_containers;
use crate::mask_text::find_text_forms;
use crate::mask_xml::{Prefixes, find_xml_values};

/// Trecho de bytes que contém um valor sensível.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Span {
    pub start: usize,
    pub end: usize,
    pub kind: SensitiveKind,
}

/// Chaves cujo valor é credencial. A comparação ignora maiúsculas e exige que a chave não seja o fim de uma palavra
/// maior (`monkey` não vale, `new_password` e `X-Api-Key` valem).
pub(crate) const CREDENTIAL_KEYS: &[&str] = &[
    "username",
    "user",
    "login",
    "passphrase",
    "passwd",
    "password",
    "pass",
    "pwd",
    "token",
    "apikey",
    "api_key",
    "api-key",
    "secret",
    "key",
    "auth",
    "community",
];

/// Chaves cujo valor identifica o dispositivo.
pub(crate) const SERIAL_KEYS: &[&str] = &[
    "serialnumber",
    "serial_number",
    "serial-number",
    "serialno",
    "serial",
    "deviceid",
    "device_id",
    "imei",
    "sn",
];

/// The credential keys that name nothing but a secret. The others (`user`, `key`, `auth`) also name things that are not.
const SECRET_KEYS: &[&str] = &[
    "passphrase",
    "passwd",
    "password",
    "pass",
    "pwd",
    "token",
    "apikey",
    "api_key",
    "api-key",
    "secret",
];

/// Cabeçalhos cujo valor inteiro é credencial (depois do esquema, quando há).
pub(crate) const AUTH_HEADERS: &[&str] = &["proxy-authorization", "authorization", "x-auth-token"];
/// Cabeçalhos de cookie: cada `nome=valor` tem o valor mascarado.
pub(crate) const COOKIE_HEADERS: &[&str] = &["set-cookie", "cookie"];

/// Valores literais de JSON que não são segredo.
const JSON_LITERALS: &[&str] = &["null", "true", "false"];

const MAC_GROUPS: usize = 6;
const IPV4_OCTETS: usize = 4;
const MAX_OCTET: u32 = 255;

/// Todos os trechos sensíveis de `data`, ordenados e sem sobreposição. Em sobreposição vale o de maior prioridade
/// (credencial, serial, MAC, IP).
pub fn find_sensitive(data: &[u8]) -> Vec<Span> {
    let mut spans = Vec::new();
    find_named(data, 0, 0, &mut spans);
    find_macs(data, &mut spans);
    find_ipv4(data, &mut spans);
    resolve_overlaps(spans)
}

/// The values that a known key names. `depth` is how many times `data` was decoded, and `mark` the length of what was put
/// before it then.
fn find_named(data: &[u8], depth: usize, mark: usize, spans: &mut Vec<Span>) {
    let prefixes = Prefixes::declared_in(data);
    find_key_values(data, CREDENTIAL_KEYS, &prefixes, SensitiveKind::Credential, spans);
    find_auth_headers(data, mark, spans);
    find_key_values(data, SERIAL_KEYS, &prefixes, SensitiveKind::Serial, spans);
    find_xml_values(data, spans);
    find_json_containers(data, spans);
    find_text_forms(data, &prefixes, spans);
    find_guarded(data, spans);
    if depth < MAX_DEPTH {
        for run in decode_runs(data).into_iter().chain(decode_names(data)) {
            let mut inside = Vec::new();
            find_named(&run.text, depth + 1, run.mark(mark), &mut inside);
            spans.extend(inside.into_iter().filter(|span| span.start < span.end).map(|span| {
                let (start, end) = run.original(span.start, span.end);
                Span { start, end, ..span }
            }));
        }
    }
}

/// Whether a known key, or a name that ends with one, is in [`SECRET_KEYS`]; a number at the end does not count.
pub(crate) fn is_secret_key(name: &[u8]) -> bool {
    let number = name.iter().rev().take_while(|byte| byte.is_ascii_digit()).count();
    let name = &name[..name.len() - number];
    SECRET_KEYS.iter().any(|key| {
        name.len()
            .checked_sub(key.len())
            .is_some_and(|at| name[at..].eq_ignore_ascii_case(key.as_bytes()))
    })
}

/// `null`, `true` and `false` are not secrets when nothing quotes them. Neither is the bracket that opens a list or an
/// object, alone or before one of them: `find_json_containers` reads what is inside.
pub(crate) fn is_json_literal(value: &[u8]) -> bool {
    let inside = value.iter().position(|byte| !b"[{".contains(byte));
    let Some(inside) = inside else {
        return !value.is_empty();
    };
    let value = &value[inside..];
    JSON_LITERALS
        .iter()
        .any(|word| value.eq_ignore_ascii_case(word.as_bytes()))
}

/// Classe do valor quando `key` (uma palavra como `user` ou `X-Api-Key`, sem `:`/`=`) é uma chave conhecida: a palavra
/// inteira ou o fim dela depois de `_`/`-` (`new_password`).
pub fn key_kind(key: &[u8]) -> Option<SensitiveKind> {
    let lower = key.to_ascii_lowercase();
    let ends_with_key = |keys: &[&str]| {
        keys.iter().any(|name| {
            lower.ends_with(name.as_bytes())
                && (lower.len() == name.len() || matches!(lower[lower.len() - name.len() - 1], b'_' | b'-'))
        })
    };
    if ends_with_key(CREDENTIAL_KEYS) {
        Some(SensitiveKind::Credential)
    } else if ends_with_key(SERIAL_KEYS) {
        Some(SensitiveKind::Serial)
    } else {
        None
    }
}

/// Classe de um valor isolado que se reconhece pelo conteúdo (MAC ou IPv4), sem precisar de chave.
pub fn value_kind(value: &[u8]) -> Option<SensitiveKind> {
    // Most values have neither, and the other detectors only say which of them is part of a credential.
    let mut spans = Vec::new();
    find_macs(value, &mut spans);
    find_ipv4(value, &mut spans);
    if spans.is_empty() {
        return None;
    }
    find_sensitive(value)
        .into_iter()
        .map(|span| span.kind)
        .find(|kind| matches!(kind, SensitiveKind::Mac | SensitiveKind::Ip))
}

fn priority(kind: SensitiveKind) -> u8 {
    match kind {
        SensitiveKind::Credential | SensitiveKind::Custom => 0,
        SensitiveKind::Serial => 1,
        SensitiveKind::Mac => 2,
        SensitiveKind::Ip => 3,
    }
}

fn resolve_overlaps(mut spans: Vec<Span>) -> Vec<Span> {
    spans.sort_by_key(|span| (span.start, priority(span.kind), std::cmp::Reverse(span.end)));
    let mut kept: Vec<Span> = Vec::with_capacity(spans.len());
    for span in spans {
        if span.end <= span.start {
            continue;
        }
        match kept.last() {
            // What goes past the end of the other one is still sensitive.
            Some(last) if span.start < last.end => {
                let start = last.end;
                if span.end > start {
                    kept.push(Span { start, ..span });
                }
            }
            _ => kept.push(span),
        }
    }
    kept
}

pub(crate) fn is_word(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
}

fn is_line_start(data: &[u8], index: usize) -> bool {
    index == 0 || data[index - 1] == b'\n'
}

pub(crate) fn starts_with_ignore_case(data: &[u8], index: usize, word: &str) -> bool {
    data.get(index..index + word.len())
        .is_some_and(|candidate| candidate.eq_ignore_ascii_case(word.as_bytes()))
}

/// A capital starts a word after a small letter or a digit (`authToken`, `oauth2Token`), and after another capital when
/// a small letter follows (`APIToken`).
pub(crate) fn camel_boundary(data: &[u8], index: usize) -> bool {
    if index == 0 || !data[index].is_ascii_uppercase() {
        return false;
    }
    let before = data[index - 1];
    before.is_ascii_lowercase()
        || before.is_ascii_digit()
        || (before.is_ascii_uppercase() && data.get(index + 1).is_some_and(u8::is_ascii_lowercase))
}

/// Procura `chave` seguida de `:`/`=` (JSON, query, cabeçalho), de espaço no início de linha (`PASS valor`) ou de NUL
/// entre tokens, e mascara o valor.
fn find_key_values(data: &[u8], keys: &[&str], prefixes: &Prefixes<'_>, kind: SensitiveKind, spans: &mut Vec<Span>) {
    let mut index = 0;
    while index < data.len() {
        let at_boundary = data[index].is_ascii_alphabetic()
            && (index == 0 || !is_word(data[index - 1]) || camel_boundary(data, index));
        if at_boundary {
            // A chave mais longa que casa nesta posição vence (`password` antes de `pass`).
            let longest = keys
                .iter()
                .filter(|key| starts_with_ignore_case(data, index, key))
                .map(|key| key.len())
                .max();
            if let Some(length) = longest {
                if prefixes.ends_at(data, index + length) {
                    index += length;
                    continue;
                }
                if let Some(span) = value_after_key(data, index, index + length, kind) {
                    index = match key_at_end(&data[span.start..span.end], keys) {
                        Some(at) => span.start + at,
                        None => span.end.max(index + length),
                    };
                    spans.push(span);
                    spans.extend(quoted_after(data, &span));
                    continue;
                }
                index += length;
                continue;
            }
        }
        index += 1;
    }
}

/// Where a key ends the value, with or without its separator: the `user:` of `httpAuth: user: bob`, the `password:` of
/// `auth: new_password: abc`. The value of that key is still to come, so the scan goes on at it.
pub(crate) fn key_at_end(value: &[u8], keys: &[&str]) -> Option<usize> {
    // The value can be what is between two quoted ones (`", pwd: "`), with spaces and a quote around the separator.
    let without =
        |text: &[u8], ends: &[u8]| text.len() - usize::from(text.last().is_some_and(|byte| ends.contains(byte)));
    let name = value.trim_ascii_end();
    let name = name[..without(name, b":=")].trim_ascii_end();
    let name = &name[..without(name, b"\"'")];
    keys.iter()
        .filter_map(|key| name.len().checked_sub(key.len()))
        .filter(|at| *at == 0 || !is_word(name[at - 1]) || camel_boundary(name, *at))
        .filter(|at| keys.iter().any(|key| name[*at..].eq_ignore_ascii_case(key.as_bytes())))
        .min()
}

/// The quoted text of `key: name="value"`, where the unquoted value (`name=`) ends at the quote. The scan does not jump
/// over it: when the quote closes instead (`"token=YWJj=" pin="1"`), what follows can be another pair.
fn quoted_after(data: &[u8], value: &Span) -> Option<Span> {
    let is_quote = |byte: Option<&u8>| matches!(byte, Some(b'"' | b'\''));
    let quoted_itself = value.start > 0 && is_quote(data.get(value.start - 1));
    if quoted_itself || !matches!(data[value.end - 1], b'=' | b':') || !is_quote(data.get(value.end)) {
        return None;
    }
    let start = value.end + 1;
    let end = data[start..]
        .iter()
        .position(|byte| *byte == data[value.end] || matches!(byte, b'\r' | b'\n'))
        .map_or(data.len(), |offset| start + offset);
    (start < end).then_some(Span {
        start,
        end,
        kind: value.kind,
    })
}

pub(crate) fn skip_spaces(data: &[u8], mut index: usize) -> usize {
    while data.get(index).is_some_and(|byte| *byte == b' ' || *byte == b'\t') {
        index += 1;
    }
    index
}

fn value_after_key(data: &[u8], key_start: usize, key_end: usize, kind: SensitiveKind) -> Option<Span> {
    let mut cursor = key_end;
    // A chave pode vir entre aspas (JSON).
    if matches!(data.get(cursor), Some(b'"' | b'\'')) {
        cursor += 1;
    }
    // Forma de comando (`PASS valor`): o próprio espaço depois da chave é o separador, no início da linha.
    let bare_space = matches!(data.get(cursor), Some(b' ' | b'\t')) && is_line_start(data, key_start);
    let after_spaces = skip_spaces(data, cursor);
    let value_start = match data.get(after_spaces)? {
        _ if bare_space => after_spaces,
        b':' | b'=' => skip_spaces(data, after_spaces + 1),
        0 if key_start == 0 || data[key_start - 1] == 0 => after_spaces + 1,
        _ => return None,
    };
    let (start, end) = value_extent(data, value_start)?;
    if start == end {
        return None;
    }
    // Na forma de comando, um valor que já é `chave=valor` é outro par (o `user=` de `login user=bob`), não a senha.
    if bare_space && data[start..end].contains(&b'=') {
        return None;
    }
    if is_json_literal(&data[start..end]) && data.get(value_start) != Some(&b'"') {
        return None;
    }
    Some(Span { start, end, kind })
}

/// Início e fim do valor que começa em `start`: entre aspas até a aspa de fechamento, ou até o primeiro delimitador.
pub(crate) fn value_extent(data: &[u8], start: usize) -> Option<(usize, usize)> {
    let first = *data.get(start)?;
    if first == b'"' || first == b'\'' {
        let mut end = start + 1;
        while end < data.len() && data[end] != first {
            // Uma barra invertida protege a aspa seguinte.
            end += if data[end] == b'\\' { 2 } else { 1 };
        }
        return Some((start + 1, end.min(data.len())));
    }
    let end = data[start..]
        .iter()
        .position(|byte| {
            matches!(
                byte,
                b' ' | b'\t' | b'\r' | b'\n' | 0 | b'&' | b',' | b';' | b'}' | b']' | b')' | b'"' | b'\''
            )
        })
        .map_or(data.len(), |offset| start + offset);
    Some((start, end))
}

/// Linhas `Cabeçalho: valor`: autenticação (valor depois do esquema) e cookies (valor de cada par).
fn find_auth_headers(data: &[u8], start: usize, spans: &mut Vec<Span>) {
    let mut line_start = start;
    while line_start < data.len() {
        let line_end = data[line_start..]
            .iter()
            .position(|byte| *byte == b'\n')
            .map_or(data.len(), |offset| line_start + offset);
        let mut content_end = line_end;
        if content_end > line_start && data[content_end - 1] == b'\r' {
            content_end -= 1;
        }
        header_line(data, line_start, content_end, spans);
        line_start = line_end + 1;
    }
}

fn header_line(data: &[u8], start: usize, end: usize, spans: &mut Vec<Span>) {
    let Some(colon) = data[start..end]
        .iter()
        .position(|byte| *byte == b':')
        .map(|offset| start + offset)
    else {
        return;
    };
    let name = data[start..colon].trim_ascii();
    let value_start = skip_spaces(data, colon + 1);
    if value_start >= end {
        return;
    }
    if AUTH_HEADERS
        .iter()
        .any(|header| name.eq_ignore_ascii_case(header.as_bytes()))
    {
        // `Basic dXNlcjpwdw==`: o esquema fica, as credenciais saem. Sem esquema, o valor inteiro sai.
        let scheme_end = data[value_start..end]
            .iter()
            .position(|byte| *byte == b' ')
            .map(|offset| skip_spaces(data, value_start + offset));
        let credentials = scheme_end.filter(|at| *at < end).unwrap_or(value_start);
        spans.push(Span {
            start: credentials,
            end,
            kind: SensitiveKind::Credential,
        });
    } else if COOKIE_HEADERS
        .iter()
        .any(|header| name.eq_ignore_ascii_case(header.as_bytes()))
    {
        cookie_values(data, value_start, end, spans);
    }
}

fn cookie_values(data: &[u8], start: usize, end: usize, spans: &mut Vec<Span>) {
    let mut pair_start = start;
    while pair_start < end {
        let pair_end = data[pair_start..end]
            .iter()
            .position(|byte| *byte == b';')
            .map_or(end, |offset| pair_start + offset);
        if let Some(equals) = data[pair_start..pair_end].iter().position(|byte| *byte == b'=') {
            let value = pair_start + equals + 1;
            if value < pair_end {
                spans.push(Span {
                    start: value,
                    end: pair_end,
                    kind: SensitiveKind::Credential,
                });
            }
        }
        pair_start = skip_spaces(data, pair_end + 1);
    }
}

fn is_hex(byte: u8) -> bool {
    byte.is_ascii_hexdigit()
}

fn find_macs(data: &[u8], spans: &mut Vec<Span>) {
    let length = MAC_GROUPS * 3 - 1;
    let mut index = 0;
    while index + length <= data.len() {
        if is_hex(data[index]) && mac_boundary(data, index) && mac_at(data, index) {
            spans.push(Span {
                start: index,
                end: index + length,
                kind: SensitiveKind::Mac,
            });
            index += length;
        } else {
            index += 1;
        }
    }
}

/// O MAC não começa no meio de uma sequência maior de grupos hexadecimais (`11:22:...` dentro de um id de 8 bytes).
fn mac_boundary(data: &[u8], index: usize) -> bool {
    let after_group = index >= 2 && matches!(data[index - 1], b':' | b'-') && is_hex(data[index - 2]);
    (index == 0 || !is_hex(data[index - 1])) && !after_group
}

/// `xx:xx:xx:xx:xx:xx` ou `xx-xx-xx-xx-xx-xx`, com o mesmo separador, sem mais hexadecimais colados nas pontas.
fn mac_at(data: &[u8], start: usize) -> bool {
    let separator = match data.get(start + 2) {
        Some(b':') => b':',
        Some(b'-') => b'-',
        _ => return false,
    };
    for group in 0..MAC_GROUPS {
        let at = start + group * 3;
        let Some(pair) = data.get(at..at + 2) else { return false };
        if !pair.iter().all(|byte| is_hex(*byte)) {
            return false;
        }
        if group + 1 < MAC_GROUPS && data.get(at + 2) != Some(&separator) {
            return false;
        }
    }
    let end = start + MAC_GROUPS * 3 - 1;
    // Mais um grupo hexadecimal depois (ou um dígito colado) indica outra coisa, como um identificador de 8 bytes.
    let glued = data.get(end).is_some_and(|byte| is_hex(*byte));
    let longer = data.get(end) == Some(&separator) && data.get(end + 1).is_some_and(|byte| is_hex(*byte));
    !glued && !longer
}

fn find_ipv4(data: &[u8], spans: &mut Vec<Span>) {
    let mut index = 0;
    while index < data.len() {
        let starts_here = data[index].is_ascii_digit()
            && (index == 0 || !(data[index - 1].is_ascii_alphanumeric() || data[index - 1] == b'.'));
        match starts_here.then(|| ipv4_end(data, index)).flatten() {
            Some(end) => {
                spans.push(Span {
                    start: index,
                    end,
                    kind: SensitiveKind::Ip,
                });
                index = end;
            }
            None => index += 1,
        }
    }
}

/// Fim do endereço `a.b.c.d` que começa em `start`, ou `None` se não for um (quatro octetos de até 255, sem mais
/// dígitos ou pontos com dígito colados no fim).
fn ipv4_end(data: &[u8], start: usize) -> Option<usize> {
    let mut cursor = start;
    for octet in 0..IPV4_OCTETS {
        let digits = data[cursor..].iter().take_while(|byte| byte.is_ascii_digit()).count();
        if digits == 0 || digits > 3 {
            return None;
        }
        let value: u32 = data[cursor..cursor + digits]
            .iter()
            .fold(0, |acc, byte| acc * 10 + u32::from(byte - b'0'));
        if value > MAX_OCTET {
            return None;
        }
        cursor += digits;
        if octet + 1 < IPV4_OCTETS {
            if data.get(cursor) != Some(&b'.') {
                return None;
            }
            cursor += 1;
        }
    }
    let more_digits = data.get(cursor).is_some_and(|byte| byte.is_ascii_alphanumeric());
    let more_octets = data.get(cursor) == Some(&b'.') && data.get(cursor + 1).is_some_and(u8::is_ascii_digit);
    (!more_digits && !more_octets).then_some(cursor)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn found(text: &str) -> Vec<(String, SensitiveKind)> {
        find_sensitive(text.as_bytes())
            .into_iter()
            .map(|span| (text[span.start..span.end].to_string(), span.kind))
            .collect()
    }

    #[test]
    fn credential_after_json_key() {
        let hits = found(r#"{"user": "alice", "password":"s3cret!", "mode": "fast"}"#);
        assert_eq!(
            hits,
            vec![
                ("alice".to_string(), SensitiveKind::Credential),
                ("s3cret!".to_string(), SensitiveKind::Credential)
            ]
        );
    }

    #[test]
    fn credential_after_query_and_line_commands() {
        let hits = found("GET /login?user=bob&token=abc123 HTTP/1.1\nPASS hunter2\r\n");
        let values: Vec<&str> = hits.iter().map(|(value, _)| value.as_str()).collect();
        assert_eq!(values, ["bob", "abc123", "hunter2"]);
    }

    #[test]
    fn key_inside_a_larger_word_is_not_a_credential() {
        assert!(found("monkey=banana passage=1").is_empty());
    }

    #[test]
    fn a_key_can_be_the_last_word_of_a_camel_case_name() {
        let hits = found(r#"{"authToken": "abc", "userPassword":"def"} deviceSerial=ghi APIToken=jkl"#);
        let values: Vec<&str> = hits.iter().map(|(value, _)| value.as_str()).collect();
        assert_eq!(values, ["abc", "def", "ghi", "jkl"]);
    }

    #[test]
    fn a_pair_as_the_value_is_masked_with_its_quoted_part() {
        let values = |text: &str| found(text).into_iter().map(|(value, _)| value).collect::<Vec<_>>();
        assert_eq!(values(r#"digestAuth=username="operator""#), ["username=", "operator"]);
        assert_eq!(values(r#"httpAuth: user="bob""#), ["user=", "bob"]);
        assert_eq!(values("httpAuth: user: bob"), ["user:", "bob"]);
        assert_eq!(values(r#"digestAuth: username = "operator""#), ["username", "operator"]);
        assert_eq!(values("X-Auth: user"), ["user"]);
        let nested = "httpAuth: user: new_password: abc";
        assert_eq!(values(nested), ["user:", "new_password:", "abc"]);
        assert_eq!(values("user: token: X-Api-Key: abc"), ["token:", "X-Api-Key:", "abc"]);
        assert_eq!(values("httpAuth: x:user: bob"), ["x:user:", "bob"]);
        for text in [
            r#"auth="aKey=", pwd: "VAL""#,
            r#"key="user:";pass = "VAL""#,
            r#"a="aKey=" key="VAL""#,
        ] {
            assert!(
                values(text).iter().any(|value| value.contains("VAL")),
                "{:?}",
                values(text)
            );
        }
        assert_eq!(values(r#"x="token=YWJj=""#), ["YWJj="]);
        let next = r#"x="token=YWJj=" password="abc""#;
        assert_eq!(values(next), ["YWJj=", " password=", "abc"]);
        assert_eq!(values(r#"{"token":"YWJj=","mode":"fast"}"#), ["YWJj="]);
    }

    #[test]
    fn a_namespace_prefix_is_not_a_key() {
        let declared = r#"<a xmlns:auth="urn:x"><auth:Password>s3 cret pw</auth:Password><auth:Body>1</auth:Body></a>"#;
        assert_eq!(found(declared), [("s3 cret pw".to_string(), SensitiveKind::Credential)]);
        // Without the declaration it can be a pair in angle brackets: more is masked, never less.
        let values = |text: &str| found(text).into_iter().map(|(value, _)| value).collect::<String>();
        assert_eq!(values("<password:hunter2>"), "hunter2>");
        assert_eq!(
            values("<auth:Password>s3 cret pw</auth:Password>"),
            "Password>s3 cret pw"
        );
        assert_eq!(values("user=<Password>s3 cret pw</Password>"), "<Password>s3 cret pw");
    }

    #[test]
    fn json_literals_are_not_values() {
        assert!(found(r#"{"token": null, "secret": true}"#).is_empty());
    }

    #[test]
    fn authorization_keeps_the_scheme() {
        let hits = found("Authorization: Bearer abc.def.ghi\r\nHost: x\r\n");
        assert_eq!(hits, vec![("abc.def.ghi".to_string(), SensitiveKind::Credential)]);
    }

    #[test]
    fn cookie_values_are_credentials() {
        let hits = found("Cookie: sid=XYZ; theme=dark\r\n");
        let values: Vec<&str> = hits.iter().map(|(value, _)| value.as_str()).collect();
        assert_eq!(values, ["XYZ", "dark"]);
    }

    #[test]
    fn serial_after_its_key() {
        let hits = found("serial=AB12CD34 model=X1");
        assert_eq!(hits, vec![("AB12CD34".to_string(), SensitiveKind::Serial)]);
    }

    #[test]
    fn macs_in_both_separators_and_cases() {
        let hits = found("a 00:1A:2b:3c:4d:5e b 00-11-22-33-44-55 c");
        let values: Vec<&str> = hits.iter().map(|(value, _)| value.as_str()).collect();
        assert_eq!(values, ["00:1A:2b:3c:4d:5e", "00-11-22-33-44-55"]);
    }

    #[test]
    fn eight_byte_identifier_is_not_a_mac() {
        assert!(found("00:11:22:33:44:55:66:77").is_empty());
    }

    #[test]
    fn ipv4_needs_four_octets_up_to_255() {
        let hits = found("from 192.0.2.7 to 10.0.0.256 v1.2.3 1.2.3.4.5");
        assert_eq!(hits, vec![("192.0.2.7".to_string(), SensitiveKind::Ip)]);
    }

    #[test]
    fn credential_wins_over_an_address_inside_it() {
        let hits = found("token=192.0.2.7");
        assert_eq!(hits, vec![("192.0.2.7".to_string(), SensitiveKind::Credential)]);
    }

    /// What is left of `text` when each value found is taken out.
    fn left(text: &str) -> String {
        let mut left = text.as_bytes().to_vec();
        for span in find_sensitive(text.as_bytes()) {
            left[span.start..span.end].fill(b'*');
        }
        String::from_utf8_lossy(&left).into_owned()
    }

    const SECRET: &str = "Zq7secretVal";

    #[test]
    fn a_secret_is_found_in_every_way_to_write_its_key() {
        for form in [
            r#"{"password": ["%"]}"#,
            r#"{"password":["aaaa", "%"]}"#,
            r#"{"password": {"value": "%"}}"#,
            r#"{"password": {"plain": {"a": [1, "%"]}}}"#,
            r#"{"tokens": 1, "userToken": [{"id": 1, "x": "%"}]}"#,
            r#"{"auth": ["bob", "%"]}"#,
            r#"{"key": {"id": "a", "data": "%"}}"#,
            r#"{"user": [["a"], ["%"]]}"#,
            r#"{"password": ["a", "%"#,
            r#"password: ["a", "%"]"#,
            "password=[a, %]",
            "{'password': ['a', '%']}",
            "{'password': '%'}",
            r#"{"data":"{\"password\":\"%\"}"}"#,
            r#"{"data":"{\"password\": \"a b \\\"%\"}"}"#,
            r#"{"data":"{\n  \"password\": [\"a\", \"%\"]}"}"#,
            r#"{"d":"{\\\"password\\\":\\\"%\\\"}"}"#,
            r#"{"d":"{\\\"token\\\":{\\\"v\\\":\\\"%\\\"}}"}"#,
            "{\"password\"\n:\n\"%\"}",
            "{\"password\":\n\"%\"}",
            r#"{"name":"password","value":"%"}"#,
            r#"{"value": "%", "type": 1, "name": "userPassword"}"#,
            r#"[{"name":"a","value":"b"},{"key":"token","value":["%"]}]"#,
            r#"{"name":"Authorization","value":"Bearer %"}"#,
            r#"{"d":"{\"name\":\"password\",\"value\":\"%\"}"}"#,
            "password: aa bb %\r\n",
            "X-Api-Key: a, %\r\nHost: x\r\n",
            "password: a,%\r\n",
            "password=a;%",
            "password=a&%",
            "password=aa bb %",
            "password : %",
            "password = a %",
            "Password:\t%",
            "password => %",
            "password := %",
            "password[0]=%",
            "password:\r\n %",
            "q=password%3D%",
            "q=password%3d%&x=1",
            "password%3A%20%",
            "%7B%22password%22%3A%22%%22%7D",
            "a%26password%3D%",
            "rtsp://admin:%@10.0.0.1/",
            "http://admin:a@%@host/x",
            r#"{"url":"rtsp:\/\/admin:%@cam\/1"}"#,
            "PASS aa %\r\n",
            "LOGIN bob %\r\n",
            "a001 LOGIN \"bob\" \"%\"\r\n",
            r#"password="ab\"%""#,
            "data=%7B%22password%22%3A%5B%22%%22%5D%7D",
            "%22password%22%3A%5B%22%%22%5D",
            "%7B%22name%22%3A%22password%22%2C%22value%22%3A%22%%22%7D",
            "password%253D%",
            "\"Authorization%3A%20Bearer%20%\"",
            "h=1&Cookie%3A%20sid%3D%",
            "x&Authorization%253A%2520Bearer%2520%",
            "u=rtsp%3A%2F%2Fadmin%3A%%40host",
            r#"{"passwords":["%"]}"#,
            r#"{"tokens":[{"id":"%"}]}"#,
            "a1 LOGIN \"bob\" \"my %\"\r\n",
            "  Authorization: Bearer %\r\n",
            "jwt=%",
            r#"{"jwt": "%"}"#,
            "PIN=%",
            r#"{"d":"{\"user_pin\":\"%\"}"}"#,
            "userPin: %",
            "pin.value=%",
            "pin_code=%",
            "Your PIN: %.",
            "<p>PIN: %</p>",
            "PIN=%#",
            "jwt: Bearer %\r\n",
            "httpPin: pin: %",
            r#"{"pin":["%"]}"#,
            r#"{"pin":{"value":"%"}}"#,
            r#"{"name":"pin","value":"%"}"#,
            r#"{"jwt":{"value":"%"}}"#,
            "password.value=%",
            r#"{"token.value": "%"}"#,
            r#"{"pass\u0077ord":"%"}"#,
            r#"{"\u0070\u0061ssword": ["a", "%"]}"#,
            r#"{"d":"{\"pass\\u0077ord\":\"%\"}"}"#,
            r#"{"name":"pass\u0077ord","value":"%"}"#,
            r#"<param name="password" value="%"/>"#,
            "<Name>password</Name><Value>%</Value>",
        ] {
            // The secret goes in the last mark that is not the start of a percent code.
            let codes = form.contains("%3") || form.contains("%2");
            let at = if codes && form.contains("%%") {
                form.find("%%").unwrap()
            } else if codes {
                form.rfind('%').unwrap()
            } else {
                form.find('%').unwrap()
            };
            let text = format!("{}{SECRET}{}", &form[..at], &form[at + 1..]);
            assert!(!left(&text).contains(SECRET), "{text}: {}", left(&text));
        }
    }

    #[test]
    fn only_the_value_is_found() {
        for (text, expected) in [
            (
                r#"{"password":["ab"],"mode":["fast"]}"#,
                r#"{"password":["**"],"mode":["fast"]}"#,
            ),
            (
                r#"{"token":{"value":"ab","ttl":60},"mode":{"value":"fast"}}"#,
                r#"{"token":{"value":"**","ttl":**},"mode":{"value":"fast"}}"#,
            ),
            (
                r#"{"key":{"size":2,"mode":"fast","data":"ab"}}"#,
                r#"{"key":{"size":2,"mode":"fast","data":"**"}}"#,
            ),
            (r#"{"password":[true,null]}"#, r#"{"password":[true,null]}"#),
            (
                r#"{"name":"temperature","value":"21"},{"name":"token","value":"ab"}"#,
                r#"{"name":"temperature","value":"21"},{"name":"token","value":"**"}"#,
            ),
            (
                r#"{"d":"{\"token\":\"ab\",\"n\":1}","e":2}"#,
                r#"{"d":"{\"token\":\"**\",\"n\":1}","e":2}"#,
            ),
            (
                "password: a b, mode: fast\r\nHost: x\r\n",
                "password: ***, mode: fast\r\nHost: x\r\n",
            ),
            ("password=a b mode=fast", "password=*** mode=fast"),
            ("user=bob did something", "user=*** did something"),
            ("GET /?password=ab HTTP/1.1", "GET /?password=** HTTP/1.1"),
            ("password=ab&mode=fast&x=1", "password=**&mode=fast&x=1"),
            ("password%3Dab%26mode%3Dfast", "password%3D**%26mode%3Dfast"),
            ("password:\n  mode: fast\n", "password:\n  mode: fast\n"),
            ("password:\nmode\n", "password:\nmode\n"),
            (
                "info: auth: failed for port 22, retrying",
                "info: auth: ****** for port 22, retrying",
            ),
            (r#"{"max_tokens":[5],"tokens":5}"#, r#"{"max_tokens":[*],"tokens":5}"#),
            (r#"href="key%20features%20list""#, r#"href="key%20features%20list""#),
            ("x&user%20manual%21", "x&user%20manual%21"),
            ("x&password%3Da%20b", "x&password%3D*****"),
            ("http://host/a@b see x:y@z", "http://host/a@b see x:y@z"),
            ("ftp://bob:ab@host/x", "ftp://***:**@host/x"),
            (
                "the monkey => banana, compass: north",
                "the monkey => banana, compass: north",
            ),
            ("LOGIN failed for one account", "LOGIN ****** for one account"),
            (
                r#"{"pin": 13, "led_pin": "GPIO13"}"#,
                r#"{"pin": 13, "led_pin": "GPIO13"}"#,
            ),
            (
                r#"{"pin": "output", "pins": [1000]}"#,
                r#"{"pin": "output", "pins": [1000]}"#,
            ),
            ("spin=1000 pin=PB_12", "spin=1000 pin=PB_12"),
            ("pin=4821 mode=fast", "pin=**** mode=fast"),
            ("pin: P0.1300, pin: D1300/A0", "pin: P0.1300, pin: D1300/A0"),
            (
                r#"{"jwt":{"enabled":true,"ttl":3600}}"#,
                r#"{"jwt":{"enabled":true,"ttl":3600}}"#,
            ),
            (
                "the password.txt file, password.value, token.data: 5",
                "the password.txt file, password.value, token.data: 5",
            ),
            ("password|token|user", "password|token|user"),
            ("jwt: enabled, pin: 13.5mm", "jwt: enabled, pin: 13.5mm"),
            (
                r#"{"pin": {"id": 13, "mode": 1000}}"#,
                r#"{"pin": {"id": 13, "mode": 1000}}"#,
            ),
            (
                r#"{"n\u0061me":"caf\u00e9 \u0061","password":"ab"}"#,
                r#"{"n\u0061me":"caf\u00e9 \u0061","password":"**"}"#,
            ),
        ] {
            assert_eq!(left(text), expected);
        }
    }

    #[test]
    fn repeated_keys_and_open_lists_take_linear_time() {
        for piece in [
            "password=",
            "password%3D",
            "user:",
            "\"password\":",
            "\"password\":[",
            "{\"password\":\"",
            "\\\"password\\\":\\\"",
            "{\"name\":",
            "password: ",
            "x://a:",
            "{'",
            "password[",
            "PASS ",
            "\\",
            "%22",
            "password%253D",
            "[",
            "pin=",
            "\\u0061",
            "password.value",
        ] {
            let text = piece.repeat(1_000_000 / piece.len());
            let started = std::time::Instant::now();
            find_sensitive(text.as_bytes());
            assert!(started.elapsed().as_secs() < 30, "{piece}: {:?}", started.elapsed());
        }
        for start in [
            "password: a",
            "User: bob",
            "password",
            "\"password\"",
            "password: [\"a\"",
            "PASS a",
            "LOGIN a",
        ] {
            let text = format!("{start}{}", " ".repeat(2_000_000));
            let started = std::time::Instant::now();
            find_sensitive(text.as_bytes());
            assert!(started.elapsed().as_secs() < 30, "{start}: {:?}", started.elapsed());
        }
    }
}
