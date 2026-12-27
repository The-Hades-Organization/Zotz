# Sanitizing captures and specifications

Captures and specifications carry credentials, serial numbers, MAC and IP addresses. `zotz mask` and
`zotz export --sanitize` replace them with fictitious values before anything is shared.

```sh
zotz export --sanitize -o shareable.pcap capture.pcap     # pcap, pcapng or relay recording in, pcap out
zotz mask capture.pcap -o masked.pcap                     # same kind in and out
zotz mask session.rec -o masked.rec                       # a recording stays a recording
zotz mask spec.json -o masked-spec.json --mask-file rules.txt
```

Options: `--mask-file <FILE>` (manual rules), `--spec <FILE>` (also mask the constants of the fields the spec marks as
sensitive), `--seed <N>` (reproducible mapping; random by default), `--json` (the report as JSON).

## What is masked

- Credentials: the value after keys such as `user`, `pass`, `password`, `token`, `key`, `secret` in text and JSON, the
  text of XML elements named by them (`<Password>`, `<ns:Token>`), and authentication headers. The key can be the last
  word of a longer name (`new_password`, `authToken`, `<APIToken>`).
- Serials: the value after keys such as `serial`, `serialNumber`, `deviceid`, `imei`, in the same forms, and constant
  alphanumeric identifiers in identification responses.
- MACs (`xx:xx:..`, `xx-xx-..`) and IP addresses, in payloads and in the Ethernet and IP headers.
- Anything a mask file names.

## Check the file before you share it

Detection goes by the name of the key, so it does not find everything. These need a rule in the mask file:

- a secret under another name (`<Proof>`, `sid` outside a cookie header) or in a binary field;
- a secret in an element inside or after the named one (`<Token><Value>abc</Value></Token>`), unless that element also has
  the name of a key, or in the text that follows an element inside it;
- a secret beside its name in an attribute (`<param name="password">`), or in XML escaped inside another document
  (`&lt;Password&gt;`).

A value split between two UDP datagrams is not found, not even by a rule that looks for its key, because each datagram is
read on its own. TCP is put back together first, up to 64 MiB in each direction.

Look for the values you know (user names, serials, tokens) in the masked file before you share it.

## Guarantees

- The same original value becomes the same pseudonym across the whole input, with the same shape and width.
- Length fields and checksums (IP, TCP, UDP) are recomputed; everything outside the masked fields is byte-identical.
- Frames that are not whole, unfragmented IPv4/IPv6 with TCP or UDP are dropped from a sanitized `pcap`; the summary says
  how many.
- A recording exported as `pcap` becomes a synthetic TCP conversation between `192.0.2.x` addresses.
- Reports and logs list classes and counts only, never original values, and never the seed.

## Mask file

One rule per line; `#` starts a comment (except inside a `re:` rule).

```text
login.password        # type.field of a specification
$.auth.token          # JSON path
re:(?-u)SN-([0-9]{6}) # byte regex; group 1, when present, is the value
```
