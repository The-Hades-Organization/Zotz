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
  - In JSON: also in lists and objects (`"password": ["a", "b"]`, `"token": {"value": "a"}`), in pairs
    (`{"name": "password", "value": "a"}`) and in JSON written inside a string (`{\"password\": ...}`). Under `user`,
    `login`, `key`, `auth` and `community`, which also name other things, an object has only its lists and the entries
    called `value`, `data`, `text`, `content`, `name` or `id` masked. A key written with codes
    (`"pass\u0077ord"`) is the same key.
  - In XML: also in pairs, in attributes (`<param name="password" value="a"/>`) and in elements
    (`<name>password</name><value>a</value>`), and in the `value` inside the named element
    (`<Token><Value>a</Value></Token>`). The names are the ones of JSON pairs: `name`, `key`, `id`, `field`, `param`,
    `parameter`, `attribute` and `property`, with `value`, `values`, `val`, `data`, `text` or `content`.
  - In text: after `:`, `=`, `=>` or `:=`, also as `password.value=a`, and after `PASS` and `LOGIN`. When the key opens
    its line, the value goes to the end of the line or to the next `name=` or `name: `, spaces and commas included.
  - Percent-encoded once or twice (`password%3Da`, `%22password%22%3A%5B%22a%22%5D`), in these forms except the commands.
  - After `pin`, `pincode` and `pin_code`, only a value that looks like a code: four letters or digits or more, with a
    digit, or groups of digits (`123-45-678`). Letters and then a number (`GPIO13`, `abc123`) can be a pin of a chip, so
    they stay, and so does a short number (`"pin": 13`). After `jwt`, only a value with ten characters or more.
  - The user and the password of a URL (`rtsp://user:password@host`).
- Serials: the value after keys such as `serial`, `serialNumber`, `deviceid`, `imei`, in the same forms, and constant
  alphanumeric identifiers in identification responses.
- MACs (`xx:xx:..`, `xx-xx-..`) and IP addresses, in payloads and in the Ethernet and IP headers.
- Anything a mask file names.

## Check the file before you share it

Detection goes by the name of the key, so it does not find everything. These need a rule in the mask file:

- the second of two quoted values (`password: "a" "b"`);
- a secret under another name (`<Proof>`, `sid` outside a cookie header) or in a binary field;
- a secret after another separator (`password|a`), which is also how lists of names and headers of tables are written;
- a value on the line after its key, unless it is in JSON or the line starts with a space (`password=` and then `a`);
- a name and value pair with other names (`{"k": "password", "v": "a"}`);
- the rest of a value with spaces that is not quoted, when its key does not open the line (`login ok password=a b`);
- a secret in an element with another name inside the named one (`<Token><v>abc</v></Token>`), or in the text that follows
  an element inside it;
- a user, a login or a `key` that an attribute names and the element holds (`<param name="user">bob</param>`); passwords
  and the like are found there;
- a secret in XML escaped inside another document (`&lt;Password&gt;`).

A value split between two UDP datagrams is not found, not even by a rule that looks for its key, because each datagram is
read on its own. TCP is put back together first, one stream for each direction of each connection. When more than
eight connections of a capture have the same addresses, ports and sequence numbers, a value split between two segments
of the later ones can be missed.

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
