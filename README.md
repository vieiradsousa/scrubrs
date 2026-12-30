# scrubrs

Fast, deterministic redaction of **structured** personal data in logs and LLM
prompts. Python API, Rust core, no Python dependencies.

> **What it does not do.** scrubrs finds identifiers with a recognisable format.
> It does **not** detect names, postal addresses, dates of birth, medical details
> or any other free text. Its output can still contain personal data. Do not call
> it anonymised, and do not rely on it alone to meet a legal duty.

## Why

`scrubadub` 2.0.1, released in September 2023, pins `textblob==0.15.3` and
installs scikit-learn. If all you need is to keep emails, card numbers and
tax numbers out of a log file, that is a lot to carry.

Consider the maintained alternatives first:

- [Presidio](https://github.com/microsoft/presidio) combines patterns with named
  entity recognition and context words. Use it if you need names or addresses.
- [DataFog](https://github.com/DataFog/datafog-python) has a fast regex engine for
  structured data and optional NER models.

scrubrs is narrower. It offers checksum validation for Latin American tax
numbers, including the alphanumeric CNPJ; streaming with exactly the same result
as whole-text scrubbing; and matching time that is linear in the input.

## Install

```sh
pip install scrubrs
```

There are wheels for CPython 3.10 and later on Linux (x86-64 and ARM64, glibc), macOS on
Apple silicon and Windows x86-64. The tests run on each of them. On other systems pip
builds from source, which needs Rust 1.88 or later and has not been tested.

## Quick start

```python
from scrubrs import Config, Mask, Scrubber, find, scrub

text = "Contact ana@example.com, CPF 111.444.777-35, from 10.0.0.1"

assert scrub(text) == "Contact [EMAIL], CPF [CPF], from [IPV4]"

for match in find(text):
    print(match.kind, match.start, match.end)  # indices into the Python string

# Compile a configuration once, then share it between threads.
scrubber = Scrubber(Config(detectors=["EMAIL", "CARD"], mode=Mask(keep_last=4)))
assert scrubber.scrub("card 4111 1111 1111 1111") == "card ***************1111"
```

### Replacement modes

```python
import secrets
from scrubrs import Config, Pseudonym, Scrubber, Tokens, Vault

# Keyed pseudonym: the same key, kind and text always give the same result.
key = secrets.token_bytes(32)
pseudonyms = Scrubber(Config(mode=Pseudonym(key)))
print(pseudonyms.scrub("ana@example.com"))  # [EMAIL:<24 hex digits>]

# Reversible tokens: the originals stay in a vault that you hold.
vault = Vault()
tokens = Scrubber(Config(mode=Tokens(vault)))
prompt = tokens.scrub("Write to ana@example.com")
print(prompt)  # Write to [EMAIL#<16 random characters>]
assert vault.restore(prompt) == "Write to ana@example.com"
```

- `Label()` is the default. `Mask` keeps the length and the last n characters.
- A pseudonym is still personal data. Whoever has the key can test guesses, and
  the text is not normalised, so `111.444.777-35` and `11144477735` differ.
- `restore(scrub(x)) == x` for any text without lone surrogates, which become
  U+FFFD. If the input already contains something
  shaped like a token, even a real token of the same vault, scrubbing gives it a
  token of its own (kind `LITERAL`) and restoring returns it literally. So scrub
  only new text: scrubbing a chat history twice needs restoring twice.
- The vault lives in memory only, grows with each new original until `clear()`,
  and is not wiped from memory. It cannot be pickled.
- The `repr()` of every object hides keys and originals. A `Match` holds no text.

### Streaming

```python
from scrubrs import StreamScrubber

chunks = ["Mail an", "a@exam", "ple.com", " today"]
assert "".join(StreamScrubber().scrub_iter(chunks)) == "Mail [EMAIL] today"
```

The output equals `scrub()` of the whole text wherever the chunks are cut. Text
that could still become part of a match is held back, usually the last word.
The buffer never exceeds `Scrubber.max_match_bytes`, 32 KiB with private keys
enabled, plus the chunk itself and up to about 2 KB. You can also call
`feed(chunk)` and, at the end, `finish()`. Without `finish()` the tail is lost.

### Logging

```python
import logging
from scrubrs import ScrubFilter

handler = logging.StreamHandler()
handler.addFilter(ScrubFilter())
logging.getLogger().addHandler(handler)

logging.warning("login failed for %s", "ana@example.com")  # login failed for [EMAIL]
```

Attach the filter to **every handler**. A filter on a logger does not see records
from child loggers. It scrubs the message, arguments, exception text, stack text
and `extra` fields. Things to know:

- The record is changed in place, so handlers that run later see scrubbed data,
  and handlers that ran earlier saw the original.
- Give all the filters the same `Scrubber`. They then recognise what is already
  scrubbed and scrub only what was changed since, so tokens are not wrapped
  twice. A `QueueHandler` passes on a copy, which is not recognised: with `Tokens`,
  filter on one side of the queue only.
- `exc_info` is replaced by scrubbed text in `exc_text`. Tools that need the
  exception object, such as error trackers, must run before this filter.
- `args` keeps its structure when it can. Other objects are kept if nothing is
  found in their `str()` and `repr()`; their attributes are **not** checked.
- Logger, thread, process, function and file names are **not** scrubbed.
- If scrubbing fails, the record goes out with its content withheld and a message
  that says so. The filter raises nothing itself; only a `KeyboardInterrupt` or
  `SystemExit` that arrives during scrubbing is passed on, after withholding.
- Signal handlers may log while a record is being scrubbed. `os.fork()` waits
  for other threads to finish restoring or feeding a stream, so that the child
  can use the same vault, stream and filter.

### JSON-like values and your own patterns

```python
from scrubrs import Config, CustomDetector, Scrubber, scrub_json

assert scrub_json({"user": ["ana@example.com", 7]}) == {"user": ["[EMAIL]", 7]}

orders = Scrubber(Config(custom=[CustomDetector("ORDER", r"\bORD-\d{6}\b", max_len=10)]))
assert orders.scrub("see ORD-123456") == "see [ORDER]"
```

`scrub_json` leaves keys alone unless you pass `keys=True`, and raises `TypeError`
for types it cannot check (dates, bytes, objects) unless you pass `default=str` or
similar. Floats, booleans and `None` pass through **unchecked**. An integer is checked
as written, so a CPF that lost its leading zero is missed; one of more than 4,300
digits raises `ValueError`, as in `json.dumps`. Each value is matched as if it stood
alone, so `^` in your own pattern matches at its start. Its key only counts as the
word that an SSN needs nearby: `{"ssn": "123-45-6789"}` is found.

Custom patterns use the [Rust `regex` syntax](https://docs.rs/regex/latest/regex/#syntax):
no look-around, no backreferences, and `\b` is the ASCII word boundary.

## What is detected

Use `Config(detectors=[...])` to choose. All are on by default.

| Kind | What matches | Checked by | Longest match, bytes |
|---|---|---|---|
| `EMAIL` | `local@domain.tld`, Unicode letters, also as `\u00ed`; `%40` for `@` | shape only | 512 |
| `PHONE` | `+` and 8-15 digits, with single separators; North American `415-555-2671`, `415.555.2671`, `(415) 555-2671`; Brazilian `(11) 91234-5678` | shape only | 40 |
| `IPV4`, `IPV6` | dotted quad; IPv6 in any text form | parsing | 15, 46 |
| `CARD` | 13-19 digits, plain or in the usual groups (*) | Luhn, prefix, length | 23 |
| `IBAN` | plain or in groups of four (*), any case | mod 97, country length | 64 |
| `CPF` | `111.444.777-35`, `111 444 777-35`, `11144477735` (*) | 2 check digits | 14 |
| `CNPJ` | numeric or alphanumeric, upper case, `12.ABC.345/01DE-35` (*) | 2 check digits | 18 |
| `RFC` | 12 or 13 characters, upper case, `GODE-561231-GR8` (*) | date, check digit | 24 |
| `CURP` | 18 characters, upper case, `BOXW 310820 HNERXN 09` (*) | date, check digit | 21 |
| `NIT` | `860324218-1`, 8-10 digits before the hyphen, or `860.324.218-1` | 1 check digit | 17 |
| `SSN` | `123-45-6789`, hyphens required, **near a word** (see below) | impossible ranges only | 11 |
| `AWS_ACCESS_KEY_ID` | `AKIA` or `ASIA` and 16 characters | shape only | 20 |
| `GITHUB_TOKEN` | `ghp_ gho_ ghu_ ghs_ ghr_ github_pat_`, old and 2026 forms | shape only | 16,384 |
| `JWT` | signed, unsigned or encrypted token, also without its last part | header has `alg` | 16,384 |
| `PRIVATE_KEY` | PEM block, also quoted, percent-encoded, as a list of lines, with log prefixes, or without its END line | BEGIN line | 32,768 |

(*) Between the groups there may be a space, dot, hyphen or nothing, in any mixture,
and in a CNPJ also a slash before the branch number. In an unusual mixture the
value must not be joined to more letters or digits by `.`, `-` or `/`. `NIT` has only the forms
shown: with its single check digit, 9.9 % of random numbers grouped 3-3-3-1 would
match. A CPF with the shape of an IPv4 address, a CNPJ with the shape of a time such as
`20261228-102030`, and one with spaces but without any digit in its first 12
characters are not reported.

A `JWT`, `GITHUB_TOKEN` or `PRIVATE_KEY` longer than its limit is replaced in several
consecutive pieces, `[JWT][JWT]`, so nothing of it is left.

**SSN.** With no checksum, `123-45-6789` could as well be an order number. By default
it is reported only if a word such as `SSN`, `user_ssn`, `ss#` or `social security`
stands within 64 bytes before it or 24 bytes after it, or if it follows another
reported SSN that closely. A table with the heading far away is therefore
**missed**. `Config(ssn_requires_context=False)` reports every such number.

**What may touch a value.** Any separator or non-ASCII character; escapes such as
`\n`, `\x3d`, `\u003d` and `%3D`; and ANSI colour codes. So may letters, with
these limits, which keep codes and versions apart from values:

- `CARD`, `CPF` and numeric or punctuated `CNPJ`: any letters.
- Values made of letters and digits, and those without a strong checksum: only a
  whole word, as in `ID10.0.0.1`, not `x9y10.0.0.1`. Before `RFC`, `NIT`, `SSN`, `IPV4`
  and phone numbers without `+` it needs two letters, so `v1.2.3.4` stays.
- `IPV6`: letters may only touch a first digit. `cafe::1` in `xcafe::1` may be code.

**Typography.** Inside `IBAN`, `CARD`, `CPF`, `CNPJ`, `CURP`, `RFC`, `NIT`, `SSN` and `PHONE`,
non-breaking spaces (U+00A0, U+2007, U+202F) count as spaces and Unicode hyphens
(U+2010 to U+2015, U+2212) as `-`. Soft hyphens, zero-width characters and direction
marks are skipped, up to four in a row; they do not count towards the longest
match. Positions always refer to the original text.

**Overlaps.** The match that starts first wins, then the longest, then custom
detectors in their order, then the built-in order in `DETECTORS`. If another
built-in value starts inside a match and ends after it, the rest of it becomes a
match of its own: `4047 0743 4074 5431 0251 8794` contains two valid card numbers
and gives `[CARD][CARD]`.

The algorithms and how far each could be confirmed are in [SOURCES.md](https://github.com/vieiradsousa/scrubrs/blob/main/SOURCES.md).

## False positives

`SSN`, `PHONE`, `EMAIL`, `IPV4` and `IPV6` have **no checksum**, so anything with the
right shape matches. A single check digit, as in `NIT`, lets about 1 in 11 random
numbers through; two digits, as in `CPF` and `CNPJ`, about 1 in 100.

Measured with all detectors on 200,000 random values of each kind, by
`python tests/noise.py`:

| Value | Reported as personal data | Kinds |
|---|---|---|
| Version `a.b.c.d` | 100 % | IPV4 |
| Order number, 3-3-4 digits | 64.0 % | PHONE |
| Order number, 9 digits, hyphen, 1 digit | 10.1 % | NIT |
| Order number, 16 digits | 2.7 % | CARD |
| Digits grouped 4-4-4-4, mixed separators | 2.7 % | CARD |
| Digits grouped 2-3-3-4-2, mixed separators | 1.6 % | CNPJ, PHONE, CARD |
| Order number, 14 digits | 1.3 % | CNPJ, CARD |
| Timestamp `YYYYMMDDHHMMSS` | 1.1 % | CNPJ |
| Digits grouped 3-3-3-2, mixed separators | 1.0 % | CPF, IPV4 |
| Digits grouped 3-3-3-1, mixed separators, the last a hyphen | 1.2 % | NIT |
| Order number, 11 digits | 1.0 % | CPF |
| Code, 14 of `A-Z0-9` | 0.08 % | CNPJ |
| Git SHA, 40 hex | 0.05 % | CPF, CARD, CNPJ |
| UUID, upper case, no hyphens | 0.04 % | CPF, CARD, CNPJ |
| UUID | 0.02 % | NIT, CPF, CARD, CNPJ, IBAN |
| Trace id, 16 hex | 0.02 % | CPF, CARD, IBAN, CNPJ |
| ISO 8601 and Unix timestamps, 7-digit git SHAs, `a.b.c` versions, floats, MAC addresses, 8- and 10-digit numbers, 3-2-4 digits | none seen | |

With `ssn_requires_context=False`, 88.9 % of the 3-2-4 digit numbers match as SSN.

Always matched: a four-part version in a path, `/opt/lib-1.2.3.4/`, as IPV4; and
`foo@1.2.3-rc.beta`, `git@github.com` and `icon@2x.png` as EMAIL.

If your logs are full of such numbers, switch the detector off.

## Known misses

- Names, addresses, dates of birth and all other free text.
- Phone numbers without `+` or the punctuation above, e.g. `4155552671`.
- SSNs without hyphens, or without a word nearby (see above); NITs without a check
  digit; lower-case CNPJ, RFC or CURP.
- RFCs with a wrong check digit, unless `rfc_check_digit=False`. Some issued
  RFCs are said to have one.
- Cards of networks outside the table in `src/checks.rs`, and UnionPay cards
  that do not follow Luhn.
- Emails at a host without a dot, IP-address hosts and quoted local parts. If a
  local part contains one of ``/ = ? { | } ` ``, what stands before it is left.
- Two values joined by one of `. - / _ + :`, which could be part of a longer
  number or code, as in `123-45-6789-415-555-2671`. Of 100,000 random pairs joined
  like this, 13.9 % were not fully removed; the share depends on the kinds.
- Digits other than ASCII `0-9`. Typographic or invisible characters inside emails,
  IP addresses, tokens and keys, and in any value if they are written as escapes,
  such as `\u00a0` in the output of `json.dumps`: use `scrub_json` before dumping.
- An IPv6 address directly after a word loses only its part from the first digit:
  `IDfe80::1` gives `IDfe[IPV6]`.
- Numbers split by a line break or a double space, and in scientific notation.
- AWS **secret** access keys, PGP keys, and any other secret.
- Encoded data: Base64, HTML entities, and percent-encoding, except around a value,
  in private keys, and as `%40` in an email or `%2B` before a phone number.

It can also take too much: a word glued to the end of an email or token, an
apostrophe before an email, a digit group after an international phone number
written with spaces, and, after a private key without END line, long codes in the
following 300 bytes. Lone surrogates in the input become U+FFFD in the output.

## Speed

Matching uses the lazy DFA of [regex-automata](https://docs.rs/regex-automata), the
engine behind the Rust `regex` crate. It never backtracks, and each start position
looks ahead a bounded distance, so time is linear in the input. The slowest of the
43 hostile inputs in `tests/test_hostile.py` ran at about 3 MB/s.

`benches/compare_scrubadub.py`, 2,000 synthetic log lines (113,629 bytes), macOS 15.7
on Apple silicon, CPython 3.10. Range of the median over four runs on a machine that
was busy with other work, so the ratio varies a lot:

| | Time | Replaced |
|---|---|---|
| scrubadub 2.0.1: email, card, phone | 185-214 ms | 360 |
| scrubrs: email, card, phone | 2.5-2.7 ms | 360 |
| scrubrs: all detectors | 5.0-5.3 ms | 360 |

This is one machine and one easy text. The two libraries do not follow the same
rules: scrubadub parses phone numbers with `phonenumbers`, which is more thorough.
Presidio and DataFog were not measured. The GIL is released for inputs of 2 KiB or
more.

## Development

```sh
cargo test
cargo clippy --all-targets --features python -- -D warnings
cargo fmt --check
maturin develop --release
pytest && mypy && ruff check . && ruff format --check .
```

The tests compare every checksum with python-stdnum. All identifiers are synthetic.

## License

Apache-2.0. See [NOTICE](https://github.com/vieiradsousa/scrubrs/blob/main/NOTICE) for the Rust code in the compiled module.
