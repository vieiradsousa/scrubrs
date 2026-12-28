# Changelog

## 0.1.0 - unreleased

First version.

- 16 built-in detectors: email, phone, IPv4, IPv6, payment card, IBAN, CPF, CNPJ
  (numeric and alphanumeric), RFC, CURP, NIT, SSN, AWS access key ID, GitHub
  token, JWT and PEM private key.
- Custom detectors in Rust `regex` syntax.
- Replacement by label, mask, HMAC-SHA256 pseudonym, or token with an in-memory
  vault.
- `StreamScrubber` for chunked text, `ScrubFilter` for `logging`, and
  `scrub_json` for nested values.
- An SSN is reported only near a word such as `SSN`, unless
  `ssn_requires_context=False`.
- Non-breaking spaces, Unicode hyphens and invisible characters inside numbers
  are recognised.
