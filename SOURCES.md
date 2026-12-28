# Where the rules come from

"Primary" means the body that issues the format. Where no primary source could
be read, this file says so, and the check rests on agreement with python-stdnum
2.2, an independent implementation that the tests use as a reference.
Pages were read in December 2026.

| Format | Check | Source | Status |
|---|---|---|---|
| CNPJ | mod 11, letters count as ASCII - 48 | [SERPRO calculation PDF](https://serpro.gov.br/menu/noticias/videos/calculodvcnpjalfanaumerico.pdf), [Receita Federal FAQ](https://www.gov.br/receitafederal/pt-br/centrais-de-conteudo/publicacoes/perguntas-e-respostas/cnpj/cnpj-alfanumerico.pdf) | Primary, read. Both worked examples are tests. The FAQ gives July 2026 as the start of the alphanumeric format. |
| NIT | mod 11 with prime weights | [DIAN Orden Administrativa 4 of 1989, annex 3](https://normograma.dian.gov.co/dian/compilacion/docs/orden_administrativa_dian_0004_1989.htm) | Primary, read; its example is a test. It shows nine weights. The tenth, for 10-digit numbers, comes from python-stdnum. |
| CPF | mod 11 | No official page describing the calculation was found | Same mod 11 as CNPJ with weights 10-2 and 11-2. Checked against python-stdnum only. |
| CURP | date, mod 10 | [Instructivo normativo, DOF 18 June 2018](https://dof.gob.mx/nota_detalle_popup.php?codigo=5526717) | Primary for the 18 positions. It says a check digit exists but not how to compute it: that is checked against python-stdnum only. `X` in position 11 is accepted because [the electoral institute reports](https://repositoriodocumental.ine.mx/xmlui/bitstream/handle/123456789/147568/crfe-1se-2023-01-18-p6-informe.pdf) that such CURPs are issued; this was seen in search results, not read in a rule. |
| RFC | date, mod 11 | python-stdnum, which cites a tax authority document at infomex.org.mx that is no longer there | No primary source could be read. python-stdnum estimates that about 1.5 % of RFCs in use have a wrong check digit. |
| IBAN | mod 97-10, length per country | [SWIFT IBAN registry](https://www.swift.com/standards/data-standards/iban) | The registry refused automated download. The 89 lengths are those of release 101 as shipped in python-stdnum, and agree with [iban.com](https://www.iban.com/structure). Release 103 exists and was not compared. |
| Payment card | Luhn, prefix, length | [Mastercard BIN ranges](https://developer.mastercard.com/bin-lookup/documentation/data-elements/), [credit-card-type](https://github.com/braintree/credit-card-type/blob/main/src/lib/card-types.ts), [Wikipedia](https://en.wikipedia.org/wiki/Payment_card_number) | Mastercard is primary, seen in search results. The other ranges are from secondary sources. Luhn is specified in ISO/IEC 7812-1, which is not free to read; checked against python-stdnum. |
| SSN | structure and a word nearby, **no checksum exists** | [SSA randomization FAQ](https://www.ssa.gov/employer/randomizationfaqs.html) | Primary, seen in search results; the page refused automated download. |
| Phone | structure only, **no checksum exists** | [ITU-T E.164](https://www.itu.int/rec/T-REC-E.164) (at most 15 digits) | From general knowledge; the document was not read. |
| Email | structure only, **no checksum exists** | [RFC 5322](https://www.rfc-editor.org/rfc/rfc5322), [RFC 6531](https://www.rfc-editor.org/rfc/rfc6531) | A deliberate subset. |
| IPv4, IPv6 | parsed, **no checksum exists** | [RFC 4291](https://www.rfc-editor.org/rfc/rfc4291) | IPv6 is parsed by the Rust standard library. |
| AWS access key ID | prefix and length, **no checksum known** | [IAM identifiers](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_identifiers.html) | Primary for the prefixes AKIA and ASIA. The length of 20 is common knowledge, not stated there. |
| GitHub token | prefix and shape | [Token formats](https://github.blog/engineering/platform-security/behind-githubs-new-authentication-token-formats/), [stateless installation tokens](https://github.blog/changelog/2026-10-02-stateless-github-app-installation-tokens-rolled-out/) | Primary, read. The classic tokens end in a CRC32 that scrubrs does **not** check, so that a changed format is still redacted. The shape after `github_pat_` is not documented. |
| JWT | header decodes and contains `"alg"` | [RFC 7519](https://www.rfc-editor.org/rfc/rfc7519), [RFC 7515](https://www.rfc-editor.org/rfc/rfc7515) | The signature is not and cannot be checked. Encrypted tokens are described in [RFC 7516](https://www.rfc-editor.org/rfc/rfc7516). |
| PEM private key | BEGIN and END lines | [RFC 7468](https://www.rfc-editor.org/rfc/rfc7468) | The content is not decoded. |
