"""Synthetic identifiers. Check digits come from python-stdnum, not from scrubrs.

Secret-shaped values are assembled at run time, so that no source file contains
anything a secret scanner would report.
"""

from __future__ import annotations

import base64
import json
import random
import string

from stdnum import iban, luhn
from stdnum.br import cnpj, cpf
from stdnum.co import nit
from stdnum.mx import curp, rfc

UPPER = string.ascii_uppercase
DIGITS = string.digits


def pick(r: random.Random, chars: str, n: int) -> str:
    return "".join(r.choice(chars) for _ in range(n))


def yymmdd(r: random.Random) -> str:
    return f"{r.randrange(100):02}{r.randint(1, 12):02}{r.randint(1, 28):02}"


def make_cpf(r: random.Random) -> str:
    base = pick(r, DIGITS, 9)
    return base + cpf._calc_check_digits(base)


def make_cnpj(r: random.Random, chars: str = DIGITS) -> str:
    base = pick(r, chars, 12)
    return base + cnpj.calc_check_digits(base)


def make_nit(r: random.Random) -> str:
    base = str(r.randrange(800_000_000, 1_000_000_000))
    return f"{base}-{nit.calc_check_digit(base)}"


def make_rfc(r: random.Random, letters: int) -> str:
    # `&` and `Ñ` are not put first, where scrubrs takes them for a separator if
    # what follows is an RFC of its own.
    name = pick(r, UPPER, 1) + pick(r, UPPER + "&Ñ", letters - 1)
    base = name + yymmdd(r) + pick(r, "123456789ABCDEFGHJK", 2)
    return base + rfc.calc_check_digit(base)


def make_curp(r: random.Random) -> str:
    base = f"XA{pick(r, UPPER, 2)}{yymmdd(r)}{r.choice('HM')}DF{pick(r, 'BCDFGHJKLM', 3)}0"
    return base + curp.calc_check_digit(base)


def make_iban(r: random.Random, country: str, length: int) -> str:
    bban = pick(r, DIGITS, length - 4)
    return country + iban.calc_check_digits(f"{country}00{bban}") + bban


def make_card(r: random.Random, prefix: str, length: int) -> str:
    base = prefix + pick(r, DIGITS, length - 1 - len(prefix))
    return base + luhn.calc_check_digit(base)


def _b64(value: object) -> str:
    raw = json.dumps(value, separators=(",", ":")).encode()
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def make_jwt(r: random.Random) -> str:
    return (
        f"{_b64({'alg': 'HS256', 'typ': 'JWT'})}.{_b64({'sub': 'x'})}.{pick(r, DIGITS + UPPER, 43)}"
    )


def make_aws(r: random.Random) -> str:
    return r.choice(["AK", "AS"]) + "IA" + pick(r, UPPER + "234567", 16)


def make_github(r: random.Random) -> list[str]:
    body = string.ascii_letters + DIGITS
    return [
        *(f"gh{c}" + "_" + pick(r, body, 36) for c in "pousr"),
        "github" + "_pat_" + pick(r, body, 22) + "_" + pick(r, body, 59),
        "gh" + "s_" + "123456_" + make_jwt(r),
    ]


def make_pem(r: random.Random, label: str = "", newline: str = "\n", end: bool = True) -> str:
    dashes = "-" * 5
    name = f"{label} PRIVATE KEY".strip()
    lines = [f"{dashes}BEGIN {name}{dashes}"]
    lines += [pick(r, string.ascii_letters + DIGITS + "+/", 64) for _ in range(5)]
    lines += [pick(r, string.ascii_letters, 30) + "=="]
    if end:
        lines += [f"{dashes}END {name}{dashes}"]
    return newline.join(lines)
