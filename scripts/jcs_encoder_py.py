#!/usr/bin/env python3
"""Independent RFC 8785 (JCS) reference encoder using Python 3 stdlib only.

Lineage: python-stdlib-jcs-ref (shares zero code with 3leaps/canonprims).
Reads raw JSON from stdin and writes exact RFC 8785 canonical UTF-8 bytes to stdout.
"""

import json
import math
import struct
import sys
from decimal import Decimal


class JCSRefusal(Exception):
    pass


def _check_utf16_no_lone_surrogates(s: str) -> bytes:
    try:
        return s.encode("utf-16-be")
    except UnicodeEncodeError as exc:
        raise JCSRefusal(f"lone surrogate in string: {exc}") from exc


def _format_jcs_string(s: str) -> str:
    _check_utf16_no_lone_surrogates(s)
    out = ['"']
    for ch in s:
        cp = ord(ch)
        if cp == 0x08:
            out.append("\\b")
        elif cp == 0x09:
            out.append("\\t")
        elif cp == 0x0A:
            out.append("\\n")
        elif cp == 0x0C:
            out.append("\\f")
        elif cp == 0x0D:
            out.append("\\r")
        elif cp == 0x22:
            out.append('\\"')
        elif cp == 0x5C:
            out.append("\\\\")
        elif cp < 0x20:
            out.append(f"\\u{cp:04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _format_jcs_number(val) -> str:
    if isinstance(val, bool):
        raise AssertionError("bool handled separately")
    f = float(val)
    if math.isinf(f) or math.isnan(f):
        raise JCSRefusal("non-finite number")

    # IEEE-754 -0.0 and +0.0 serialize as "0".
    if f == 0.0:
        return "0"

    sign = "-" if f < 0 else ""
    af = abs(f)
    # Python 3.12+ repr(float) uses David Gay / Ryū shortest round-trip digits.
    # Extract shortest significant digits m and base-10 exponent e such that af = m * 10**(e - len(digits) + 1).
    s = repr(af).lower()
    if "e" in s:
        mant, exp_str = s.split("e", 1)
        exp = int(exp_str)
    else:
        mant = s
        exp = 0

    if "." in mant:
        int_part, frac_part = mant.split(".", 1)
        raw_digits = int_part + frac_part
        stripped = raw_digits.lstrip("0")
        leading_zeros = len(raw_digits) - len(stripped)
        n = exp + len(int_part) - leading_zeros
        digits = stripped
    else:
        stripped = mant.lstrip("0")
        leading_zeros = len(mant) - len(stripped)
        n = exp + len(mant) - leading_zeros
        digits = stripped

    digits = digits.rstrip("0") or "0"
    k = len(digits)
    # Now af == int(digits) * 10**(n - k), with 10**(k-1) <= int(digits) < 10**k.
    # ES6 Number::toString (RFC 8785 §3.2.2.3):
    if k <= n <= 21:
        return sign + digits + ("0" * (n - k))
    if 0 < n <= 21:
        return sign + digits[:n] + "." + digits[n:]
    if -6 < n <= 0:
        return sign + "0." + ("0" * (-n)) + digits
    # Exponential notation
    exp_num = n - 1
    exp_sign = "+" if exp_num >= 0 else "-"
    mant_out = digits if k == 1 else (digits[0] + "." + digits[1:])
    return f"{sign}{mant_out}e{exp_sign}{abs(exp_num)}"


def _parse_strict_json(raw_bytes: bytes):
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise JCSRefusal(f"invalid UTF-8: {exc}") from exc

    def pairs_hook(pairs):
        obj = {}
        for k, v in pairs:
            _check_utf16_no_lone_surrogates(k)
            if k in obj:
                raise JCSRefusal(f"duplicate object member: {k!r}")
            obj[k] = v
        return obj

    def parse_const(tok):
        raise JCSRefusal(f"non-JSON constant: {tok}")

    def parse_int(tok):
        digits = len(tok) - (1 if tok.startswith("-") else 0)
        if digits > 309:
            raise JCSRefusal("integer outside binary64 range")
        f = float(tok)
        if math.isinf(f) or math.isnan(f):
            raise JCSRefusal("number overflow")
        val = int(tok)
        if int(f) != val and _format_jcs_number(f) != tok:
            raise JCSRefusal("integer not representable in IEEE-754 binary64")
        return f

    def parse_float(tok):
        f = float(tok)
        if math.isinf(f) or math.isnan(f):
            raise JCSRefusal("float overflow")
        # Re-pack via IEEE-754 binary64
        f = struct.unpack(">d", struct.pack(">d", f))[0]
        return f

    try:
        return json.loads(
            text,
            object_pairs_hook=pairs_hook,
            parse_constant=parse_const,
            parse_int=parse_int,
            parse_float=parse_float,
        )
    except JCSRefusal:
        raise
    except Exception as exc:
        raise JCSRefusal(f"invalid JSON: {exc}") from exc


def serialize_jcs(node) -> str:
    if node is None:
        return "null"
    if node is True:
        return "true"
    if node is False:
        return "false"
    if isinstance(node, str):
        return _format_jcs_string(node)
    if isinstance(node, (int, float)):
        return _format_jcs_number(node)
    if isinstance(node, list):
        return "[" + ",".join(serialize_jcs(item) for item in node) + "]"
    if isinstance(node, dict):
        # RFC 8785 §3.2.3: Sort member names lexicographically by UTF-16 code units (big-endian 16-bit unsigned words).
        sorted_items = sorted(node.items(), key=lambda kv: _check_utf16_no_lone_surrogates(kv[0]))
        parts = [f"{_format_jcs_string(k)}:{serialize_jcs(v)}" for k, v in sorted_items]
        return "{" + ",".join(parts) + "}"
    raise JCSRefusal(f"unsupported type: {type(node)}")


def main() -> int:
    raw = sys.stdin.buffer.read()
    try:
        parsed = _parse_strict_json(raw)
        out = serialize_jcs(parsed).encode("utf-8")
    except JCSRefusal as exc:
        sys.stderr.write(f"jcs_encoder_py: {exc}\n")
        return 1
    sys.stdout.buffer.write(out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
