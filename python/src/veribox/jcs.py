# SPDX-License-Identifier: Apache-2.0
"""RFC 8785 (JCS) Canonical JSON serializer and strict duplicate-key-rejecting parser."""

from __future__ import annotations

import json
import math
from typing import Any, List, Tuple, Union

MAX_SAFE_INT = 9007199254740991  # 2^53 - 1

ERR_INVALID_JSON = "ERR_INVALID_JSON"
ERR_DUPLICATE_KEY = "ERR_DUPLICATE_KEY"
ERR_SCHEMA_INVALID = "ERR_SCHEMA_INVALID"


class JCSDecodeError(Exception):
    """Raised when JSON decoding or RFC 8785 canonicalization fails."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def _no_dup_pairs(pairs: List[Tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for k, v in pairs:
        if k in obj:
            raise JCSDecodeError(ERR_DUPLICATE_KEY, f"duplicate JSON object key {k!r}")
        obj[k] = v
    return obj


def _reject_constant(token: str) -> Any:
    raise JCSDecodeError(ERR_INVALID_JSON, f"non-standard JSON constant {token!r} is forbidden")


def _reject_surrogates(value: Any) -> None:
    """Reject unpaired UTF-16 surrogates (U+D800..U+DFFF) anywhere in decoded JSON."""
    stack: List[Any] = [value]
    while stack:
        cur = stack.pop()
        if isinstance(cur, str):
            try:
                cur.encode("utf-8")
            except UnicodeEncodeError as exc:
                raise JCSDecodeError(
                    ERR_INVALID_JSON,
                    f"string contains unpaired UTF-16 surrogate: {exc}",
                ) from exc
        elif isinstance(cur, dict):
            for k, v in cur.items():
                stack.append(k)
                stack.append(v)
        elif isinstance(cur, list):
            stack.extend(cur)


def decode_strict_json(data: Union[str, bytes]) -> Any:
    """Parse JSON while rejecting duplicate object keys, lone surrogates, NaN/Infinity, and invalid UTF-8."""
    if isinstance(data, bytes):
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise JCSDecodeError(ERR_INVALID_JSON, f"input is not valid UTF-8: {exc}") from exc
    elif isinstance(data, str):
        text = data
    else:
        raise JCSDecodeError(ERR_INVALID_JSON, f"expected str or bytes, got {type(data).__name__}")

    try:
        parsed = json.loads(
            text,
            object_pairs_hook=_no_dup_pairs,
            parse_constant=_reject_constant,
        )
    except JCSDecodeError:
        raise
    except (json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise JCSDecodeError(ERR_INVALID_JSON, str(exc)) from exc

    _reject_surrogates(parsed)
    return parsed


def format_es6_float(value: float) -> str:
    """Format an IEEE 754 binary64 float per ECMAScript ES6 Number::toString (RFC 8785 Section 3.2.2.3)."""
    if math.isnan(value) or math.isinf(value):
        raise JCSDecodeError(ERR_INVALID_JSON, "NaN and Infinity are forbidden in RFC 8785")
    if value == 0.0:
        return "0"

    sign = "-" if value < 0.0 else ""
    s = repr(abs(value))
    if "e" in s or "E" in s:
        mant, exp_s = s.lower().split("e")
        exp = int(exp_s)
    else:
        mant = s
        exp = 0

    if "." in mant:
        int_part, frac_part = mant.split(".")
    else:
        int_part, frac_part = mant, ""

    combined = int_part + frac_part
    n = len(int_part) + exp
    stripped_left = combined.lstrip("0")
    n -= len(combined) - len(stripped_left)
    digits = stripped_left.rstrip("0")
    k = len(digits)
    e = n - 1

    if k <= n <= 21:
        return sign + digits + ("0" * (n - k))
    if 0 < n <= 21:
        return sign + digits[:n] + "." + digits[n:]
    if -6 < n <= 0:
        return sign + "0." + ("0" * (-n)) + digits

    exp_out = f"+{e}" if e >= 0 else str(e)
    if k == 1:
        return f"{sign}{digits}e{exp_out}"
    return f"{sign}{digits[0]}.{digits[1:]}e{exp_out}"


def _encode_jcs_string(s: str) -> str:
    try:
        s.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise JCSDecodeError(ERR_INVALID_JSON, f"string contains invalid Unicode/surrogate: {exc}") from exc

    out = ['"']
    for ch in s:
        code = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif ch == "\b":
            out.append("\\b")
        elif ch == "\f":
            out.append("\\f")
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif code < 0x20:
            out.append(f"\\u{code:04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _write_canonical(value: Any, parts: List[str]) -> None:
    if value is None:
        parts.append("null")
    elif isinstance(value, bool):
        parts.append("true" if value else "false")
    elif isinstance(value, int):
        if value < -MAX_SAFE_INT or value > MAX_SAFE_INT:
            raise JCSDecodeError(
                ERR_SCHEMA_INVALID,
                f"integer outside I-JSON safe range [±{MAX_SAFE_INT}]",
            )
        parts.append(str(value))
    elif isinstance(value, float):
        parts.append(format_es6_float(value))
    elif isinstance(value, str):
        parts.append(_encode_jcs_string(value))
    elif isinstance(value, (list, tuple)):
        parts.append("[")
        for idx, elem in enumerate(value):
            if idx > 0:
                parts.append(",")
            _write_canonical(elem, parts)
        parts.append("]")
    elif isinstance(value, dict):
        items: List[Tuple[bytes, str, Any]] = []
        for k, v in value.items():
            if not isinstance(k, str):
                raise JCSDecodeError(ERR_INVALID_JSON, f"JSON object key must be str, got {type(k).__name__}")
            try:
                utf16_key = k.encode("utf-16-be")
            except UnicodeEncodeError as exc:
                raise JCSDecodeError(ERR_INVALID_JSON, f"invalid Unicode in object key: {exc}") from exc
            items.append((utf16_key, k, v))
        items.sort(key=lambda item: item[0])
        parts.append("{")
        for idx, (_, k, v) in enumerate(items):
            if idx > 0:
                parts.append(",")
            parts.append(_encode_jcs_string(k))
            parts.append(":")
            _write_canonical(v, parts)
        parts.append("}")
    else:
        raise JCSDecodeError(ERR_INVALID_JSON, f"unsupported JSON type {type(value).__name__}")


def canonicalize(value: Any) -> bytes:
    """Serialize a Python JSON-compatible value to RFC 8785 UTF-8 canonical bytes."""
    parts: List[str] = []
    _write_canonical(value, parts)
    return "".join(parts).encode("utf-8")


def canonicalize_json(data: Union[str, bytes]) -> bytes:
    """Strictly parse raw JSON (rejecting duplicate keys) and return RFC 8785 bytes."""
    return canonicalize(decode_strict_json(data))
