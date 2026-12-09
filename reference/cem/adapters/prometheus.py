"""Strict parser for the Prometheus text exposition format (samples only), spec 4.2.

Lines are split on LF with one trailing CR removed, then trimmed of ASCII
spaces and tabs. Empty lines and lines starting with '#' are ignored. A line
that cannot be parsed is reported in `errors` (or raises when no list is given);
it never yields a sample.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

NAME = re.compile(r"[a-zA-Z_:][a-zA-Z0-9_:]*")
LABEL = re.compile(r"[a-zA-Z_][a-zA-Z0-9_]*")
ESCAPES = {"n": "\n", "\\": "\\", '"': '"'}


class ParseError(ValueError):
    pass


@dataclass(frozen=True)
class Sample:
    name: str
    labels: dict[str, str]
    value: str
    timestamp_ms: str | None
    line: str


def _labels(s: str, i: int) -> tuple[dict[str, str], int]:
    labels: dict[str, str] = {}
    n = len(s)
    while True:
        while i < n and s[i] in " \t":
            i += 1
        if i < n and s[i] == "}":
            return labels, i + 1
        m = LABEL.match(s, i)
        if not m:
            raise ParseError("bad label name")
        key, i = m.group(0), m.end()
        if s[i:i + 2] != '="':
            raise ParseError("label value must be quoted")
        i += 2
        buf = []
        while True:
            if i >= n:
                raise ParseError("unterminated label value")
            c = s[i]
            if c == "\\":
                if i + 1 >= n or s[i + 1] not in ESCAPES:
                    raise ParseError("unknown escape in label value")
                buf.append(ESCAPES[s[i + 1]])
                i += 2
            elif c == '"':
                i += 1
                break
            else:
                buf.append(c)
                i += 1
        if key in labels:
            raise ParseError(f"duplicate label {key}")
        labels[key] = "".join(buf)
        while i < n and s[i] in " \t":
            i += 1
        if i < n and s[i] == ",":
            i += 1
        elif i < n and s[i] == "}":
            continue
        else:
            raise ParseError("expected ',' or '}'")


def parse(text: str, errors: list[str] | None = None) -> list[Sample]:
    out: list[Sample] = []
    for raw in text.split("\n"):
        line = raw[:-1] if raw.endswith("\r") else raw
        line = line.strip(" \t")
        if not line or line.startswith("#"):
            continue
        try:
            m = NAME.match(line)
            if not m:
                raise ParseError("bad metric name")
            name, i = m.group(0), m.end()
            labels: dict[str, str] = {}
            if i < len(line) and line[i] == "{":
                labels, i = _labels(line, i + 1)
            rest = [tok for tok in re.split(r"[ \t]+", line[i:]) if tok]   # WS = spaces and tabs only
            if not rest or len(rest) > 2 or (i < len(line) and line[i] not in " \t"):
                raise ParseError("expected value [timestamp]")
            labels = {k: v for k, v in labels.items() if v != ""}   # an empty label value means the label is absent
            out.append(Sample(name, labels, rest[0], rest[1] if len(rest) > 1 else None, line))
        except ParseError as exc:
            if errors is None:
                raise
            errors.append(f"unparseable line ({exc}): {line[:120]}")
    return out
