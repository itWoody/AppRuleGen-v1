"""Вспомогательные функции: хеши, время, YAML, платформа."""
from __future__ import annotations

import datetime as _dt
import hashlib
import json
import sys
import uuid
from typing import Any

import yaml

IS_WINDOWS = sys.platform.startswith("win")


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def now_ts() -> float:
    return _dt.datetime.now(_dt.timezone.utc).timestamp()


def ts_to_iso(ts: float) -> str:
    return _dt.datetime.fromtimestamp(ts, _dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def iso_to_ts(text: str) -> float:
    """Разбор времени Windows/Sysmon/ISO 8601 в метку UTC."""
    t = text.strip().replace("Z", "+00:00")
    if " " in t and "T" not in t:
        t = t.replace(" ", "T", 1)
    # отбрасываем избыточную точность (7 знаков у Windows)
    if "." in t:
        head, tail = t.split(".", 1)
        frac = ""
        rest = ""
        for i, ch in enumerate(tail):
            if ch.isdigit():
                frac += ch
            else:
                rest = tail[i:]
                break
        t = head + "." + frac[:6] + rest
    d = _dt.datetime.fromisoformat(t)
    if d.tzinfo is None:
        d = d.replace(tzinfo=_dt.timezone.utc)
    return d.timestamp()


def today() -> str:
    return _dt.date.today().strftime("%Y-%m-%d")


def new_uuid() -> str:
    return str(uuid.uuid4())


class _SigmaDumper(yaml.SafeDumper):
    """YAML в стиле правил Sigma: отступы 4, без сортировки ключей."""

    def increase_indent(self, flow=False, indentless=False):  # noqa: D401
        return super().increase_indent(flow, False)


def _str_presenter(dumper, data):
    style = "'" if any(c in data for c in ":\\*#{}[]&!|>%@`\"") or data.strip() != data or data == "" else None
    if "\n" in data:
        style = "|"
    return dumper.represent_scalar("tag:yaml.org,2002:str", data, style=style)


_SigmaDumper.add_representer(str, _str_presenter)


def sigma_dump(doc: dict) -> str:
    return yaml.dump(doc, Dumper=_SigmaDumper, allow_unicode=True, sort_keys=False, indent=4, width=1000)


def basename(path: str) -> str:
    if not path:
        return ""
    p = path.replace("/", "\\")
    return p.rsplit("\\", 1)[-1]


def dirname(path: str) -> str:
    p = (path or "").replace("/", "\\")
    return p.rsplit("\\", 1)[0] if "\\" in p else ""
