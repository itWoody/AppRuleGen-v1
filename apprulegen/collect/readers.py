"""Чтение событий из файлов EVTX и JSONL (ретроспективный анализ)."""
from __future__ import annotations

import json
from typing import Iterator

from .parse import from_flat, parse_event_xml


def read_evtx(path: str) -> Iterator[dict]:
    """Последовательное чтение файла EVTX (библиотека python-evtx)."""
    try:
        from Evtx.Evtx import Evtx  # type: ignore
    except ImportError as exc:  # pragma: no cover
        raise RuntimeError("Для чтения EVTX установите пакет python-evtx") from exc
    with Evtx(path) as log:
        for record in log.records():
            try:
                xml_text = record.xml()
            except Exception:  # повреждённая запись – пропуск
                continue
            ev = parse_event_xml(xml_text)
            if ev:
                yield ev


def read_jsonl(path: str) -> Iterator[dict]:
    """JSON Lines: одна запись события на строку (формат СЗИ или плоский экспорт SIEM)."""
    with open(path, "r", encoding="utf-8-sig") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            ev = from_flat(rec)
            if ev:
                yield ev


def read_any(path: str) -> Iterator[dict]:
    low = path.lower()
    if low.endswith(".evtx"):
        yield from read_evtx(path)
    elif low.endswith((".jsonl", ".json", ".ndjson")):
        yield from read_jsonl(path)
    elif low.endswith(".xml"):
        with open(path, "r", encoding="utf-8-sig") as f:
            text = f.read()
        # файл с последовательностью элементов <Event> (экспорт wevtutil qe /f:xml)
        for chunk in text.split("<Event ")[1:]:
            ev = parse_event_xml("<Event " + chunk.split("</Event>")[0] + "</Event>")
            if ev:
                yield ev
    else:
        raise ValueError(f"Неподдерживаемый формат файла: {path}")
