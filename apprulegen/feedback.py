"""Учёт обратной связи оператора (функция Ф12; записка п. 3.8).

Формат файла разметки – CSV или JSON Lines с полями:
  rule_id  – идентификатор сработавшего правила (Sigma id);
  label    – FP (ложное) или TP (истинное);
  event    – JSON с полями события (как в журнале Sysmon/Windows), либо
  event_id – идентификатор события в хранилище СЗИ.
Ложные срабатывания добавляются в выборку «feedback» как легитимная активность и
учитываются при следующем построении модели и формировании фильтров."""
from __future__ import annotations

import csv
import json

from .collect.parse import from_flat
from .normalize import Normalizer, event_row
from .storage import Storage
from .util import now_ts


def read_labels(path: str) -> list[dict]:
    rows: list[dict] = []
    if path.lower().endswith(".csv"):
        with open(path, "r", encoding="utf-8-sig", newline="") as f:
            for r in csv.DictReader(f):
                rows.append(dict(r))
    else:
        with open(path, "r", encoding="utf-8-sig") as f:
            for line in f:
                line = line.strip()
                if line:
                    rows.append(json.loads(line))
    return rows


def import_labels(db: Storage, normalizer: Normalizer, path: str) -> dict:
    rows = read_labels(path)
    session = db.new_session("feedback", path)
    added = fp = tp = 0
    ev_rows = []
    for r in rows:
        label = str(r.get("label", "")).upper()
        if label not in ("FP", "TP"):
            continue
        ev_id = r.get("event_id")
        if label == "FP":
            fp += 1
            raw = r.get("event")
            if isinstance(raw, str) and raw.strip():
                raw = json.loads(raw)
            ev = from_flat(raw) if isinstance(raw, dict) else None
            if ev is None and ev_id:
                row = db.query_one("SELECT * FROM events WHERE id=?", (int(ev_id),))
                if row:
                    db.execute("UPDATE events SET split='feedback' WHERE id=?", (int(ev_id),))
                    added += 1
            elif ev is not None:
                fields, norm, subjects = normalizer.process(ev)
                ev_rows.append(event_row(session, ev, fields, norm, subjects, "feedback"))
                added += 1
        else:
            tp += 1
        db.execute("INSERT INTO labels(created_at, rule_id, label, event_id, note) VALUES(?,?,?,?,?)",
                   (now_ts(), r.get("rule_id"), label, int(ev_id) if ev_id else None, r.get("note", "")))
    if ev_rows:
        db.add_events(ev_rows)
    if normalizer.pseudo:
        normalizer.pseudo.flush()
    db.finish_session(session)
    return {"rows": len(rows), "FP": fp, "TP": tp, "added_to_model": added}
