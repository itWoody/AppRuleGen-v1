"""Модель легитимного поведения M = <M_U, M_A, M_S, C, T_н> (функция Ф5; записка п. 2.2, 2.8).

Элемент модели: (объект, контекст, признак, значение) -> частота n.
Стабилизация: показатель новизны окна S_t < ε в течение k окон подряд."""
from __future__ import annotations

import json
import math
from collections import defaultdict
from dataclasses import dataclass, field

from .config import Settings
from .storage import Storage
from .util import canonical_json, now_ts, sha256_text

OBJECT_NAMES = {"user": "Пользователь", "app": "Приложение", "os": "ОС"}


@dataclass
class Model:
    model_id: int
    version: int
    items: dict = field(default_factory=dict)      # (obj, ctx, feat) -> {value: count}
    numeric: dict = field(default_factory=dict)    # (obj, ctx, feat) -> (mean, std, n)
    alpha: float = 1.0
    frozen: bool = False
    hash: str = ""
    stats: dict = field(default_factory=dict)

    # --- частоты и редкость (формулы записки п. 2.8)
    def values(self, obj: str, ctx: str, feat: str) -> dict:
        return self.items.get((obj, ctx, feat), {})

    def prob(self, obj: str, ctx: str, feat: str, val: str) -> float:
        vals = self.values(obj, ctx, feat)
        n_total = sum(vals.values())
        return (vals.get(val, 0) + self.alpha) / (n_total + self.alpha * max(len(vals), 1))

    def rarity(self, obj: str, ctx: str, feat: str, val: str) -> float:
        return -math.log2(self.prob(obj, ctx, feat, val))

    def contains(self, obj: str, ctx: str, feat: str, val: str) -> bool:
        return val in self.values(obj, ctx, feat)

    def zscore(self, obj: str, ctx: str, feat: str, x: float) -> float:
        m = self.numeric.get((obj, ctx, feat))
        if not m:
            return 0.0
        mean, std, _ = m
        return (x - mean) / std if std > 1e-9 else (0.0 if abs(x - mean) < 1e-9 else 10.0)

    def contexts(self, obj: str | None = None) -> list[tuple[str, str]]:
        return sorted({(o, c) for (o, c, _f) in self.items if obj is None or o == obj})

    def context_total(self, obj: str, ctx: str) -> int:
        return sum(sum(v.values()) for (o, c, _f), v in self.items.items() if o == obj and c == ctx)

    def canonical(self) -> str:
        rows = sorted([o, c, f, v, n] for (o, c, f), vals in self.items.items() for v, n in vals.items())
        return canonical_json(rows)


# ------------------------------------------------------------------ разбиение выборки
def assign_splits(db: Storage, settings: Settings) -> dict:
    """E_об – первые train_fraction периода наблюдения, E_к – остаток (по времени)."""
    row = db.query_one("SELECT MIN(ts) AS a, MAX(ts) AS b FROM events e JOIN sessions s ON s.id=e.session_id "
                       "WHERE s.kind='observation'")
    if not row or row["a"] is None:
        return {"train": 0, "control": 0}
    t0, t1 = row["a"], row["b"]
    cut = t0 + (t1 - t0) * settings.train_fraction
    db.execute("UPDATE events SET split = CASE WHEN ts <= ? THEN 'train' ELSE 'control' END "
               "WHERE session_id IN (SELECT id FROM sessions WHERE kind='observation')", (cut,))
    db.execute("UPDATE events SET split='attack' WHERE session_id IN (SELECT id FROM sessions WHERE kind='attack')")
    db.execute("UPDATE events SET split='holdout' WHERE session_id IN (SELECT id FROM sessions WHERE kind='holdout')")
    db.execute("UPDATE events SET split='feedback' WHERE session_id IN (SELECT id FROM sessions WHERE kind='feedback')")
    return {"train": db.count_events("split='train'"), "control": db.count_events("split='control'"),
            "start": t0, "cut": cut, "end": t1}


# ------------------------------------------------------------------ построение
def build_model(db: Storage, settings: Settings, exclude_ids: set[int] | None = None,
                progress=None) -> Model:
    exclude_ids = exclude_ids or set()
    win = settings.window_seconds
    counts: dict = defaultdict(lambda: defaultdict(int))
    first: dict = {}
    last: dict = {}
    seen: set = set()
    novelty: list[tuple[float, float, int, int]] = []
    win_counts: dict = defaultdict(lambda: defaultdict(int))   # window -> (obj,ctx,etype) -> n
    cur_win = None
    cur_set: set = set()
    n_events = 0
    t_min = t_max = None

    def close_window(w):
        if w is None or not cur_set:
            return
        new = len(cur_set - seen)
        novelty.append((w * win, new / len(cur_set), new, len(cur_set)))
        seen.update(cur_set)

    total = db.count_events("split IN ('train','feedback')")
    for ev in db.iter_events_ordered("split IN ('train','feedback')"):
        if ev["id"] in exclude_ids:
            continue
        n_events += 1
        ts = ev["ts"]
        t_min = ts if t_min is None else min(t_min, ts)
        t_max = ts if t_max is None else max(t_max, ts)
        w = int(ts // win)
        if w != cur_win:
            close_window(cur_win)
            cur_win, cur_set = w, set()
        for obj, ctx, feat, val in ev["norm"].get("items", []):
            key = (obj, ctx, feat)
            counts[key][val] += 1
            k4 = (obj, ctx, feat, val)
            first.setdefault(k4, ts)
            last[k4] = ts
            cur_set.add(k4)
        for obj, ctx in ev["subjects"]:
            win_counts[w][(obj, ctx, f"rate:{ev['channel']}:{ev['event_id']}")] += 1
        if progress and n_events % 5000 == 0:
            progress(n_events, total)
    close_window(cur_win)

    # интенсивность: среднее и СКО по окнам с активностью
    numeric: dict = {}
    keys = {k for wc in win_counts.values() for k in wc}
    windows = list(win_counts)
    for k in keys:
        xs = [win_counts[w].get(k, 0) for w in windows]
        n = len(xs)
        mean = sum(xs) / n
        std = math.sqrt(sum((x - mean) ** 2 for x in xs) / n) if n > 1 else 0.0
        numeric[k] = (mean, std, n)

    stable, stabilized_at = stability(novelty, settings, t_min, t_max)
    duration_days = ((t_max - t_min) / 86400.0) if t_min is not None else 0.0
    prev = db.query_one("SELECT MAX(version) AS v FROM models")
    version = int(prev["v"] or 0) + 1 if prev else 1
    stats = {"events": n_events, "excluded": len(exclude_ids), "windows": len(novelty), "stable": stable,
             "stabilized_at": stabilized_at, "duration_days": round(duration_days, 2),
             "elements": {o: sum(len(v) for (oo, _c, _f), v in counts.items() if oo == o) for o in OBJECT_NAMES},
             "contexts": {o: len({c for (oo, c, _f) in counts if oo == o}) for o in OBJECT_NAMES}}
    cur = db.execute("INSERT INTO models(version, created_at, frozen, hash, params, stats) VALUES(?,?,0,'',?,?)",
                     (version, now_ts(), settings.to_json(), json.dumps(stats, ensure_ascii=False)))
    mid = int(cur.lastrowid)
    db.executemany("INSERT INTO model_items VALUES(?,?,?,?,?,?,?,?)",
                   [(mid, o, c, f, v, n, first[(o, c, f, v)], last[(o, c, f, v)])
                    for (o, c, f), vals in counts.items() for v, n in vals.items()])
    db.executemany("INSERT INTO model_numeric VALUES(?,?,?,?,?,?,?)",
                   [(mid, o, c, f, m, s, n) for (o, c, f), (m, s, n) in numeric.items()])
    db.executemany("INSERT INTO novelty VALUES(?,?,?,?,?)", [(mid, *row) for row in novelty])
    return Model(mid, version, {k: dict(v) for k, v in counts.items()}, numeric, settings.laplace_alpha,
                 False, "", stats)


def stability(novelty: list, settings: Settings, t_min, t_max) -> tuple[bool, float | None]:
    run = 0
    for (wstart, s_t, _new, _tot) in novelty:
        run = run + 1 if s_t < settings.novelty_eps else 0
        if run >= settings.novelty_k and t_min is not None and \
                (wstart - t_min) / 86400.0 >= settings.min_observation_days * settings.train_fraction:
            return True, wstart
    return False, None


# ------------------------------------------------------------------ загрузка / фиксация
def load_model(db: Storage, model_id: int | None = None) -> Model | None:
    row = db.query_one("SELECT * FROM models WHERE id=?", (model_id,)) if model_id else \
        db.query_one("SELECT * FROM models ORDER BY id DESC LIMIT 1")
    if not row:
        return None
    mid = row["id"]
    items: dict = defaultdict(dict)
    for r in db.query("SELECT object, context, feature, value, count FROM model_items WHERE model_id=?", (mid,)):
        items[(r["object"], r["context"], r["feature"])][r["value"]] = r["count"]
    numeric = {(r["object"], r["context"], r["feature"]): (r["mean"], r["std"], r["n"])
               for r in db.query("SELECT * FROM model_numeric WHERE model_id=?", (mid,))}
    params = json.loads(row["params"] or "{}")
    return Model(mid, row["version"], dict(items), numeric, params.get("laplace_alpha", 1.0), bool(row["frozen"]),
                 row["hash"] or "", json.loads(row["stats"] or "{}"))


def freeze_model(db: Storage, model: Model) -> str:
    h = sha256_text(model.canonical())
    db.execute("UPDATE models SET frozen=1, hash=? WHERE id=?", (h, model.model_id))
    model.frozen, model.hash = True, h
    return h


def verify_model(db: Storage, model: Model) -> bool:
    return bool(model.hash) and sha256_text(model.canonical()) == model.hash


def novelty_series(db: Storage, model_id: int) -> list[tuple[float, float]]:
    return [(r["window_start"], r["s_t"]) for r in
            db.query("SELECT window_start, s_t FROM novelty WHERE model_id=? ORDER BY window_start", (model_id,))]
