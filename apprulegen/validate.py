"""Валидация фильтров и правил (функция Ф10; записка п. 2.9, глава 3).

- синтаксическая проверка (собственный разбор + pySigma при наличии);
- ΔFP = (FP0 − FP1) / FP0 · 100 % на контрольной (и отложенной) выборке;
- полнота обнаружения эмулированных атак R0 (без фильтров), R1 (с фильтрами),
  R2 (с фильтрами и правилами СЗИ), а также «наивные» исключения для сравнения;
- метрики P, R, F1, FPR и число предупреждений на узел в сутки A_д."""
from __future__ import annotations

import json
from collections import Counter, defaultdict

from .sigma_engine import Engine, SigmaDoc, load_text
from .storage import Storage
from .util import now_ts


def pysigma_check(text: str) -> list[str]:
    try:
        from sigma.collection import SigmaCollection  # type: ignore
    except ImportError:
        return []
    try:
        coll = SigmaCollection.from_yaml(text, collect_errors=True)
    except Exception as exc:
        return [f"pySigma: {exc}"]
    errs = []
    for r in coll.rules:
        for e in getattr(r, "errors", []) or []:
            errs.append(f"pySigma: {getattr(r, 'title', '?')}: {e}")
    return errs


def syntax_check(texts: list[str]) -> list[str]:
    errors: list[str] = []
    for t in texts:
        _docs, errs = load_text(t)
        errors.extend(errs)
        errors.extend(pysigma_check(t))
    return errors


def metrics(tp: int, fp: int, fn: int, tn: int) -> dict:
    p = tp / (tp + fp) if tp + fp else 0.0
    r = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * p * r / (p + r) if p + r else 0.0
    fpr = fp / (fp + tn) if fp + tn else 0.0
    return {"TP": tp, "FP": fp, "FN": fn, "TN": tn, "P": round(p, 4), "R": round(r, 4), "F1": round(f1, 4),
            "FPR": round(fpr, 6)}


def _naive_filters(db: Storage, base: list[SigmaDoc]) -> list[SigmaDoc]:
    """«Наивные» исключения: по одному полю (образ процесса или учётная запись) – для сравнения."""
    eng = Engine(base)
    common: dict[str, Counter] = defaultdict(Counter)
    for ev in db.iter_events("split IN ('train','feedback')"):
        for r in eng.match(ev, with_filters=False):
            f = ev["fields"]
            key = ("Image", f.get("Image")) if f.get("Image") else \
                ("TargetUserName", f.get("TargetUserName")) if f.get("TargetUserName") else \
                ("ServiceName", f.get("ServiceName")) if f.get("ServiceName") else None
            if key and key[1]:
                common[r.id or r.title][key] += 1
    out = []
    from .util import sigma_dump
    for rid, cnt in common.items():
        rule = next(r for r in eng.rules if (r.id or r.title) == rid)
        for (fld, val), _n in cnt.most_common(3):
            doc = {"title": f"naive {rid} {fld}", "id": f"naive-{rid}-{fld}-{_n}", "logsource": rule.logsource,
                   "filter": {"rules": [rid], "selection": {fld: str(val)}, "condition": "not selection"}}
            docs, _e = load_text(sigma_dump(doc))
            out.extend(docs)
    return out


def validate(db: Storage, base: list[SigmaDoc], filters: list[SigmaDoc], generated: list[SigmaDoc],
             naive: bool = True, progress=None) -> dict:
    eng0 = Engine(base)                         # без фильтров
    eng1 = Engine(base, filters)                # с фильтрами СЗИ
    eng_gen = Engine(generated)                 # правила аномального поведения
    eng_naive = Engine(base, _naive_filters(db, base)) if naive else None
    res: dict = {"created_at": now_ts()}

    def run_split(split: str) -> dict:
        fp0 = fp1 = fpn = fpg = 0
        ev_alert0 = ev_alert1 = ev_alertg = ev_alertn = 0
        n = 0
        hosts: set = set()
        t_min = t_max = None
        by_cat: dict = defaultdict(lambda: [0, 0])
        by_rule: dict = defaultdict(lambda: [0, 0])
        total = db.count_events("split=?", (split,))
        for ev in db.iter_events("split=?", (split,)):
            n += 1
            hosts.add(ev["host"])
            t_min = ev["ts"] if t_min is None else min(t_min, ev["ts"])
            t_max = ev["ts"] if t_max is None else max(t_max, ev["ts"])
            m0 = eng0.match(ev, with_filters=False)
            m1 = [r for r in m0 if eng1.rule_matches(r, ev)]
            mg = eng_gen.match(ev)
            fp0 += len(m0)
            fp1 += len(m1)
            fpg += len(mg)
            if eng_naive:
                mn = [r for r in m0 if eng_naive.rule_matches(r, ev)]
                fpn += len(mn)
                ev_alertn += 1 if mn else 0
            ev_alert0 += 1 if m0 else 0
            ev_alert1 += 1 if m1 else 0
            ev_alertg += 1 if (m1 or mg) else 0
            for r in m0:
                by_cat[r.category][0] += 1
                by_rule[r.id or r.title][0] += 1
            for r in m1:
                by_cat[r.category][1] += 1
                by_rule[r.id or r.title][1] += 1
            if progress and n % 5000 == 0:
                progress(f"Проверка ({split})", n, total)
        days = max(((t_max or 0) - (t_min or 0)) / 86400.0, 1 / 24) if n else 0
        nh = max(len(hosts), 1)
        return {"events": n, "hosts": len(hosts), "days": round(days, 2),
                "FP0": fp0, "FP1": fp1, "FP_naive": fpn, "FP_generated": fpg,
                "dFP": round(100.0 * (fp0 - fp1) / fp0, 1) if fp0 else None,
                "A_d0": round(fp0 / (nh * days), 2) if days else 0, "A_d1": round(fp1 / (nh * days), 2) if days else 0,
                "A_d_naive": round(fpn / (nh * days), 2) if days and eng_naive else None,
                "events_alerted0": ev_alert0, "events_alerted1": ev_alert1, "events_alerted_all": ev_alertg,
                "events_alerted_naive": ev_alertn,
                "by_category": {k: {"FP0": v[0], "FP1": v[1]} for k, v in sorted(by_cat.items())},
                "by_rule": {k: {"FP0": v[0], "FP1": v[1]} for k, v in sorted(by_rule.items(), key=lambda x: -x[1][0])}}

    res["control"] = run_split("control")
    if db.count_events("split='holdout'"):
        res["holdout"] = run_split("holdout")

    # ---- атаки
    scen: dict = defaultdict(lambda: {"R0": False, "R1": False, "naive": False, "gen": False, "rules": set()})
    for ev in db.iter_events("split='attack'"):
        sid = ev.get("scenario") or "без метки"
        m0 = eng0.match(ev, with_filters=False)
        m1 = [r for r in m0 if eng1.rule_matches(r, ev)]
        mg = eng_gen.match(ev)
        s = scen[sid]
        s["R0"] |= bool(m0)
        s["R1"] |= bool(m1)
        s["gen"] |= bool(m1 or mg)
        if eng_naive:
            s["naive"] |= any(eng_naive.rule_matches(r, ev) for r in m0)
        s["rules"].update(r.title for r in m1 + mg)
    scen_out = {k: {**v, "rules": sorted(v["rules"])} for k, v in sorted(scen.items())}
    res["attacks"] = scen_out
    n_att = len(scen_out)
    ctl = res["control"]
    tn_base = ctl["events"]

    def m(key: str, alerted_key: str) -> dict:
        tp = sum(1 for v in scen_out.values() if v[key])
        fp = ctl[alerted_key] if alerted_key in ctl else 0
        return metrics(tp, fp, n_att - tp, tn_base - fp)
    res["metrics"] = {
        "R без фильтров": m("R0", "events_alerted0"),
        "R с фильтрами СЗИ": m("R1", "events_alerted1"),
        "R с фильтрами + правила СЗИ": m("gen", "events_alerted_all"),
    }
    if eng_naive:
        res["metrics"]["R с «наивными» исключениями"] = m("naive", "events_alerted_naive")
    res["recall_preserved"] = all(v["R1"] or not v["R0"] for v in scen_out.values())
    return res


def save_validation(db: Storage, model_id: int, res: dict) -> int:
    cur = db.execute("INSERT INTO validations(created_at, model_id, results) VALUES(?,?,?)",
                     (now_ts(), model_id, json.dumps(res, ensure_ascii=False)))
    return int(cur.lastrowid)
