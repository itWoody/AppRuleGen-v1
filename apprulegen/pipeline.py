"""Оркестрация режимов работы СЗИ: наблюдение -> формирование правил -> сопровождение.
Общий программный интерфейс для командной строки и графического интерфейса."""
from __future__ import annotations

import glob
import json
import os
import time
from typing import Any, Callable

from . import anomaly, fpmin, model as model_mod, validate as val_mod
from .collect.readers import read_any
from .collect.readiness import Check, inventory_windows, run_readiness
from .config import Settings
from .normalize import Normalizer, event_row
from .security import (Pseudonymizer, Session, audit, has_users, login, object_hash, require, resolve_identity,
                       verify_audit)
from .sigma_engine import Engine, SigmaDoc, load_text
from .storage import Storage
from .util import now_ts

Progress = Callable[[str, int, int], None] | None


class Project:
    def __init__(self, db_path: str):
        self.db = Storage(db_path)
        self.settings: Settings = self.db.settings()
        self.session: Session | None = None
        self._pseudo: Pseudonymizer | None = None
        self.live: Any = None

    # ------------------------------------------------------------ сеанс пользователя
    def login(self, user: str, password: str) -> Session:
        self.session = login(self.db, user, password)
        return self.session

    def needs_setup(self) -> bool:
        return not has_users(self.db)

    def _audit(self, action: str, details: str = "") -> None:
        audit(self.db, self.session.user if self.session else "system", action, details)

    @property
    def pseudo(self) -> Pseudonymizer:
        if self._pseudo is None:
            self._pseudo = Pseudonymizer(self.db)
        return self._pseudo

    def save_settings(self, s: Settings) -> None:
        require(self.session, "settings")
        self.settings = s
        self.db.save_settings(s)
        self._audit("settings", "изменение параметров")

    # ------------------------------------------------------------ Ф1: проект, базовые правила
    def apps(self) -> list[dict]:
        return [dict(r) for r in self.db.query("SELECT * FROM apps ORDER BY name")]

    def inventory(self) -> int:
        require(self.session, "collect")
        apps = inventory_windows()
        self.db.executemany("INSERT OR IGNORE INTO apps(name, install_dir, version, publisher, source) VALUES(?,?,?,?,?)",
                            [(a["name"], a["install_dir"], a["version"], a["publisher"], a["source"]) for a in apps])
        self._audit("inventory", f"приложений: {len(apps)}")
        return len(apps)

    def add_app(self, name: str, install_dir: str) -> None:
        require(self.session, "collect")
        self.db.execute("INSERT OR REPLACE INTO apps(name, install_dir, version, publisher, source) VALUES(?,?,?,?,?)",
                        (name, install_dir, "", "", "manual"))

    def load_base_rules(self, path: str) -> dict:
        """Загрузка правил Sigma из каталога (рекурсивно) или файла; некорректные отбраковываются."""
        require(self.session, "eval_rules")
        files = [path] if os.path.isfile(path) else \
            sorted(glob.glob(os.path.join(path, "**", "*.yml"), recursive=True) +
                   glob.glob(os.path.join(path, "**", "*.yaml"), recursive=True))
        ok = bad = skipped = 0
        rows = []
        for fp in files:
            try:
                with open(fp, "r", encoding="utf-8-sig") as f:
                    text = f.read()
            except OSError:
                bad += 1
                continue
            docs, errs = load_text(text)
            for d in docs:
                if d.kind != "rule":
                    continue
                if d.ls_key is None:
                    skipped += 1
                    continue
                rows.append((d.id or d.title, d.title, d.level, d.status, d.category, d.text, fp, 1, now_ts(), 0, ""))
                ok += 1
            for e in errs:
                bad += 1
                rows.append((f"error:{fp}:{bad}", os.path.basename(fp), "", "", "", text, fp, 0, now_ts(), 0, e))
        self.db.executemany("INSERT OR REPLACE INTO base_rules VALUES(?,?,?,?,?,?,?,?,?,?,?)", rows)
        self._audit("base_rules_load", f"{path}: загружено {ok}, отбраковано {bad}, неприменимо {skipped}")
        return {"loaded": ok, "errors": bad, "skipped": skipped}

    def base_rules(self) -> list[SigmaDoc]:
        out: list[SigmaDoc] = []
        for r in self.db.query("SELECT yaml FROM base_rules WHERE enabled=1 AND (error IS NULL OR error='')"):
            docs, _ = load_text(r["yaml"])
            out.extend(d for d in docs if d.kind == "rule")
        return out

    # ------------------------------------------------------------ Ф2: готовность
    def readiness(self) -> list[Check]:
        res = run_readiness()
        self._audit("readiness", "; ".join(f"{c.name}: {'OK' if c.ok else 'нет'}" for c in res))
        return res

    # ------------------------------------------------------------ Ф3, Ф4: сбор
    def _normalizer(self) -> Normalizer:
        return Normalizer(self.settings, self.pseudo, self.apps())

    def import_files(self, files: list[str], kind: str = "observation", scenario: str | None = None,
                     progress: Progress = None) -> int:
        """Импорт файлов EVTX/JSONL/XML. kind: observation | attack | holdout."""
        require(self.session, "collect")
        norm = self._normalizer()
        total = 0
        for path in files:
            sid = self.db.new_session(kind, os.path.basename(path), scenario)
            batch: list[tuple] = []
            for ev in read_any(path):
                if scenario and not ev.get("scenario"):
                    ev["scenario"] = scenario
                fields, nrm, subj = norm.process(ev)
                batch.append(event_row(sid, ev, fields, nrm, subj, kind if kind != "observation" else None))
                if len(batch) >= 2000:
                    self.db.add_events(batch)
                    total += len(batch)
                    batch.clear()
                    if progress:
                        progress(f"Импорт {os.path.basename(path)}", total, 0)
            if batch:
                self.db.add_events(batch)
                total += len(batch)
            self.db.finish_session(sid)
            self.pseudo.flush()
        model_mod.assign_splits(self.db, self.settings)
        self._audit("import", f"{kind}: файлов {len(files)}, событий {total}")
        return total

    def start_live(self, channels=("sysmon", "security", "system")) -> None:
        require(self.session, "collect")
        from .collect.winlog import LiveCollector
        sid = self.db.new_session("observation", "live")
        norm = self._normalizer()
        bms = {r["channel"]: r["record_id"] for r in self.db.query("SELECT * FROM bookmarks WHERE host='local'")}

        def on_events(evs: list[dict]) -> None:
            rows = []
            for ev in evs:
                fields, nrm, subj = norm.process(ev)
                rows.append(event_row(sid, ev, fields, nrm, subj, None))
            self.db.add_events(rows)
            self.pseudo.flush()
            for ch, rec in self.live.bookmarks.items():
                self.db.execute("INSERT OR REPLACE INTO bookmarks(host, channel, record_id) VALUES('local',?,?)",
                                (ch, rec))
        self.live = LiveCollector(list(channels), on_events, bms)
        self.live.session_id = sid
        self.live.start()
        self._audit("observation_start", ", ".join(channels))

    def stop_live(self) -> None:
        if self.live:
            self.live.stop()
            self.db.finish_session(self.live.session_id)
            self.live = None
            model_mod.assign_splits(self.db, self.settings)
            self._audit("observation_stop")

    def event_stats(self) -> dict:
        rows = self.db.query("SELECT split, COUNT(*) AS c FROM events GROUP BY split")
        out = {(r["split"] or "observation"): r["c"] for r in rows}
        out["hosts"] = self.db.query_one("SELECT COUNT(DISTINCT host) AS c FROM events")["c"]
        return out

    # ------------------------------------------------------------ Ф5, Ф6: модель
    def clean_check(self, progress: Progress = None) -> list[dict]:
        """Контроль чистоты: правила уровней high/critical на событиях периода наблюдения."""
        rules = [r for r in self.base_rules() if r.level in ("high", "critical")]
        eng = Engine(rules)
        suspicious = []
        for ev in self.db.iter_events("split IN ('train','control')"):
            m = eng.match(ev, with_filters=False)
            if m:
                suspicious.append({"event_id": ev["id"], "ts": ev["ts"], "host": ev["host"],
                                   "rules": [r.title for r in m], "level": max(r.level for r in m)})
        return suspicious

    def build_model(self, exclude_ids: set[int] | None = None, progress: Progress = None) -> model_mod.Model:
        require(self.session, "build_model")
        model_mod.assign_splits(self.db, self.settings)
        prog = (lambda n, t: progress("Построение модели", n, t)) if progress else None
        m = model_mod.build_model(self.db, self.settings, exclude_ids, prog)
        self._audit("model_build", f"v{m.version}: событий {m.stats['events']}, стабильна: {m.stats['stable']}")
        return m

    def freeze_model(self, model: model_mod.Model) -> str:
        require(self.session, "freeze_model")
        h = model_mod.freeze_model(self.db, model)
        self._audit("model_freeze", f"v{model.version} sha256={h}")
        return h

    def current_model(self) -> model_mod.Model | None:
        return model_mod.load_model(self.db)

    def frozen_model(self) -> model_mod.Model:
        row = self.db.query_one("SELECT id FROM models WHERE frozen=1 ORDER BY id DESC LIMIT 1")
        if not row:
            raise RuntimeError("Нет зафиксированной модели. Постройте и зафиксируйте модель.")
        m = model_mod.load_model(self.db, row["id"])
        if not model_mod.verify_model(self.db, m):
            raise RuntimeError("Нарушена целостность зафиксированной модели (хеш не совпадает)")
        return m

    # ------------------------------------------------------------ Ф7, Ф8: фильтры
    def attack_events(self) -> list[dict]:
        return list(self.db.iter_events("split='attack'"))

    def generate_filters(self, progress: Progress = None) -> fpmin.FpMinReport:
        require(self.session, "gen_filters")
        m = self.frozen_model()
        rep = fpmin.minimize(self.db, self.settings, self.base_rules(), self.attack_events(), progress)
        n = fpmin.save_filters(self.db, rep, m.model_id, m.version)
        self._audit("filters_generate", f"модель v{m.version}: фильтров {n}, ручная настройка {len(rep.manual)}")
        return rep

    def set_filter_status(self, filter_id: str, status: str, reason: str = "") -> None:
        require(self.session, "approve")
        self.db.execute("UPDATE filters SET status=?, reason=? WHERE id=?", (status, reason, filter_id))
        self._audit("filter_status", f"{filter_id}: {status} {reason}")

    def filters(self, include_rejected: bool = False) -> list[SigmaDoc]:
        m = self.frozen_model()
        q = "SELECT yaml, hash FROM filters WHERE model_id=?" + ("" if include_rejected else " AND status!='rejected'")
        out = []
        for r in self.db.query(q, (m.model_id,)):
            docs, _ = load_text(r["yaml"])
            out.extend(docs)
        return out

    # ------------------------------------------------------------ Ф9: правила аномального поведения
    def generate_rules(self, progress: Progress = None) -> list[anomaly.GenRule]:
        require(self.session, "gen_rules")
        m = self.frozen_model()
        anomaly.find_candidates(self.db, m, self.settings, progress)
        gen = anomaly.generate_rules(m, self.settings)
        anomaly.control_check(self.db, gen)
        anomaly.save_rules(self.db, m.model_id, gen)
        self._audit("rules_generate", f"модель v{m.version}: правил {len(gen)}")
        return gen

    def generated_rules(self) -> list[SigmaDoc]:
        m = self.frozen_model()
        out = []
        for r in self.db.query("SELECT yaml FROM gen_rules WHERE model_id=? AND status IN ('test','stable')",
                               (m.model_id,)):
            docs, _ = load_text(r["yaml"])
            out.extend(docs)
        return out

    def set_rule_status(self, rule_id: str, status: str) -> None:
        require(self.session, "approve")
        row = self.db.query_one("SELECT yaml FROM gen_rules WHERE id=?", (rule_id,))
        if row and status in ("test", "stable"):
            import yaml as _y
            from .util import sigma_dump
            doc = _y.safe_load(row["yaml"])
            doc["status"] = status
            text = sigma_dump(doc)
            self.db.execute("UPDATE gen_rules SET status=?, yaml=?, hash=? WHERE id=?",
                            (status, text, object_hash(text), rule_id))
        else:
            self.db.execute("UPDATE gen_rules SET status=? WHERE id=?", (status, rule_id))
        self._audit("rule_status", f"{rule_id}: {status}")

    # ------------------------------------------------------------ Ф10: валидация
    def validate(self, naive: bool = True, progress: Progress = None) -> dict:
        require(self.session, "validate")
        m = self.frozen_model()
        texts = [r["yaml"] for r in self.db.query("SELECT yaml FROM filters WHERE model_id=?", (m.model_id,))] + \
                [r["yaml"] for r in self.db.query("SELECT yaml FROM gen_rules WHERE model_id=?", (m.model_id,))]
        syntax = val_mod.syntax_check(texts)
        res = val_mod.validate(self.db, self.base_rules(), self.filters(), self.generated_rules(), naive, progress)
        res["syntax_errors"] = syntax
        res["model_version"] = m.version
        res["filters"] = len(self.filters())
        res["generated_rules"] = len(self.generated_rules())
        val_mod.save_validation(self.db, m.model_id, res)
        ctl = res["control"]
        self._audit("validate", f"ΔFP={ctl['dFP']}%, полнота сохранена: {res['recall_preserved']}")
        return res

    def last_validation(self) -> dict | None:
        r = self.db.query_one("SELECT results FROM validations ORDER BY id DESC LIMIT 1")
        return json.loads(r["results"]) if r else None

    # ------------------------------------------------------------ Ф11: экспорт
    def export(self, out_dir: str, targets: list[str]) -> dict:
        require(self.session, "export")
        from . import export as ex
        m = self.frozen_model()
        out_dir = os.path.join(out_dir, time.strftime("export_%Y%m%d_%H%M%S"))
        def resolver(p: str) -> str | None:
            return resolve_identity(self.db, self.session, p)
        items, problems = ex.collect_export_items(self.db, m.model_id, resolver)
        n = ex.export_yaml(out_dir, items)
        result: dict = {"dir": out_dir, "yaml": n, "problems": problems, "targets": {}}
        base = ex.base_rule_texts(self.db)
        avail = ex.available_backends()
        for t in targets:
            if t == "wazuh":
                cnt, skipped = ex.export_wazuh(os.path.join(out_dir, "wazuh"), base, items)
                result["targets"][t] = {"converted": cnt, "errors": skipped}
            elif t in avail:
                cnt, errs = ex.convert(os.path.join(out_dir, t), t, base, items)
                result["targets"][t] = {"converted": cnt, "errors": errs}
            else:
                result["targets"][t] = {"converted": 0, "errors": [f"Конвертер {t} не установлен (pip install pysigma-backend-...)"]}
        self.db.backup()
        self._audit("export", f"{out_dir}: YAML {n}; " + "; ".join(f"{k}: {v['converted']}" for k, v in result["targets"].items()))
        return result

    # ------------------------------------------------------------ Ф12: обратная связь
    def import_labels(self, path: str) -> dict:
        require(self.session, "labels")
        from .feedback import import_labels
        res = import_labels(self.db, self._normalizer(), path)
        self._audit("labels_import", json.dumps(res, ensure_ascii=False))
        return res

    # ------------------------------------------------------------ Ф13: отчёт
    def report(self, path: str) -> str:
        require(self.session, "report")
        from .report import build_report
        html = build_report(self)
        with open(path, "w", encoding="utf-8") as f:
            f.write(html)
        self._audit("report", path)
        return path

    # ------------------------------------------------------------ представления для интерфейса
    def base_rule_rows(self) -> list[dict]:
        return [dict(r) for r in self.db.query("SELECT id, title, level, status, category, enabled, fp_train, error, "
                                               "path, yaml FROM base_rules ORDER BY fp_train DESC, title")]

    def set_base_rule_enabled(self, rule_id: str, enabled: bool) -> None:
        require(self.session, "eval_rules")
        self.db.execute("UPDATE base_rules SET enabled=? WHERE id=?", (1 if enabled else 0, rule_id))
        self._audit("base_rule_enable", f"{rule_id}: {enabled}")

    def filter_rows(self) -> list[dict]:
        row = self.db.query_one("SELECT id FROM models WHERE frozen=1 ORDER BY id DESC LIMIT 1")
        if not row:
            return []
        return [dict(r) for r in self.db.query(
            "SELECT f.*, b.title AS rule_title FROM filters f LEFT JOIN base_rules b ON b.id=f.rule_id "
            "WHERE f.model_id=? ORDER BY b.title, f.coverage DESC", (row["id"],))]

    def manual_rows(self) -> list[dict]:
        row = self.db.query_one("SELECT id FROM models WHERE frozen=1 ORDER BY id DESC LIMIT 1")
        if not row:
            return []
        return [dict(r) for r in self.db.query(
            "SELECT m.*, b.title FROM manual_rules m LEFT JOIN base_rules b ON b.id=m.rule_id WHERE m.model_id=?",
            (row["id"],))]

    def gen_rule_rows(self) -> list[dict]:
        row = self.db.query_one("SELECT id FROM models WHERE frozen=1 ORDER BY id DESC LIMIT 1")
        if not row:
            return []
        return [dict(r) for r in self.db.query("SELECT * FROM gen_rules WHERE model_id=? ORDER BY template, title",
                                               (row["id"],))]

    def filter_examples(self, filter_id: str, limit: int = 20) -> list[dict]:
        """События обучающей выборки, на основании которых сформирован фильтр (для обоснования)."""
        from .fpmin import Cond, CondMatcher
        r = self.db.query_one("SELECT * FROM filters WHERE id=?", (filter_id,))
        if not r:
            return []
        conds = tuple(Cond(f, op, v) for f, op, v in json.loads(r["fields"]))
        m = CondMatcher(conds)
        rule = next((d for d in self.base_rules() if (d.id or d.title) == r["rule_id"]), None)
        eng = Engine([rule] if rule else [])
        out = []
        for ev in self.db.iter_events("split IN ('train','feedback')"):
            if rule is not None and rule not in eng.match(ev, with_filters=False):
                continue
            if m.match_fields(ev["fields"]):
                out.append(ev)
                if len(out) >= limit:
                    break
        return out

    def users(self) -> list[dict]:
        return [dict(r) for r in self.db.query("SELECT name, role, failed, locked, created_at FROM users ORDER BY name")]

    def add_user(self, name: str, password: str, role: str) -> None:
        require(self.session, "users")
        from .security import create_user
        create_user(self.db, name, password, role, self.session.user if self.session else "system")

    def unlock_user(self, name: str) -> None:
        from .security import unlock_user
        unlock_user(self.db, self.session, name)

    def remove_app(self, name: str) -> None:
        require(self.session, "collect")
        self.db.execute("DELETE FROM apps WHERE name=?", (name,))
        self._audit("app_remove", name)

    # ------------------------------------------------------------ Ф14: аудит
    def audit_log(self, limit: int = 1000) -> list[dict]:
        return [dict(r) for r in self.db.query("SELECT * FROM audit ORDER BY id DESC LIMIT ?", (limit,))]

    def verify_audit(self) -> tuple[bool, int | None]:
        return verify_audit(self.db)

    def close(self) -> None:
        self.stop_live()
        self.db.close()
