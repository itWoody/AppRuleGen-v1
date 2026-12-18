"""Алгоритм минимизации ложных срабатываний базовых правил (функции Ф7, Ф8; записка п. 2.9).

Для правила r с множеством ложных срабатываний H_r на обучающей выборке формируются
кандидаты в фильтры f (от наиболее специфичных к общим), для каждого вычисляются
покрытие Cov(f) = |H_r ∩ E(f)| / |H_r| и широта W(f) = |E(f) ∩ E_c| / |E_c|,
проверяются ограничения G1–G6, выбирается f* = argmax Cov(f) при W(f) ≤ W_max."""
from __future__ import annotations

import ipaddress
import json
import re
from collections import defaultdict
from dataclasses import dataclass, field
from itertools import combinations

from .config import LOLBINS, USER_WRITABLE_MARKERS, Settings
from .normalize import is_human_account, norm_path, path_to_sigma, sigma_escape, sigma_literal, sigma_unescape
from .sigma_engine import Engine, SigmaDoc, logsource_matches, wildcard_to_regex
from .storage import Storage
from .util import basename, new_uuid, now_ts, sigma_dump, today

CONTEXT_FIELDS = {
    "process_creation": ["ParentImage", "Image", "CommandLine", "ParentCommandLine", "User", "OriginalFileName"],
    "image_load": ["Image", "ImageLoaded", "Signature"],
    "network_connection": ["Image", "DestinationIp", "DestinationPort", "DestinationHostname", "User"],
    "dns_query": ["Image", "QueryName"],
    "file_event": ["Image", "TargetFilename"],
    "file_delete": ["Image", "TargetFilename"],
    "registry_event": ["Image", "TargetObject", "Details"],
    "registry_set": ["Image", "TargetObject", "Details"],
    "registry_add": ["Image", "TargetObject"],
    "registry_delete": ["Image", "TargetObject"],
    "process_access": ["SourceImage", "TargetImage", "GrantedAccess"],
    "create_remote_thread": ["SourceImage", "TargetImage", "StartModule"],
    "security": ["ProcessName", "SubjectUserName", "TargetUserName", "LogonType", "IpAddress", "WorkstationName",
                 "TaskName", "ServiceName", "TargetServerName"],
    "system": ["ServiceName", "ImagePath", "AccountName"],
}
PATH_FIELDS = {"Image", "ParentImage", "TargetFilename", "ImageLoaded", "SourceImage", "TargetImage", "ImagePath",
               "ProcessName", "StartModule"}
IMAGE_FIELDS = {"Image", "OriginalFileName", "ParentImage", "SourceImage", "TargetImage", "ImageLoaded"}
USER_FIELDS = {"User", "SubjectUserName", "TargetUserName", "AccountName"}
SIGNATURE_FIELDS = {"Signature", "Company", "Signed"}
# Поля объекта события: фильтр должен уточнять, ЧТО именно исключается, а не только КТО действует
OBJECT_FIELDS = {
    "process_creation": {"Image", "CommandLine", "OriginalFileName"},
    "image_load": {"ImageLoaded", "Signature"},
    "network_connection": {"DestinationIp", "DestinationPort", "DestinationHostname"},
    "dns_query": {"QueryName"},
    "file_event": {"TargetFilename"}, "file_delete": {"TargetFilename"},
    "registry_event": {"TargetObject"}, "registry_set": {"TargetObject"}, "registry_add": {"TargetObject"},
    "registry_delete": {"TargetObject"},
    "process_access": {"TargetImage", "GrantedAccess"}, "create_remote_thread": {"TargetImage", "StartModule"},
}
CMD_FIELDS = {"CommandLine", "ParentCommandLine"}

_GUIDRX = re.compile(r"\{?[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\}?")
_HEXRX = re.compile(r"\b[0-9a-fA-F]{12,}\b")
_DIGRX = re.compile(r"\d{4,}")
_B64RX = re.compile(r"[A-Za-z0-9+/=]{40,}")


# ------------------------------------------------------------------ условия фильтра
@dataclass(frozen=True)
class Cond:
    field: str
    op: str        # eq | wild | cidr
    value: str     # значение в синтаксисе Sigma (нижний регистр) для eq/wild, сеть для cidr

    @property
    def literal(self) -> str:
        """Исходная строка для точного условия eq."""
        return sigma_unescape(self.value)

    def sigma_key(self) -> str:
        return f"{self.field}|cidr" if self.op == "cidr" else self.field


def generalize(fname: str, raw) -> Cond | None:
    if raw is None or raw == "":
        return None
    v = str(raw)
    if fname in USER_FIELDS:
        if is_human_account(v) or v.startswith("U-"):
            return None  # имена пользователей в фильтрах не используются (152-ФЗ, G2)
        return Cond(fname, "eq", sigma_literal(v.lower()))
    if fname in PATH_FIELDS:
        pat = path_to_sigma(norm_path(v))
        vs = v.strip()
        if vs.startswith('"'):          # путь в кавычках (ImagePath служб и т.п.)
            pat = '"' + pat + ('"' if vs.endswith('"') else "")
        has_wild = "*" in pat               # исходный путь не содержит «*»: все звёздочки – подстановки
        if not has_wild:
            pat = sigma_literal(sigma_unescape(pat))
        return Cond(fname, "wild" if has_wild else "eq", pat.lower())
    if fname in CMD_FIELDS:
        g = v.replace("*", "?")
        g = _GUIDRX.sub("*", g)
        g = _B64RX.sub("*", g)
        g = _HEXRX.sub("*", g)
        g = _DIGRX.sub("*", g)
        g = re.sub(r"(?i)c:\\users\\[^\\\" ]+", lambda m: "C:\\Users\\*", g)
        g = re.sub(r"\*+", "*", g)
        if "*" not in g:
            return Cond(fname, "eq", sigma_literal(v.lower()))
        return Cond(fname, "wild", sigma_escape(g).lower())
    if fname in ("DestinationIp", "IpAddress", "SourceIp"):
        try:
            addr = ipaddress.ip_address(v)
            net = ipaddress.ip_network(f"{v}/{24 if addr.version == 4 else 64}", strict=False)
            return Cond(fname, "cidr", str(net))
        except ValueError:
            return Cond(fname, "eq", sigma_literal(v.lower()))
    # прочие строковые поля (ключи реестра, имена заданий): идентификаторы SID и GUID обобщаются
    g = re.sub(r"(?i)S-1-5-21(-\d+){3,4}(_Classes)?", "*", v.replace("*", "?"))
    g = _GUIDRX.sub("*", g)
    if g != v.replace("*", "?"):
        return Cond(fname, "wild", sigma_escape(g).lower())
    return Cond(fname, "eq", sigma_literal(v.lower()))


class CondMatcher:
    def __init__(self, conds: tuple[Cond, ...]):
        self.conds = conds
        self._rx = {c: re.compile("^" + wildcard_to_regex(c.value) + "$", re.I | re.S) for c in conds if c.op == "wild"}
        self._net = {c: ipaddress.ip_network(c.value) for c in conds if c.op == "cidr"}
        self._lit = {c: c.literal for c in conds if c.op == "eq"}

    def match_fields(self, f: dict) -> bool:
        for c in self.conds:
            v = f.get(c.field)
            if v is None or v == "":
                return False
            sv = str(v)
            if c.op == "eq":
                if sv.lower() != self._lit[c]:
                    return False
            elif c.op == "wild":
                if not self._rx[c].match(sv):
                    return False
            else:
                try:
                    if ipaddress.ip_address(sv) not in self._net[c]:
                        return False
                except ValueError:
                    return False
        return True


# ------------------------------------------------------------------ ограничения G1–G6
def check_guards(conds: tuple[Cond, ...], rule: SigmaDoc) -> str | None:
    fields = {c.field for c in conds}
    # G1: системная утилита требует не менее двух полей контекста
    for c in conds:
        if c.field in IMAGE_FIELDS and basename(c.value) in LOLBINS and len(conds) < 2:
            return "G1: исключение системной утилиты без дополнительного контекста"
    # G1 (продолжение): исключение по субъекту без уточнения объекта события (модуля, адреса, ключа и т.п.)
    obj = OBJECT_FIELDS.get(rule.category or "")
    if obj and not (fields & obj):
        return "G1: исключение без уточнения объекта события"
    # G2: учётная запись без уточнения действия
    if fields and fields <= USER_FIELDS:
        return "G2: исключение учётной записи без уточнения действия"
    # G3: подстановочные символы в каталогах, доступных на запись, без издателя подписи
    has_publisher = any(c.field in ("Signature", "Company") or (c.field == "Signed" and c.literal == "true")
                        for c in conds)
    if not has_publisher:
        for c in conds:
            if c.op == "wild" and any(m in c.value.replace("\\\\", "\\") for m in USER_WRITABLE_MARKERS):
                return "G3: шаблон пути в каталоге, доступном пользователю на запись, без издателя подписи"
    return None


def rule_forbidden(rule: SigmaDoc) -> str | None:
    """G4: правила уровня critical и правила доступа к памяти lsass.exe не фильтруются."""
    if rule.level == "critical":
        return "G4: правило уровня critical"
    if "lsass" in rule.text.lower() or any("t1003" in str(t).lower() for t in rule.tags):
        return "G4: правило обнаружения доступа к памяти lsass.exe / T1003"
    return None


# ------------------------------------------------------------------ основной алгоритм
@dataclass
class Candidate:
    conds: tuple[Cond, ...]
    hits: set = field(default_factory=set)
    width_n: int = 0
    reason: str | None = None


@dataclass
class FilterResult:
    rule: SigmaDoc
    conds: tuple[Cond, ...]
    coverage: float
    width: float
    hits: int
    examples: dict


@dataclass
class FpMinReport:
    filters: list[FilterResult]
    manual: list[tuple[SigmaDoc, int, int, str]]   # правило, ЛС, непокрыто, причина
    fp_by_rule: dict
    category_sizes: dict
    rejected: dict                                  # причина -> число отклонённых кандидатов


def _rule_ctx_fields(rule: SigmaDoc) -> list[str]:
    key = (rule.logsource.get("category") or rule.logsource.get("service") or "").lower()
    base = list(CONTEXT_FIELDS.get(key, []))
    for f in sorted(rule.detection_fields()):
        if f not in base and f not in ("EventID", "Provider_Name", "Channel"):
            base.append(f)
    for f in ("ParentImage", "Image"):
        if f not in base and key not in ("security", "system"):
            base.append(f)
    return base


def minimize(db: Storage, settings: Settings, rules: list[SigmaDoc], attack_events: list[dict] | None = None,
             progress=None) -> FpMinReport:
    engine = Engine(rules)
    attack_events = attack_events or []
    # ---- проход 1: срабатывания на обучающей выборке
    hits: dict[str, list[tuple[int, dict]]] = defaultdict(list)
    rule_by_id = {r.id or r.title: r for r in engine.rules}
    ctx_fields = {rid: _rule_ctx_fields(r) for rid, r in rule_by_id.items()}
    total = db.count_events("split IN ('train','feedback')")
    n = 0
    for ev in db.iter_events("split IN ('train','feedback')"):
        n += 1
        for r in engine.match(ev, with_filters=False):
            rid = r.id or r.title
            proj = {f: ev["fields"].get(f) for f in ctx_fields[rid] if ev["fields"].get(f) not in (None, "")}
            hits[rid].append((ev["id"], proj))
        if progress and n % 5000 == 0:
            progress("Оценка базовых правил", n, total)
    fp_by_rule = {rid: len(h) for rid, h in hits.items()}

    # ---- генерация кандидатов
    cand_by_rule: dict[str, list[Candidate]] = {}
    manual: list = []
    rejected: dict[str, int] = defaultdict(int)
    for rid, hl in hits.items():
        rule = rule_by_id[rid]
        forb = rule_forbidden(rule)
        if forb:
            manual.append((rule, len(hl), len(hl), forb))
            continue
        gen_by_ev = []
        for eid, proj in hl:
            gen_by_ev.append((eid, {f: generalize(f, v) for f, v in proj.items()}))
        fields = [f for f in ctx_fields[rid] if any(g.get(f) for _e, g in gen_by_ev)]
        cands: dict[tuple, Candidate] = {}
        max_k = min(settings.max_candidate_fields, len(fields))
        for k in range(max_k, 0, -1):
            for combo in combinations(fields, k):
                groups: dict[tuple, set] = defaultdict(set)
                for eid, g in gen_by_ev:
                    conds = tuple(g.get(f) for f in combo)
                    if all(conds):
                        groups[conds].add(eid)
                for conds, evset in sorted(groups.items(), key=lambda kv: -len(kv[1]))[:12]:
                    key = tuple(sorted(conds, key=lambda c: c.field))
                    if key not in cands:
                        cands[key] = Candidate(key, set(evset))
        cand_list = list(cands.values())
        for c in cand_list:
            c.reason = check_guards(c.conds, rule)
            if not c.reason and attack_events:
                m = CondMatcher(c.conds)
                if any(logsource_matches(rule.ls_key, a["channel"], a["event_id"]) and rule.matcher(a)
                       and m.match_fields(a["fields"]) for a in attack_events):
                    c.reason = "G5: фильтр исключает событие эмулированной атаки"
        cand_by_rule[rid] = cand_list

    # ---- проход 2: широта кандидатов по категориям журнала
    live = [(rid, c, CondMatcher(c.conds)) for rid, cl in cand_by_rule.items() for c in cl if not c.reason]
    index: dict[tuple, list] = defaultdict(list)
    loose: list = []
    for item in live:
        eqs = [c for c in item[1].conds if c.op == "eq"]
        if eqs:
            index[(eqs[0].field, eqs[0].literal)].append(item)
        else:
            loose.append(item)
    index_fields = {k[0] for k in index}
    cat_size: dict[str, int] = defaultdict(int)
    n2 = 0
    for ev in db.iter_events("split IN ('train','feedback')"):
        n2 += 1
        ch, eid, f = ev["channel"], ev["event_id"], ev["fields"]
        for rid, r in rule_by_id.items():
            if rid in cand_by_rule and logsource_matches(r.ls_key, ch, eid):
                cat_size[rid] += 1
        bucket = list(loose)
        for fld in index_fields:
            v = f.get(fld)
            if v not in (None, ""):
                bucket.extend(index.get((fld, str(v).lower()), ()))
        for rid, cand, matcher in bucket:
            r = rule_by_id[rid]
            if logsource_matches(r.ls_key, ch, eid) and matcher.match_fields(f):
                cand.width_n += 1
        if progress and n2 % 5000 == 0:
            progress("Расчёт широты фильтров", n2, total)

    # ---- жадный выбор фильтров
    results: list[FilterResult] = []
    for rid, cl in cand_by_rule.items():
        rule = rule_by_id[rid]
        h_all = {e for e, _p in hits[rid]}
        size = max(cat_size.get(rid, 0), 1)
        for c in cl:
            if not c.reason and c.width_n / size > settings.w_max:
                c.reason = f"G6: широта {c.width_n / size:.2%} превышает W_max"
        for c in cl:
            if c.reason:
                rejected[c.reason.split(":")[0]] += 1
        uncovered = set(h_all)
        chosen = 0
        while uncovered and chosen < settings.max_filters_per_rule:
            best = None
            for c in cl:
                if c.reason:
                    continue
                gain = len(c.hits & uncovered)
                if gain == 0:
                    continue
                keyv = (gain, -c.width_n, len(c.conds))
                if best is None or keyv > best[0]:
                    best = (keyv, c)
            if best is None:
                break
            c = best[1]
            examples = {}
            for e, p in hits[rid]:
                if e in c.hits:
                    examples = {cc.field: p.get(cc.field) for cc in c.conds}
                    break
            results.append(FilterResult(rule, c.conds, len(c.hits & h_all) / len(h_all), c.width_n / size,
                                        len(c.hits & h_all), examples))
            uncovered -= c.hits
            chosen += 1
        if uncovered:
            reasons = sorted({c.reason.split(":")[0] for c in cl if c.reason and c.hits & uncovered})
            manual.append((rule, len(h_all), len(uncovered),
                           "нет допустимых кандидатов" + (f" ({', '.join(reasons)})" if reasons else "")))
    return FpMinReport(results, manual, fp_by_rule, dict(cat_size), dict(rejected))


# ------------------------------------------------------------------ формирование документа Sigma
def filter_to_sigma(fr: FilterResult, model_version: int) -> tuple[str, dict]:
    sel: dict = {}
    for c in fr.conds:
        if c.op == "cidr":
            sel[c.sigma_key()] = c.value
        elif c.op == "wild":
            sel[c.field] = c.value
        else:
            example = fr.examples.get(c.field)
            sel[c.field] = sigma_literal(str(example)) if example is not None and \
                str(example).lower() == c.literal else c.value
    ctx = ", ".join(f"{c.field}" for c in fr.conds)
    doc = {
        "title": f"ЛС: {fr.rule.title} ({ctx})"[:200],
        "id": new_uuid(),
        "description": f"Сформировано СЗИ AppRuleGen по модели v{model_version}. "
                       f"Покрытие {fr.coverage:.0%}, широта {fr.width:.2%}, ЛС на обучающей выборке: {fr.hits}.",
        "author": "AppRuleGen",
        "date": today(),
        "logsource": fr.rule.logsource,
        "filter": {"rules": [fr.rule.id or fr.rule.title], "selection": sel, "condition": "not selection"},
    }
    return sigma_dump(doc), doc


def save_filters(db: Storage, report: FpMinReport, model_id: int, model_version: int) -> int:
    from .security import object_hash
    db.execute("DELETE FROM filters WHERE model_id=? AND status='proposed'", (model_id,))
    db.execute("DELETE FROM manual_rules WHERE model_id=?", (model_id,))
    rows = []
    for fr in report.filters:
        text, doc = filter_to_sigma(fr, model_version)
        rows.append((doc["id"], fr.rule.id or fr.rule.title, model_id, text,
                     json.dumps([[c.field, c.op, c.value] for c in fr.conds], ensure_ascii=False),
                     fr.coverage, fr.width, fr.hits, "proposed", "", object_hash(text), now_ts()))
    db.executemany("INSERT INTO filters VALUES(?,?,?,?,?,?,?,?,?,?,?,?)", rows)
    db.executemany("INSERT OR REPLACE INTO manual_rules VALUES(?,?,?,?,?)",
                   [(r.id or r.title, model_id, h, u, reason) for r, h, u, reason in report.manual])
    for rid, cnt in report.fp_by_rule.items():
        db.execute("UPDATE base_rules SET fp_train=? WHERE id=?", (cnt, rid))
    return len(rows)
