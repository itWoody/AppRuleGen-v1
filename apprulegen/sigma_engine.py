"""Механизм сопоставления правил и фильтров Sigma с событиями хранилища (записка п. 2.9).

Поддерживается: модификаторы contains/startswith/endswith/all/re(i,m,s)/cidr/base64/
base64offset/wide/utf16le/windash/exists/gt/gte/lt/lte/cased/neq/fieldref/hour/minute/day/
week/month/year; подстановочные символы * и ?; условия and/or/not, скобки,
«1 of X*», «all of X*», «1 of them», «all of them»; фильтры Sigma 2.0 (filter.rules)."""
from __future__ import annotations

import base64
import ipaddress
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable

import yaml

# ------------------------------------------------------------------ logsource
CATEGORY_MAP: dict[str, tuple[str, set[int]]] = {
    "process_creation": ("sysmon", {1}),
    "file_change": ("sysmon", {2}),
    "network_connection": ("sysmon", {3}),
    "sysmon_status": ("sysmon", {4, 16}),
    "process_termination": ("sysmon", {5}),
    "driver_load": ("sysmon", {6}),
    "image_load": ("sysmon", {7}),
    "create_remote_thread": ("sysmon", {8}),
    "raw_access_thread": ("sysmon", {9}),
    "process_access": ("sysmon", {10}),
    "file_event": ("sysmon", {11}),
    "registry_add": ("sysmon", {12}),
    "registry_delete": ("sysmon", {12}),
    "registry_set": ("sysmon", {13}),
    "registry_rename": ("sysmon", {14}),
    "registry_event": ("sysmon", {12, 13, 14}),
    "create_stream_hash": ("sysmon", {15}),
    "pipe_created": ("sysmon", {17, 18}),
    "wmi_event": ("sysmon", {19, 20, 21}),
    "dns_query": ("sysmon", {22}),
    "file_delete": ("sysmon", {23, 26}),
    "clipboard_capture": ("sysmon", {24}),
    "process_tampering": ("sysmon", {25}),
    "file_block": ("sysmon", {27, 28}),
}
SERVICE_MAP = {"security": "security", "system": "system", "sysmon": "sysmon"}
ALL_IDS: set[int] = set()


def logsource_key(ls: dict) -> tuple[str, set[int] | None] | None:
    """(канал, множество EventID | None = все) или None, если источник не поддерживается."""
    product = (ls.get("product") or "windows").lower()
    if product != "windows":
        return None
    cat = (ls.get("category") or "").lower()
    svc = (ls.get("service") or "").lower()
    if cat:
        if cat not in CATEGORY_MAP:
            return None
        return CATEGORY_MAP[cat]
    if svc:
        ch = SERVICE_MAP.get(svc)
        return (ch, None) if ch else None
    return ("*", None)


def logsource_matches(key: tuple[str, set[int] | None] | None, channel: str, event_id: int) -> bool:
    if key is None:
        return False
    ch, ids = key
    if ch != "*" and ch != channel:
        return False
    return ids is None or event_id in ids


# ------------------------------------------------------------------ значения
def wildcard_to_regex(value: str) -> str:
    out = []
    i = 0
    while i < len(value):
        c = value[i]
        if c == "\\" and i + 1 < len(value) and value[i + 1] in "*?\\":
            out.append(re.escape(value[i + 1]))
            i += 2
            continue
        if c == "*":
            out.append(".*")
        elif c == "?":
            out.append(".")
        else:
            out.append(re.escape(c))
        i += 1
    return "".join(out)


def _b64offset(data: bytes) -> list[str]:
    res = []
    for i in range(3):
        enc = base64.b64encode(b"\0" * i + data).decode()
        start = (0, 2, 3)[i]
        end = len(enc) - (0, 3, 2)[(len(data) + i) % 3]
        res.append(enc[start:end])
    return res


WINDASH = ["-", "/", "–", "—", "―"]
TIME_MODS = {"minute", "hour", "day", "week", "month", "year"}


class SigmaError(Exception):
    pass


Matcher = Callable[[dict], bool]


def _get(ev: dict, fname: str) -> Any:
    f = ev["fields"]
    if fname in f:
        return f[fname]
    lc = ev.get("_lc")
    if lc is None:
        lc = {k.lower(): k for k in f}
        ev["_lc"] = lc
    k = lc.get(fname.lower())
    return f[k] if k is not None else None


def _compile_value_matcher(fname: str | None, mods: list[str], values: list) -> Matcher:
    mods = [m.lower() for m in mods]
    negate = "neq" in mods
    match_all = "all" in mods
    cased = "cased" in mods
    if "exists" in mods:
        want = bool(values[0]) if values else True
        return lambda ev: (_get(ev, fname) not in (None, "")) == want

    time_mod = next((m for m in mods if m in TIME_MODS), None)
    if time_mod:
        nums = {int(v) for v in values}

        def tm(ev: dict) -> bool:
            d = datetime.fromtimestamp(ev.get("ts", 0.0), timezone.utc)
            comp = {"minute": d.minute, "hour": d.hour, "day": d.day, "week": d.isocalendar()[1],
                    "month": d.month, "year": d.year}[time_mod]
            return comp in nums
        return tm

    preds: list[Callable[[Any], bool]] = []
    for raw in values:
        if raw is None:
            preds.append(lambda v: v is None or v == "")
            continue
        if any(m in mods for m in ("gt", "gte", "lt", "lte")):
            num = float(raw)
            op = next(m for m in mods if m in ("gt", "gte", "lt", "lte"))

            def cmp(v, num=num, op=op):
                try:
                    x = float(v)
                except (TypeError, ValueError):
                    return False
                return {"gt": x > num, "gte": x >= num, "lt": x < num, "lte": x <= num}[op]
            preds.append(cmp)
            continue
        if "cidr" in mods:
            net = ipaddress.ip_network(str(raw), strict=False)

            def cidr(v, net=net):
                try:
                    return ipaddress.ip_address(str(v)) in net
                except ValueError:
                    return False
            preds.append(cidr)
            continue
        if "fieldref" in mods:
            other = str(raw)
            preds.append(lambda v, other=other: ("__ref__", other))  # обрабатывается ниже
            continue
        if "re" in mods:
            flags = 0
            if "i" in mods or "ignorecase" in mods:
                flags |= re.IGNORECASE
            if "m" in mods or "multiline" in mods:
                flags |= re.MULTILINE
            if "s" in mods or "dotall" in mods:
                flags |= re.DOTALL
            rx = re.compile(str(raw), flags)
            preds.append(lambda v, rx=rx: v is not None and rx.search(str(v)) is not None)
            continue
        if isinstance(raw, bool):
            preds.append(lambda v, raw=raw: str(v).lower() == str(raw).lower())
            continue
        if isinstance(raw, (int, float)) and not mods:
            preds.append(lambda v, raw=raw: v is not None and str(v).strip() == str(raw))
            continue
        # строковые преобразования
        variants = [str(raw)]
        if "windash" in mods:
            vs = []
            for s in variants:
                if "-" in s:
                    vs.extend(s.replace("-", d) for d in WINDASH)
                else:
                    vs.append(s)
            variants = vs
        if "base64" in mods or "base64offset" in mods:
            enc = "utf-16le" if ("wide" in mods or "utf16le" in mods) else ("utf-16" if "utf16" in mods else "utf-8")
            vs = []
            for s in variants:
                data = s.encode(enc)
                if enc == "utf-16":
                    data = data[2:]
                vs.extend(_b64offset(data) if "base64offset" in mods else [base64.b64encode(data).decode()])
            variants = vs
            # строки base64 – без подстановочных символов
            variants = [v.replace("\\", "\\\\").replace("*", "\\*").replace("?", "\\?") for v in variants]
        regexes = []
        for s in variants:
            body = wildcard_to_regex(s)
            if "contains" in mods:
                body = ".*" + body + ".*"
            elif "startswith" in mods:
                body = body + ".*"
            elif "endswith" in mods:
                body = ".*" + body
            regexes.append(re.compile("^" + body + "$", re.DOTALL | (0 if cased else re.IGNORECASE)))
        preds.append(lambda v, rxs=tuple(regexes): v is not None and any(rx.match(str(v)) for rx in rxs))

    def run(ev: dict) -> bool:
        v = _get(ev, fname) if fname else None
        results = []
        for p in preds:
            r = p(v)
            if isinstance(r, tuple) and r and r[0] == "__ref__":
                other = _get(ev, r[1])
                r = v is not None and other is not None and str(v).lower() == str(other).lower()
            results.append(bool(r))
        res = all(results) if match_all else any(results)
        return (not res) if negate else res

    if fname is None:  # ключевые слова: поиск по всем значениям
        def kw(ev: dict) -> bool:
            for v in ev["fields"].values():
                for p in preds:
                    if p(v):
                        return True
            return False
        return kw
    return run


def _compile_map(m: dict) -> Matcher:
    parts: list[Matcher] = []
    for key, val in m.items():
        segs = str(key).split("|")
        fname, mods = segs[0], segs[1:]
        values = val if isinstance(val, list) else [val]
        if fname == "":
            fname = None
        parts.append(_compile_value_matcher(fname, mods, values))
    return lambda ev: all(p(ev) for p in parts)


def compile_search(defn: Any) -> Matcher:
    if isinstance(defn, dict):
        return _compile_map(defn)
    if isinstance(defn, list):
        if all(isinstance(x, dict) for x in defn):
            maps = [_compile_map(x) for x in defn]
            return lambda ev: any(m(ev) for m in maps)
        kw_values = [x for x in defn if not isinstance(x, dict)]
        kw = _compile_value_matcher(None, ["contains"], kw_values)
        maps = [_compile_map(x) for x in defn if isinstance(x, dict)]
        return lambda ev: kw(ev) or any(m(ev) for m in maps)
    if isinstance(defn, (str, int)):
        return _compile_value_matcher(None, ["contains"], [defn])
    raise SigmaError(f"Неподдерживаемое определение поиска: {defn!r}")


# ------------------------------------------------------------------ условие
_TOK = re.compile(r"\s*(\(|\)|[^\s()]+)")


def compile_condition(cond: str, searches: dict[str, Matcher]) -> Matcher:
    if "|" in cond:
        raise SigmaError("Агрегирующие условия (|) не поддерживаются; используйте корреляционные правила")
    tokens = [t for t in _TOK.findall(cond) if t]
    pos = 0

    def peek():
        return tokens[pos].lower() if pos < len(tokens) else None

    def take():
        nonlocal pos
        t = tokens[pos]
        pos += 1
        return t

    def pattern_names(pat: str) -> list[str]:
        if pat == "them":
            return [n for n in searches if not n.startswith("_")]
        rx = re.compile("^" + wildcard_to_regex(pat) + "$")
        names = [n for n in searches if rx.match(n)]
        if not names:
            raise SigmaError(f"Нет поисковых идентификаторов для шаблона «{pat}»")
        return names

    def factor() -> Matcher:
        t = peek()
        if t is None:
            raise SigmaError("Неожиданный конец условия")
        if t == "not":
            take()
            inner = factor()
            return lambda ev: not inner(ev)
        if t == "(":
            take()
            e = expr()
            if peek() != ")":
                raise SigmaError("Нет закрывающей скобки")
            take()
            return e
        if t in ("1", "any", "all") and pos + 1 < len(tokens) and tokens[pos + 1].lower() == "of":
            quant = take().lower()
            take()
            names = pattern_names(take())
            ms = [searches[n] for n in names]
            if quant == "all":
                return lambda ev: all(m(ev) for m in ms)
            return lambda ev: any(m(ev) for m in ms)
        name = take()
        if name not in searches:
            raise SigmaError(f"Неизвестный идентификатор «{name}» в условии")
        return searches[name]

    def term() -> Matcher:
        parts = [factor()]
        while peek() == "and":
            take()
            parts.append(factor())
        return parts[0] if len(parts) == 1 else (lambda ev: all(p(ev) for p in parts))

    def expr() -> Matcher:
        parts = [term()]
        while peek() == "or":
            take()
            parts.append(term())
        return parts[0] if len(parts) == 1 else (lambda ev: any(p(ev) for p in parts))

    result = expr()
    if pos != len(tokens):
        raise SigmaError(f"Лишние лексемы в условии: {' '.join(tokens[pos:])}")
    return result


# ------------------------------------------------------------------ правила и фильтры
@dataclass
class SigmaDoc:
    kind: str                 # rule | filter
    id: str
    title: str
    level: str
    status: str
    logsource: dict
    tags: list
    doc: dict
    text: str
    matcher: Matcher | None = None
    ls_key: tuple | None = None
    filter_rules: list = field(default_factory=list)
    error: str = ""

    @property
    def category(self) -> str:
        return self.logsource.get("category") or self.logsource.get("service") or "-"

    def detection_fields(self) -> set[str]:
        """Имена полей, используемых в блоке detection (filter)."""
        det = self.doc.get("detection") or self.doc.get("filter") or {}
        out: set[str] = set()

        def walk(v):
            if isinstance(v, dict):
                for k in v:
                    out.add(str(k).split("|")[0])
            elif isinstance(v, list):
                for i in v:
                    if isinstance(i, dict):
                        walk(i)
        for k, v in det.items():
            if k not in ("condition", "timeframe", "rules"):
                walk(v)
        return {f for f in out if f}


def _compile_doc(doc: dict, text: str) -> SigmaDoc:
    kind = "filter" if "filter" in doc and "detection" not in doc else "rule"
    sd = SigmaDoc(kind=kind, id=str(doc.get("id") or ""), title=str(doc.get("title") or ""),
                  level=str(doc.get("level") or "medium").lower(), status=str(doc.get("status") or ""),
                  logsource=doc.get("logsource") or {}, tags=list(doc.get("tags") or []), doc=doc, text=text)
    if not sd.title:
        raise SigmaError("Отсутствует обязательное поле title")
    if not doc.get("logsource"):
        raise SigmaError("Отсутствует обязательное поле logsource")
    sd.ls_key = logsource_key(sd.logsource)
    det = doc.get("filter") if kind == "filter" else doc.get("detection")
    if not isinstance(det, dict):
        raise SigmaError("Отсутствует обязательное поле detection")
    if kind == "filter":
        sd.filter_rules = [str(r) for r in (det.get("rules") or [])]
    cond = det.get("condition")
    if cond is None:
        raise SigmaError("В блоке detection отсутствует condition")
    searches = {k: compile_search(v) for k, v in det.items() if k not in ("condition", "timeframe", "rules")}
    conds = cond if isinstance(cond, list) else [cond]
    compiled = [compile_condition(str(c), searches) for c in conds]
    sd.matcher = compiled[0] if len(compiled) == 1 else (lambda ev: any(c(ev) for c in compiled))
    return sd


def load_text(text: str) -> tuple[list[SigmaDoc], list[str]]:
    docs: list[SigmaDoc] = []
    errors: list[str] = []
    try:
        raw_docs = [d for d in yaml.safe_load_all(text) if d]
    except yaml.YAMLError as exc:
        return [], [f"Ошибка YAML: {exc}"]
    parts = re.split(r"(?m)^---\s*$", text)
    parts = [p for p in parts if p.strip()]
    for i, d in enumerate(raw_docs):
        piece = parts[i] if len(parts) == len(raw_docs) else yaml.safe_dump(d, allow_unicode=True, sort_keys=False)
        if not isinstance(d, dict):
            errors.append("Документ не является объектом YAML")
            continue
        if "correlation" in d or d.get("action") == "global":
            errors.append(f"{d.get('title', '?')}: корреляционные/глобальные документы не поддерживаются механизмом сопоставления")
            continue
        try:
            docs.append(_compile_doc(d, piece.strip() + "\n"))
        except (SigmaError, re.error, ValueError, TypeError) as exc:
            errors.append(f"{d.get('title', '?')} ({d.get('id', '-')}): {exc}")
    return docs, errors


class Engine:
    """Набор правил с фильтрами; сопоставление события с правилами по индексу (канал, EventID)."""

    def __init__(self, rules: list[SigmaDoc], filters: list[SigmaDoc] | None = None):
        self.rules = [r for r in rules if r.kind == "rule" and r.matcher and r.ls_key]
        self.filters_by_rule: dict[str, list[SigmaDoc]] = {}
        for flt in filters or []:
            self.add_filter(flt)
        self._index: dict[tuple[str, int], list[SigmaDoc]] = {}

    def add_filter(self, flt: SigmaDoc) -> None:
        for r in self.rules:
            if (r.id and r.id in flt.filter_rules) or r.title in flt.filter_rules or \
                    (not flt.filter_rules and _ls_subset(r.logsource, flt.logsource)):
                self.filters_by_rule.setdefault(r.id or r.title, []).append(flt)

    def _candidates(self, channel: str, eid: int) -> list[SigmaDoc]:
        key = (channel, eid)
        if key not in self._index:
            self._index[key] = [r for r in self.rules if logsource_matches(r.ls_key, channel, eid)]
        return self._index[key]

    def rule_matches(self, rule: SigmaDoc, ev: dict, with_filters: bool = True) -> bool:
        try:
            if not rule.matcher(ev):
                return False
            if with_filters:
                for flt in self.filters_by_rule.get(rule.id or rule.title, ()):
                    if not flt.matcher(ev):  # условие фильтра: not selection
                        return False
            return True
        except Exception:
            return False

    def match(self, ev: dict, with_filters: bool = True) -> list[SigmaDoc]:
        return [r for r in self._candidates(ev["channel"], ev["event_id"])
                if self.rule_matches(r, ev, with_filters)]


def _ls_subset(rule_ls: dict, flt_ls: dict) -> bool:
    return all(str(rule_ls.get(k, "")).lower() == str(v).lower() for k, v in flt_ls.items())
