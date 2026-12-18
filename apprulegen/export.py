"""Экспорт фильтров и правил (функция Ф11; ТЗ п. 4.1.3).

- файлы YAML (Sigma 2.0) с проверкой целостности перед экспортом;
- конвертация средствами pySigma (Splunk, Elasticsearch/Lucene, Microsoft Sentinel/KQL)
  с применением фильтров к исходным правилам;
- XML-правила Wazuh: правила аномального поведения и дочерние правила-исключения уровня 0."""
from __future__ import annotations

import os
import re
from typing import Callable
from xml.sax.saxutils import escape

import yaml

from .security import verify_object
from .sigma_engine import load_text, wildcard_to_regex
from .storage import Storage
from .util import sigma_dump

PSEUDO_RX = re.compile(r"^U-[0-9a-f]{12}$")

BACKENDS = {
    "splunk": ("sigma.backends.splunk", "SplunkBackend", "spl"),
    "lucene": ("sigma.backends.elasticsearch", "LuceneBackend", "lucene"),
    "kusto": ("sigma.backends.kusto", "KustoBackend", "kql"),
}


def _safe_name(text: str) -> str:
    s = re.sub(r"[^\w\-]+", "_", text, flags=re.U).strip("_")
    return s[:80] or "rule"


def resolve_pseudonyms(doc: dict, resolver: Callable[[str], str | None]) -> tuple[dict, list[str]]:
    """Замена псевдонимов учётных записей именами (только при экспорте администратором)."""
    unresolved: list[str] = []

    def fix(key: str, val):
        if isinstance(val, list):
            return [fix(key, v) for v in val]
        if isinstance(val, str) and PSEUDO_RX.match(val):
            name = resolver(val)
            if not name:
                unresolved.append(val)
                return val
            short = name.split("\\")[-1]
            return ("\\" + short) if key.startswith("User|endswith") else short
        return val

    def walk(x):
        if isinstance(x, dict):
            return {k: (walk(v) if isinstance(v, (dict, list)) and not _is_value_list(v) else fix(str(k), v))
                    for k, v in x.items()}
        if isinstance(x, list):
            return [walk(i) for i in x]
        return x
    new = dict(doc)
    if "detection" in new:
        new["detection"] = walk(new["detection"])
    if "title" in new:
        for p in set(re.findall(r"U-[0-9a-f]{12}", new["title"])):
            n = resolver(p)
            if n:
                new["title"] = new["title"].replace(p, n.split("\\")[-1])
    return new, unresolved


def _is_value_list(v) -> bool:
    return isinstance(v, list) and all(not isinstance(i, (dict, list)) for i in v)


def collect_export_items(db: Storage, model_id: int, resolver) -> tuple[list[tuple], list[str]]:
    """[(тип, имя файла, текст)] с проверкой целостности; список проблем."""
    items: list[tuple] = []
    problems: list[str] = []
    for r in db.query("SELECT * FROM filters WHERE model_id=? AND status!='rejected'", (model_id,)):
        if not verify_object(r["yaml"], r["hash"]):
            problems.append(f"Нарушена целостность фильтра {r['id']} – экспорт заблокирован")
            continue
        items.append(("filter", f"filter_{r['id'][:8]}", r["yaml"]))
    for r in db.query("SELECT * FROM gen_rules WHERE model_id=? AND status IN ('test','stable')", (model_id,)):
        if not verify_object(r["yaml"], r["hash"]):
            problems.append(f"Нарушена целостность правила {r['id']} – экспорт заблокирован")
            continue
        text = r["yaml"]
        title = r["title"]
        if r["object"] == "user" and resolver is not None:
            doc = yaml.safe_load(text)
            doc, unresolved = resolve_pseudonyms(doc, resolver)
            if unresolved:
                problems.append(f"Правило «{r['title']}»: не раскрыт псевдоним {', '.join(sorted(set(unresolved)))}")
            if isinstance(doc.get("description"), str):
                doc["description"] = doc["description"].replace(
                    "Учётная запись указана псевдонимом; имя подставляется при экспорте.",
                    "Имя учётной записи подставлено при экспорте администратором СЗИ.")
            text = sigma_dump(doc)
            title = doc.get("title", title)
        items.append(("rule", f"t{r['template']}_{_safe_name(title)}_{r['id'][:6]}", text))
    return items, problems


def export_yaml(out_dir: str, items: list[tuple]) -> int:
    for sub in ("filters", "rules"):
        os.makedirs(os.path.join(out_dir, sub), exist_ok=True)
    for kind, name, text in items:
        path = os.path.join(out_dir, "filters" if kind == "filter" else "rules", name + ".yml")
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)
    return len(items)


def available_backends() -> list[str]:
    out = []
    for key, (mod, cls, _ext) in BACKENDS.items():
        try:
            m = __import__(mod, fromlist=[cls])
            getattr(m, cls)
            out.append(key)
        except Exception:
            continue
    return out


def convert(out_dir: str, target: str, base_texts: list[str], items: list[tuple]) -> tuple[int, list[str]]:
    """Конвертация базовых правил (с применением фильтров СЗИ) и правил СЗИ в язык целевой системы."""
    from sigma.collection import SigmaCollection  # type: ignore
    mod, cls, ext = BACKENDS[target]
    backend = getattr(__import__(mod, fromlist=[cls]), cls)()
    filter_texts = [t for k, _n, t in items if k == "filter"]
    rule_texts = list(base_texts) + [t for k, _n, t in items if k == "rule"]
    filters_by_rule: dict[str, list[str]] = {}
    for ft in filter_texts:
        d = yaml.safe_load(ft)
        for rid in d.get("filter", {}).get("rules", []):
            filters_by_rule.setdefault(str(rid), []).append(ft)
    errors: list[str] = []
    lines: list[str] = []
    ok = 0
    for rt in rule_texts:
        d = yaml.safe_load(rt)
        rid = str(d.get("id") or d.get("title"))
        text = rt.strip() + "".join("\n---\n" + f.strip() for f in filters_by_rule.get(rid, []))
        try:
            coll = SigmaCollection.from_yaml(text)
            queries = backend.convert(coll)
            for q in queries:
                lines.append(f"# {d.get('title')} [{rid}]\n{q}\n")
            ok += 1
        except Exception as exc:
            errors.append(f"{d.get('title')}: {exc}")
    os.makedirs(out_dir, exist_ok=True)
    with open(os.path.join(out_dir, f"queries_{target}.{ext}"), "w", encoding="utf-8") as f:
        f.write("\n".join(lines))
    return ok, errors


# ------------------------------------------------------------------ Wazuh
WAZUH_GROUPS = {"process_creation": "sysmon_event1", "network_connection": "sysmon_event3",
                "image_load": "sysmon_event7", "create_remote_thread": "sysmon_event8",
                "process_access": "sysmon_event_10", "file_event": "sysmon_event_11",
                "registry_set": "sysmon_event_13", "registry_event": "sysmon_event_13",
                "dns_query": "sysmon_event_22"}
SYSTEM_FIELDS = {"EventID": "win.system.eventID", "Computer": "win.system.computer", "Channel": "win.system.channel",
                 "Provider_Name": "win.system.providerName"}


def _wazuh_field(name: str) -> str:
    if name in SYSTEM_FIELDS:
        return SYSTEM_FIELDS[name]
    return "win.eventdata." + name[:1].lower() + name[1:]


def _value_regex(mods: list[str], values: list) -> str | None:
    if any(m in mods for m in ("cidr", "re", "base64", "base64offset", "hour", "gt", "lt", "gte", "lte", "fieldref")):
        return None
    alts = []
    for v in values:
        body = wildcard_to_regex(str(v))
        if "contains" in mods:
            alts.append(body)
        elif "startswith" in mods:
            alts.append("^" + body)
        elif "endswith" in mods:
            alts.append(body + "$")
        else:
            alts.append("^" + body + "$")
    return "(?i)(?:" + "|".join(alts) + ")"


def _map_to_fields(m: dict, negate: bool = False) -> list[str] | None:
    out = []
    for k, v in m.items():
        segs = str(k).split("|")
        rx = _value_regex([s.lower() for s in segs[1:]], v if isinstance(v, list) else [v])
        if rx is None:
            return None
        neg = ' negate="yes"' if negate else ""
        out.append(f'    <field name="{escape(_wazuh_field(segs[0]))}" type="pcre2"{neg}>{escape(rx)}</field>')
    return out


def sigma_to_wazuh(doc: dict, rule_id: int) -> str | None:
    det = doc.get("detection") or {}
    cond = str(det.get("condition", "")).strip()
    sel = det.get("selection")
    if not isinstance(sel, dict) or cond not in ("selection", "selection and not filter_model"):
        return None
    lines = _map_to_fields(sel)
    if lines is None:
        return None
    if cond != "selection":
        fm = det.get("filter_model")
        if not isinstance(fm, dict) or len(fm) != 1:
            return None
        neg = _map_to_fields(fm, negate=True)
        if neg is None:
            return None
        lines += neg
    ls = doc.get("logsource", {})
    cat = ls.get("category")
    parent = f"    <if_group>{WAZUH_GROUPS[cat]}</if_group>" if cat in WAZUH_GROUPS else "    <if_group>windows</if_group>"
    level = {"low": 5, "medium": 8, "high": 12, "critical": 15}.get(doc.get("level", "medium"), 8)
    mitre = [t.split(".")[1].upper() for t in doc.get("tags", []) if re.match(r"attack\.t\d", t)]
    mitre_xml = ("\n    <mitre>\n" + "".join(f"      <id>{m}</id>\n" for m in mitre) + "    </mitre>") if mitre else ""
    return (f'  <rule id="{rule_id}" level="{level}">\n{parent}\n' + "\n".join(lines) +
            f"\n    <description>{escape(doc.get('title', ''))}</description>{mitre_xml}\n  </rule>")


def filter_to_wazuh(doc: dict, parent_id: int, rule_id: int) -> str | None:
    sel = doc.get("filter", {}).get("selection")
    if not isinstance(sel, dict):
        return None
    lines = _map_to_fields(sel)
    if lines is None:
        return None
    return (f'  <rule id="{rule_id}" level="0">\n    <if_sid>{parent_id}</if_sid>\n' + "\n".join(lines) +
            f"\n    <description>{escape(doc.get('title', ''))}</description>\n  </rule>")


def export_wazuh(out_dir: str, base_texts: list[str], items: list[tuple], start_id: int = 100100) -> tuple[int, list[str]]:
    """Базовые правила, правила СЗИ и фильтры (как дочерние правила уровня 0) в формате Wazuh.
    Имена групп if_group соответствуют набору правил Wazuh 4.x и требуют сверки с установленной версией."""
    rid = start_id
    xml_rules: list[str] = []
    skipped: list[str] = []
    ids: dict[str, int] = {}
    for text in list(base_texts) + [t for k, _n, t in items if k == "rule"]:
        doc = yaml.safe_load(text)
        x = sigma_to_wazuh(doc, rid)
        if x is None:
            skipped.append(f"{doc.get('title')}: структура условия не поддерживается шаблоном Wazuh")
            continue
        ids[str(doc.get("id") or doc.get("title"))] = rid
        xml_rules.append(x)
        rid += 1
    for k, _n, text in items:
        if k != "filter":
            continue
        doc = yaml.safe_load(text)
        for target in doc.get("filter", {}).get("rules", []):
            if str(target) in ids:
                x = filter_to_wazuh(doc, ids[str(target)], rid)
                if x:
                    xml_rules.append(x)
                    rid += 1
                else:
                    skipped.append(f"{doc.get('title')}: условие фильтра не поддерживается шаблоном Wazuh")
            else:
                skipped.append(f"{doc.get('title')}: исходное правило не экспортировано в Wazuh")
    os.makedirs(out_dir, exist_ok=True)
    with open(os.path.join(out_dir, "apprulegen_rules.xml"), "w", encoding="utf-8") as f:
        f.write('<group name="apprulegen,">\n' + "\n\n".join(xml_rules) + "\n</group>\n")
    return len(xml_rules), skipped


def base_rule_texts(db: Storage) -> list[str]:
    return [r["yaml"] for r in db.query("SELECT yaml FROM base_rules WHERE enabled=1 AND (error IS NULL OR error='')")]


def check_texts(texts: list[str]) -> bool:
    return all(load_text(t)[0] for t in texts)
