"""Выявление аномалий и формирование правил аномального поведения (функция Ф9; записка п. 2.10).

A(e) = Σ w_k · R_{c,k}(v_k) – оценка аномальности события по модели.
Шаблоны правил 1–9 построены по принципу «разрешено только наблюдавшееся»:
selection описывает контекст, filter_model – допустимые значения из модели."""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from .config import ADMIN_TOOLS, Settings
from .model import Model
from .normalize import path_to_sigma, sigma_escape
from .sigma_engine import SigmaDoc, load_text
from .storage import Storage
from .util import basename, new_uuid, now_ts, sigma_dump, today

TEMPLATES = {
    1: ("app", "Нехарактерный дочерний процесс приложения", "process_creation", ["attack.execution", "attack.t1203", "attack.t1059"]),
    2: ("app", "Загрузка модуля из нетипичного каталога", "image_load", ["attack.persistence", "attack.t1574"]),
    3: ("app", "Сетевое соединение с ранее не встречавшейся подсетью", "network_connection", ["attack.command-and-control", "attack.t1071"]),
    4: ("user", "Вход пользователя на нетипичный узел или нетипичным способом", "security", ["attack.initial-access", "attack.t1078", "attack.t1021"]),
    5: ("user", "Интерактивный вход пользователя в нетипичное время", "security", ["attack.initial-access", "attack.t1078"]),
    6: ("user", "Первое использование административных инструментов", "process_creation", ["attack.execution", "attack.t1059", "attack.t1021"]),
    7: ("os", "Установка службы или создание задачи вне модели", "system/security", ["attack.persistence", "attack.t1543.003", "attack.t1053.005"]),
    8: ("os", "Нехарактерный потомок системного процесса", "process_creation", ["attack.defense-evasion", "attack.t1055", "attack.t1218"]),
    9: ("os", "Запись в ключи автозапуска вне модели", "registry_set", ["attack.persistence", "attack.t1547.001"]),
}
FEATURE_TEMPLATE = {"child_image": 1, "module": 2, "net_dst": 3, "dns": 3, "logon": 4, "hour": 5, "admin_tool": 6,
                    "service": 7, "sched_task": 7, "sys_parent_child": 8, "autorun": 9}
LEVELS = {1: "medium", 2: "medium", 3: "medium", 4: "medium", 5: "medium", 6: "high", 7: "high", 8: "high", 9: "medium"}
SYS_PARENTS_T8 = ["services.exe", "svchost.exe", "wmiprvse.exe"]


# ------------------------------------------------------------------ оценка аномальности
def score_event(model: Model, ev: dict, weights: dict) -> tuple[float, list]:
    total = 0.0
    parts = []
    for obj, ctx, feat, val in ev["norm"].get("items", []):
        if not model.values(obj, ctx, feat) and model.context_total(obj, ctx) == 0:
            continue  # новый контекст целиком – оценивается отдельно
        r = model.rarity(obj, ctx, feat, val)
        w = weights.get(feat, 1.0)
        total += w * r
        if not model.contains(obj, ctx, feat, val):
            parts.append((obj, ctx, feat, val, w * r))
    return total, parts


def find_candidates(db: Storage, model: Model, settings: Settings, progress=None) -> int:
    db.execute("DELETE FROM candidates WHERE model_id=?", (model.model_id,))
    rows = []
    total = db.count_events("split='control'")
    for i, ev in enumerate(db.iter_events("split='control'"), 1):
        a, parts = score_event(model, ev, settings.weights)
        if a > settings.anomaly_threshold:
            for obj, ctx, feat, val, _ in parts:
                rows.append((model.model_id, FEATURE_TEMPLATE.get(feat, 0), obj, ctx, feat, val, a, ev["id"]))
        if progress and i % 5000 == 0:
            progress("Выявление аномалий", i, total)
    db.executemany("INSERT INTO candidates VALUES(?,?,?,?,?,?,?,?)", rows)
    return len(rows)


# ------------------------------------------------------------------ шаблоны правил
@dataclass
class GenRule:
    template: int
    obj: str
    context: str
    doc: dict
    text: str = ""
    level: str = "medium"
    status: str = "test"
    control_fp: int = 0


def _ends(names) -> list[str]:
    return sorted({"\\" + n for n in names if n})


def _doc(template: int, title: str, logsource: dict, detection: dict, model: Model, falsepositives: list,
         extra_desc: str = "") -> dict:
    _o, tname, _c, tags = TEMPLATES[template]
    return {
        "title": title[:200],
        "id": new_uuid(),
        "status": "test",
        "description": f"Сформировано СЗИ AppRuleGen по модели v{model.version} (шаблон {template}: {tname}). "
                       f"Допустимые значения получены в период наблюдения.{(' ' + extra_desc) if extra_desc else ''}",
        "author": "AppRuleGen",
        "date": today(),
        "tags": tags,
        "logsource": logsource,
        "detection": detection,
        "falsepositives": falsepositives,
        "level": LEVELS[template],
    }


PROC = {"category": "process_creation", "product": "windows"}


def _app_exes(model: Model, app: str) -> list[str]:
    exes = {basename(p) for p in model.values("app", app, "proc_image") if p.endswith(".exe")}
    return sorted(exes)


def generate_rules(model: Model, settings: Settings) -> list[GenRule]:
    out: list[GenRule] = []
    # ---------------- приложения: шаблоны 1–3
    for obj, app in model.contexts("app"):
        if model.context_total("app", app) < settings.min_context_events:
            continue
        exes = _app_exes(model, app)
        if not exes:
            continue
        sel_parent = {"ParentImage|endswith": _ends(exes)}
        # собственные исполняемые файлы приложения (окна-копии, модули обновления) не считаются нехарактерными:
        # дочерний процесс с тем же именем, что и родитель, в модель не заносится (см. normalize)
        children = sorted(set(model.values("app", app, "child_image")) | set(exes))
        det = {"selection": sel_parent}
        if children:
            det["filter_model"] = {"Image|endswith": _ends(children)}
            det["condition"] = "selection and not filter_model"
        else:
            det["condition"] = "selection"
        out.append(GenRule(1, "app", app, _doc(1, f"Нехарактерный дочерний процесс приложения {app}", PROC, det, model,
                                               ["Запуск компонентов, не использовавшихся в период наблюдения"])))
        mods = sorted({v.split("|")[0] for v in model.values("app", app, "module") if v.split("|")[0]})
        if mods:
            det2 = {"selection": {"Image|endswith": _ends(exes)},
                    "filter_model": {"ImageLoaded|startswith": [path_to_sigma(d) + "\\" for d in mods]},
                    "condition": "selection and not filter_model"}
            out.append(GenRule(2, "app", app, _doc(2, f"Загрузка модуля из нетипичного каталога: {app}",
                                                   {"category": "image_load", "product": "windows"}, det2, model,
                                                   ["Обновление приложения с изменением каталога установки"])))
        nets = set()
        for v in model.values("app", app, "net_dst"):
            cls = v.split("|")[0]
            if cls.startswith(("lan:", "ext:")):
                nets.add(cls.split(":", 1)[1])
            elif cls == "local":
                nets.update({"127.0.0.0/8", "::1/128"})
        if nets:
            det3 = {"selection": {"Image|endswith": _ends(exes)},
                    "filter_model": {"DestinationIp|cidr": sorted(nets)},
                    "condition": "selection and not filter_model"}
            out.append(GenRule(3, "app", app, _doc(3, f"Соединение приложения {app} с новой подсетью",
                                                   {"category": "network_connection", "product": "windows"}, det3,
                                                   model, ["Смена адресов серверов обновлений или CDN"])))
    # ---------------- пользователи: шаблоны 4–6
    for obj, user in model.contexts("user"):
        if model.context_total("user", user) < settings.min_context_events:
            continue
        uname = user  # псевдоним; имя учётной записи подставляется при экспорте (только администратор СЗИ)
        note = "Учётная запись указана псевдонимом; имя подставляется при экспорте."
        logons = model.values("user", user, "logon")
        if logons:
            maps = []
            for v in sorted(logons):
                ltype, cls, host = (v.split("|") + ["", "", ""])[:3]
                m: dict = {"LogonType": int(ltype) if ltype.isdigit() else ltype}
                if host:
                    m["Computer|startswith"] = host
                if cls.startswith(("lan:", "ext:")):
                    m["IpAddress|cidr"] = cls.split(":", 1)[1]
                elif cls == "local":
                    m["IpAddress"] = ["-", "127.0.0.1", "::1"]
                maps.append(m)
            det4 = {"selection": {"EventID": 4624, "TargetUserName": uname},
                    "filter_model": maps, "condition": "selection and not filter_model"}
            out.append(GenRule(4, "user", user, _doc(4, f"Нетипичный вход пользователя {uname}",
                                                     {"product": "windows", "service": "security"}, det4, model,
                                                     ["Работа пользователя с нового рабочего места"], note)))
        hours = model.values("user", user, "hour")
        if hours:
            tot = sum(hours.values())
            by_h: dict[int, int] = defaultdict(int)
            for v, n in hours.items():
                by_h[int(v.split(":")[1])] += n
            typical = {h for h, n in by_h.items() if n / tot >= settings.hour_min_prob}
            typical |= {(h + d) % 24 for h in typical for d in (-1, 1)}
            if typical and len(typical) < 24:
                det5 = {"selection": {"EventID": 4624, "TargetUserName": uname, "LogonType": [2, 10, 11]},
                        "filter_model": {"timestamp|hour": sorted(typical)},
                        "condition": "selection and not filter_model"}
                out.append(GenRule(5, "user", user, _doc(5, f"Вход пользователя {uname} в нетипичное время (UTC)",
                                                         {"product": "windows", "service": "security"}, det5, model,
                                                         ["Сверхурочная работа"], note +
                                                         " Модификатор hour поддерживается не всеми конвертерами.")))
        used = set(model.values("user", user, "admin_tool"))
        tools = sorted(ADMIN_TOOLS - used)
        if tools:
            det6 = {"selection": {"User|endswith": uname, "Image|endswith": _ends(tools)},
                    "condition": "selection"}
            out.append(GenRule(6, "user", user, _doc(6, f"Первое использование административных инструментов: {uname}",
                                                     PROC, det6, model, ["Изменение должностных обязанностей"], note)))
    # ---------------- ОС (объединение по узлам группы): шаблоны 7–9
    os_ctx = [c for _o, c in model.contexts("os")]
    if os_ctx:
        services, tasks, pairs, autoruns = set(), set(), set(), set()
        for c in os_ctx:
            services |= {v.split("|")[0] for v in model.values("os", c, "service")}
            tasks |= set(model.values("os", c, "sched_task"))
            pairs |= set(model.values("os", c, "sys_parent_child"))
            autoruns |= set(model.values("os", c, "autorun"))
        det7 = {"selection": {"EventID": 7045}, "condition": "selection"}
        if services:
            det7["filter_model"] = {"ServiceName": sorted(services)}
            det7["condition"] = "selection and not filter_model"
        out.append(GenRule(7, "os", "group", _doc(7, "Установка службы вне модели легитимного поведения",
                                                  {"product": "windows", "service": "system"}, det7, model,
                                                  ["Установка или обновление ПО"])))
        det7b = {"selection": {"EventID": 4698}, "condition": "selection"}
        if tasks:
            det7b["filter_model"] = {"TaskName": sorted(sigma_escape(t) for t in tasks)}
            det7b["condition"] = "selection and not filter_model"
        out.append(GenRule(7, "os", "group", _doc(7, "Создание задачи планировщика вне модели легитимного поведения",
                                                  {"product": "windows", "service": "security"}, det7b, model,
                                                  ["Установка или обновление ПО"])))
        maps = []
        for v in sorted(pairs):
            p, c = (v.split(">") + [""])[:2]
            if p in SYS_PARENTS_T8 and c:
                maps.append({"ParentImage|endswith": "\\" + p, "Image|endswith": "\\" + c})
        det8 = {"selection": {"ParentImage|endswith": _ends(SYS_PARENTS_T8)}, "condition": "selection"}
        if maps:
            det8["filter_model"] = maps
            det8["condition"] = "selection and not filter_model"
        out.append(GenRule(8, "os", "group", _doc(8, "Нехарактерный потомок системного процесса", PROC, det8, model,
                                                  ["Новые системные компоненты после обновления ОС"])))
        maps9 = []
        for v in sorted(autoruns):
            proc, key = (v.split("|", 1) + [""])[:2]
            tail = "\\".join(key.split("\\")[-2:])
            if proc and tail:
                maps9.append({"Image|endswith": "\\" + proc, "TargetObject|endswith": "\\" + sigma_escape(tail)})
        det9 = {"selection": {"TargetObject|contains": ["\\CurrentVersion\\Run\\", "\\CurrentVersion\\RunOnce\\"]},
                "condition": "selection"}
        if maps9:
            det9["filter_model"] = maps9
            det9["condition"] = "selection and not filter_model"
        out.append(GenRule(9, "os", "group", _doc(9, "Запись в ключи автозапуска вне модели",
                                                  {"category": "registry_set", "product": "windows"}, det9, model,
                                                  ["Установка ПО с автозапуском"])))
    for g in out:
        g.text = sigma_dump(g.doc)
        g.level = g.doc["level"]
    return out


def control_check(db: Storage, gen: list[GenRule], max_fp: int = 10) -> None:
    """Прогон правил на контрольной выборке: при единичных срабатываниях уровень понижается
    до low, при превышении max_fp правило отклоняется."""
    from .sigma_engine import Engine
    compiled: list[tuple[GenRule, SigmaDoc]] = []
    for g in gen:
        docs, errs = load_text(g.text)
        if docs:
            compiled.append((g, docs[0]))
        else:
            g.status = "error"
    engine = Engine([d for _g, d in compiled])
    by_id = {d.id: g for g, d in compiled}
    for ev in db.iter_events("split='control'"):
        for r in engine.match(ev):
            by_id[r.id].control_fp += 1
    for g in gen:
        if g.status == "error":
            continue
        if g.control_fp > max_fp:
            g.status = "rejected"
        elif g.control_fp > 0:
            g.doc["level"] = "low"
            g.level = "low"
            g.text = sigma_dump(g.doc)


def save_rules(db: Storage, model_id: int, gen: list[GenRule]) -> int:
    from .security import object_hash
    db.execute("DELETE FROM gen_rules WHERE model_id=? AND status IN ('test','rejected','error')", (model_id,))
    db.executemany("INSERT INTO gen_rules VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                   [(g.doc["id"], g.template, g.obj, g.context, model_id, g.doc["title"], g.level, g.status,
                     g.text, object_hash(g.text), now_ts(), g.control_fp) for g in gen])
    return len(gen)
