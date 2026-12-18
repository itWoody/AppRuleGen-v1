"""Отчёт о результатах (функция Ф13): HTML с встроенными диаграммами SVG.
Содержит сведения о модели, графике новизны S_t, фильтрах, правилах и результатах проверки.
В графическом интерфейсе отчёт может быть сохранён в PDF средствами Qt."""
from __future__ import annotations

import html
import json
from typing import TYPE_CHECKING

from . import APP_NAME, __version__
from .model import novelty_series
from .util import ts_to_iso

if TYPE_CHECKING:
    from .pipeline import Project

CSS = """
body{font-family:'Times New Roman',serif;font-size:14px;margin:24px;color:#111}
h1{font-size:20px}h2{font-size:17px;margin-top:28px;border-bottom:1px solid #999}
table{border-collapse:collapse;margin:8px 0;font-size:13px}td,th{border:1px solid #888;padding:3px 6px;vertical-align:top}
th{background:#eee}td.n{text-align:right}.ok{color:#060}.bad{color:#a00}pre{font-size:11px;background:#f6f6f6;padding:6px;white-space:pre-wrap}
"""


def _e(x) -> str:
    return html.escape("" if x is None else str(x))


def _conds(raw: str | None) -> str:
    out = []
    for f, op, v in json.loads(raw or "[]"):
        out.append(f"{f}{'|cidr' if op == 'cidr' else ''} = {v}")
    return "; ".join(out)


def _table(head: list[str], rows: list[list]) -> str:
    h = "".join(f"<th>{_e(c)}</th>" for c in head)
    body = ""
    for r in rows:
        body += "<tr>" + "".join(f"<td class='n'>{_e(c)}</td>" if isinstance(c, (int, float)) else f"<td>{_e(c)}</td>"
                                 for c in r) + "</tr>"
    return f"<table><tr>{h}</tr>{body}</table>"


def svg_line(points: list[tuple[float, float]], eps: float | None = None, w: int = 720, h: int = 220,
             ylabel: str = "S_t") -> str:
    if not points:
        return "<p>Нет данных.</p>"
    pad = 40
    xs = [p[0] for p in points]
    x0, x1 = min(xs), max(xs) if max(xs) > min(xs) else min(xs) + 1
    ymax = max(max(p[1] for p in points), eps or 0, 0.01)

    def X(x):
        return pad + (x - x0) / (x1 - x0) * (w - 2 * pad)

    def Y(y):
        return h - pad + 0 - y / ymax * (h - 2 * pad)
    path = " ".join(f"{'M' if i == 0 else 'L'}{X(x):.1f},{Y(y):.1f}" for i, (x, y) in enumerate(points))
    parts = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" font-size="11">',
             f'<line x1="{pad}" y1="{h-pad}" x2="{w-pad}" y2="{h-pad}" stroke="#000"/>',
             f'<line x1="{pad}" y1="{pad}" x2="{pad}" y2="{h-pad}" stroke="#000"/>',
             f'<path d="{path}" fill="none" stroke="#1f4e9c" stroke-width="1.4"/>']
    if eps is not None:
        parts.append(f'<line x1="{pad}" y1="{Y(eps):.1f}" x2="{w-pad}" y2="{Y(eps):.1f}" stroke="#a00" '
                     f'stroke-dasharray="5,4"/><text x="{w-pad-30}" y="{Y(eps)-4:.1f}" fill="#a00">ε={eps}</text>')
    for i in range(5):
        yv = ymax * i / 4
        parts.append(f'<text x="4" y="{Y(yv)+4:.1f}">{yv:.2f}</text>')
    days = (x1 - x0) / 86400
    for i in range(6):
        xv = x0 + (x1 - x0) * i / 5
        parts.append(f'<text x="{X(xv)-12:.1f}" y="{h-pad+16}">{days*i/5:.1f} сут</text>')
    parts.append(f'<text x="{pad+4}" y="{pad-8}">{_e(ylabel)}</text></svg>')
    return "".join(parts)


def svg_bars(rows: list[tuple[str, float, float]], labels=("до", "после"), w: int = 720) -> str:
    if not rows:
        return "<p>Нет данных.</p>"
    bh, gap, left = 9, 8, 260
    h = len(rows) * (2 * bh + gap) + 40
    vmax = max(max(a, b) for _, a, b in rows) or 1
    parts = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" font-size="11">']
    y = 10
    for name, a, b in rows:
        la = (w - left - 60) * a / vmax
        lb = (w - left - 60) * b / vmax
        parts.append(f'<text x="2" y="{y+bh+4}">{_e(name[:44])}</text>')
        parts.append(f'<rect x="{left}" y="{y}" width="{la:.1f}" height="{bh}" fill="#999"/>'
                     f'<text x="{left+la+3:.1f}" y="{y+bh-1}">{int(a)}</text>')
        parts.append(f'<rect x="{left}" y="{y+bh}" width="{lb:.1f}" height="{bh}" fill="#1f4e9c"/>'
                     f'<text x="{left+lb+3:.1f}" y="{y+2*bh-1}">{int(b)}</text>')
        y += 2 * bh + gap
    parts.append(f'<rect x="{left}" y="{h-20}" width="10" height="8" fill="#999"/><text x="{left+14}" y="{h-12}">'
                 f'{labels[0]}</text><rect x="{left+80}" y="{h-20}" width="10" height="8" fill="#1f4e9c"/>'
                 f'<text x="{left+94}" y="{h-12}">{labels[1]}</text></svg>')
    return "".join(parts)


def build_report(project: "Project") -> str:
    db = project.db
    s = project.settings
    out = [f"<!DOCTYPE html><html><head><meta charset='utf-8'><title>Отчёт {APP_NAME}</title>"
           f"<style>{CSS}</style></head><body>",
           f"<h1>Отчёт о формировании правил обнаружения<br>{APP_NAME} {__version__}</h1>",
           f"<p>Сформирован: {_e(ts_to_iso(__import__('time').time()))}; "
           f"пользователь: {_e(project.session.user if project.session else '-')}</p>"]

    # ---- данные
    st = project.event_stats()
    out.append("<h2>1. Исходные данные</h2>")
    out.append(_table(["Выборка", "Событий"], [[k, v] for k, v in st.items() if k != "hosts"] +
                      [["Узлов", st.get("hosts", 0)]]))
    apps = project.apps()
    if apps:
        out.append("<p>Анализируемые приложения: " + _e(", ".join(a["name"] for a in apps)) + "</p>")
    nb = db.query_one("SELECT COUNT(*) AS c FROM base_rules WHERE enabled=1 AND (error IS NULL OR error='')")["c"]
    out.append(f"<p>Базовых правил Sigma: {nb}</p>")

    # ---- модель
    row = db.query_one("SELECT * FROM models WHERE frozen=1 ORDER BY id DESC LIMIT 1") or \
        db.query_one("SELECT * FROM models ORDER BY id DESC LIMIT 1")
    out.append("<h2>2. Модель легитимного поведения</h2>")
    if row:
        stats = json.loads(row["stats"] or "{}")
        out.append(_table(["Параметр", "Значение"], [
            ["Версия", row["version"]], ["Зафиксирована", "да" if row["frozen"] else "нет"],
            ["SHA-256", row["hash"] or "-"], ["Событий в обучающей выборке", stats.get("events")],
            ["Длительность наблюдения, сут", stats.get("duration_days")], ["Окон Δt", stats.get("windows")],
            ["Модель стабилизировалась", "да" if stats.get("stable") else "нет"],
            ["Элементов: приложения / пользователи / ОС",
             " / ".join(str(stats.get("elements", {}).get(o, 0)) for o in ("app", "user", "os"))],
            ["Контекстов: приложения / пользователи / ОС",
             " / ".join(str(stats.get("contexts", {}).get(o, 0)) for o in ("app", "user", "os"))],
            ["Параметры: Δt, ε, k", f"{s.window_seconds} с, {s.novelty_eps}, {s.novelty_k}"]]))
        out.append("<p>Рисунок 1 – Показатель новизны S<sub>t</sub> по окнам наблюдения</p>")
        out.append(svg_line(novelty_series(db, row["id"]), s.novelty_eps))
        mid = row["id"]
    else:
        out.append("<p>Модель не построена.</p>")
        mid = None

    # ---- фильтры
    if mid:
        out.append("<h2>3. Фильтры ложных срабатываний</h2>")
        frows = db.query("SELECT f.*, b.title AS rtitle FROM filters f LEFT JOIN base_rules b ON b.id=f.rule_id "
                         "WHERE f.model_id=? ORDER BY f.rule_id, f.coverage DESC", (mid,))
        out.append(_table(["Правило", "Условия фильтра", "Cov", "W", "Статус"],
                          [[r["rtitle"] or r["rule_id"], _conds(r["fields"]),
                            round(r["coverage"], 3), round(r["width"], 5), r["status"]] for r in frows]))
        man = db.query("SELECT m.*, b.title FROM manual_rules m LEFT JOIN base_rules b ON b.id=m.rule_id "
                       "WHERE m.model_id=?", (mid,))
        if man:
            out.append("<p>Правила, требующие ручной настройки:</p>")
            out.append(_table(["Правило", "Срабатываний", "Не покрыто", "Причина"],
                              [[r["title"] or r["rule_id"], r["hits"], r["uncovered"], r["reason"]] for r in man]))

        out.append("<h2>4. Правила аномального поведения</h2>")
        grows = db.query("SELECT * FROM gen_rules WHERE model_id=? ORDER BY template, title", (mid,))
        out.append(_table(["Шаблон", "Объект", "Название", "Уровень", "Статус", "FP (контроль)"],
                          [[r["template"], r["object"], r["title"], r["level"], r["status"], r["control_fp"]]
                           for r in grows]))

    # ---- проверка
    v = project.last_validation()
    out.append("<h2>5. Результаты проверки</h2>")
    if v:
        for split in ("control", "holdout"):
            if split not in v:
                continue
            c = v[split]
            name = "контрольная" if split == "control" else "отложенная"
            out.append(f"<p><b>Выборка: {name}</b> (событий {c['events']}, узлов {c['hosts']}, сут {c['days']})</p>")
            out.append(_table(["Показатель", "Значение"], [
                ["FP₀ (без фильтров)", c["FP0"]], ["FP₁ (с фильтрами СЗИ)", c["FP1"]],
                ["FP с «наивными» исключениями", c.get("FP_naive")],
                ["ΔFP, %", c["dFP"]], ["A_д до / после, предупр./(узел·сут)", f"{c['A_d0']} / {c['A_d1']}"],
                ["Срабатываний правил СЗИ", c["FP_generated"]]]))
            rows = [(k, d["FP0"], d["FP1"]) for k, d in list(c["by_rule"].items())[:20] if d["FP0"]]
            titles = {r["id"]: r["title"] for r in db.query("SELECT id, title FROM base_rules")}
            out.append(f"<p>Рисунок – Срабатывания базовых правил до и после применения фильтров ({name})</p>")
            out.append(svg_bars([(titles.get(k, k), a, b) for k, a, b in rows]))
        att = v.get("attacks", {})
        if att:
            out.append("<p><b>Сценарии эмулированных атак</b></p>")

            def yn(x):
                return "+" if x else "–"
            out.append(_table(["Сценарий", "R0", "R1 (СЗИ)", "Наивные", "R1 + правила СЗИ", "Сработавшие правила"],
                              [[k, yn(a["R0"]), yn(a["R1"]), yn(a["naive"]), yn(a["gen"]), "; ".join(a["rules"])]
                               for k, a in att.items()]))
        out.append(_table(["Конфигурация", "TP", "FP", "FN", "P", "R", "F1", "FPR"],
                          [[k, m["TP"], m["FP"], m["FN"], m["P"], m["R"], m["F1"], m["FPR"]]
                           for k, m in v.get("metrics", {}).items()]))
        ok = v.get("recall_preserved")
        out.append(f"<p class='{'ok' if ok else 'bad'}'>Полнота обнаружения при применении фильтров "
                   f"{'сохранена' if ok else 'НЕ сохранена'}.</p>")
        if v.get("syntax_errors"):
            out.append("<p class='bad'>Синтаксические ошибки:</p><pre>" + _e("\n".join(v["syntax_errors"])) + "</pre>")
    else:
        out.append("<p>Проверка не выполнялась.</p>")

    # ---- аудит
    ok, bad_id = project.verify_audit()
    out.append("<h2>6. Журнал аудита</h2>")
    out.append(f"<p class='{'ok' if ok else 'bad'}'>Целостность журнала: "
               f"{'подтверждена' if ok else f'нарушена (запись {bad_id})'}.</p>")
    out.append(_table(["Время", "Пользователь", "Действие", "Сведения"],
                      [[ts_to_iso(r["ts"]), r["user"], r["action"], r["details"]] for r in project.audit_log(40)]))
    out.append("</body></html>")
    return "\n".join(out)


def split_svgs(html_text: str) -> tuple[str, list[tuple[str, int, int]]]:
    """Замена встроенных SVG ссылками chartN.png (для печати в PDF средствами Qt, где SVG в HTML не поддерживается).
    Возвращает (HTML, [(svg, ширина, высота)])."""
    import re as _re
    svgs: list[tuple[str, int, int]] = []

    def repl(m):
        svg = m.group(0)
        w = int(_re.search(r'width="(\d+)"', svg).group(1))
        h = int(_re.search(r'height="(\d+)"', svg).group(1))
        svgs.append((svg, w, h))
        return f'<img src="chart{len(svgs) - 1}.png" width="{w}" height="{h}">'
    return _re.sub(r"<svg\b.*?</svg>", repl, html_text, flags=_re.S), svgs
