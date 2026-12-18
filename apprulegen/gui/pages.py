"""Страницы главного окна (ТЗ п. 4.4.5): Проект, Наблюдение, Модель, Базовые правила, Фильтры,
Правила, Проверка, Экспорт, Журнал аудита."""
from __future__ import annotations

import html
import json
import os
from dataclasses import asdict
from typing import TYPE_CHECKING

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (QCheckBox, QComboBox, QDoubleSpinBox, QFileDialog, QFormLayout, QGroupBox,
                               QHBoxLayout, QInputDialog, QLabel, QLineEdit, QPlainTextEdit, QPushButton,
                               QSpinBox, QSplitter, QTextBrowser, QTreeWidget, QTreeWidgetItem, QVBoxLayout,
                               QWidget)

from ..config import Settings
from ..model import novelty_series
from ..util import IS_WINDOWS, ts_to_iso
from .widgets import NoveltyChart, error, fill_table, info, make_table, selected_key

if TYPE_CHECKING:
    from .app import MainWindow

LEVEL_RU = {"low": "низкий", "medium": "средний", "high": "высокий", "critical": "критический"}
OBJ_RU = {"app": "Приложения", "user": "Пользователи", "os": "Операционная система"}
STATUS_RU = {"proposed": "предложен", "approved": "утверждён", "rejected": "отклонён",
             "test": "тестовое", "stable": "стабильное", "deprecated": "выведено"}


def mono(widget: QPlainTextEdit | QTextBrowser) -> None:
    f = widget.font()
    f.setFamily("Consolas")
    widget.setFont(f)


class Page(QWidget):
    title = ""
    perm = "view"

    def __init__(self, main: "MainWindow"):
        super().__init__()
        self.main = main
        self.lay = QVBoxLayout(self)

    @property
    def project(self):
        return self.main.project

    def refresh(self) -> None:
        pass

    def can(self, action: str) -> bool:
        s = self.project.session if self.project else None
        return bool(s and s.can(action))

    def button(self, text: str, slot, action: str | None = None) -> QPushButton:
        b = QPushButton(text)
        b.clicked.connect(slot)
        if action:
            b.setProperty("perm", action)
        return b


# ====================================================================== Проект
class ProjectPage(Page):
    title = "Проект"

    def __init__(self, main):
        super().__init__(main)
        self.info = QLabel()
        self.info.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.lay.addWidget(self.info)

        g = QGroupBox("Анализируемые приложения")
        gl = QVBoxLayout(g)
        self.apps = make_table(["Приложение", "Каталог установки", "Версия", "Источник"], 1)
        gl.addWidget(self.apps)
        row = QHBoxLayout()
        row.addWidget(self.button("Найти установленные (реестр)", self.scan, "collect"))
        row.addWidget(self.button("Добавить вручную…", self.add_app, "collect"))
        row.addWidget(self.button("Удалить", self.del_app, "collect"))
        row.addStretch()
        gl.addLayout(row)
        self.lay.addWidget(g, 2)

        split = QHBoxLayout()
        gs = QGroupBox("Параметры")
        self.form = QFormLayout(gs)
        self.w = {
            "window_seconds": QSpinBox(), "novelty_eps": QDoubleSpinBox(), "novelty_k": QSpinBox(),
            "min_observation_days": QDoubleSpinBox(), "w_max": QDoubleSpinBox(), "max_filters_per_rule": QSpinBox(),
            "anomaly_threshold": QDoubleSpinBox(), "min_context_events": QSpinBox(), "train_fraction": QDoubleSpinBox(),
            "max_login_attempts": QSpinBox(), "raw_event_retention_days": QSpinBox(),
        }
        self.w["window_seconds"].setRange(300, 86400)
        self.w["novelty_eps"].setRange(0.001, 1)
        self.w["novelty_eps"].setDecimals(3)
        self.w["novelty_k"].setRange(1, 1000)
        self.w["min_observation_days"].setRange(0, 365)
        self.w["w_max"].setRange(0.0001, 0.5)
        self.w["w_max"].setDecimals(4)
        self.w["max_filters_per_rule"].setRange(1, 100)
        self.w["anomaly_threshold"].setRange(0, 1000)
        self.w["min_context_events"].setRange(1, 100000)
        self.w["train_fraction"].setRange(0.5, 0.95)
        self.w["max_login_attempts"].setRange(1, 20)
        self.w["raw_event_retention_days"].setRange(1, 3650)
        labels = {"window_seconds": "Окно Δt, с", "novelty_eps": "Порог новизны ε", "novelty_k": "Окон подряд k",
                  "min_observation_days": "Мин. период наблюдения, сут", "w_max": "Допустимая широта W_max",
                  "max_filters_per_rule": "Фильтров на правило, не более", "anomaly_threshold": "Порог аномальности θ",
                  "min_context_events": "Мин. событий контекста", "train_fraction": "Доля обучающей выборки",
                  "max_login_attempts": "Попыток входа до блокировки",
                  "raw_event_retention_days": "Хранение событий, сут"}
        for k, wdg in self.w.items():
            self.form.addRow(labels[k], wdg)
        self.form.addRow(self.button("Сохранить параметры", self.save_settings, "settings"))
        split.addWidget(gs)

        gu = QGroupBox("Пользователи СЗИ")
        ul = QVBoxLayout(gu)
        self.users = make_table(["Имя", "Роль", "Неудачных попыток", "Заблокирован"], 0)
        ul.addWidget(self.users)
        r2 = QHBoxLayout()
        r2.addWidget(self.button("Добавить…", self.add_user, "users"))
        r2.addWidget(self.button("Разблокировать", self.unlock, "users"))
        r2.addStretch()
        ul.addLayout(r2)
        split.addWidget(gu)
        self.lay.addLayout(split, 1)

    def refresh(self) -> None:
        p = self.project
        st = p.event_stats()
        self.info.setText(f"<b>Файл проекта:</b> {html.escape(p.db.path)}<br><b>Пользователь:</b> "
                          f"{p.session.user} ({'администратор' if p.session.role == 'admin' else 'аналитик'})<br>"
                          f"<b>Событий:</b> {', '.join(f'{k}: {v}' for k, v in st.items())}")
        apps = p.apps()
        fill_table(self.apps, [[a["name"], a["install_dir"], a["version"], a["source"]] for a in apps],
                   [a["name"] for a in apps])
        s = p.settings
        for k, wdg in self.w.items():
            wdg.setValue(getattr(s, k))
        us = p.users()
        fill_table(self.users, [[u["name"], u["role"], u["failed"], "да" if u["locked"] else "нет"] for u in us],
                   [u["name"] for u in us])

    def scan(self) -> None:
        if not IS_WINDOWS:
            error(self, "Поиск установленных приложений выполняется в ОС Windows")
            return
        n = self.project.inventory()
        info(self, f"Найдено приложений: {n}")
        self.refresh()

    def add_app(self) -> None:
        d = QFileDialog.getExistingDirectory(self, "Каталог установки приложения", "C:\\Program Files")
        if not d:
            return
        name, ok = QInputDialog.getText(self, "Приложение", "Название приложения:", text=os.path.basename(d))
        if ok and name:
            self.project.add_app(name, d.replace("/", "\\"))
            self.refresh()

    def del_app(self) -> None:
        k = selected_key(self.apps)
        if k:
            self.project.remove_app(k)
            self.refresh()

    def save_settings(self) -> None:
        s = Settings(**{**asdict(self.project.settings)})
        for k, wdg in self.w.items():
            v = wdg.value()
            setattr(s, k, int(v) if isinstance(getattr(s, k), int) else float(v))
        self.project.save_settings(s)
        info(self, "Параметры сохранены. Новые значения применяются при следующем построении модели.")

    def add_user(self) -> None:
        name, ok = QInputDialog.getText(self, "Новый пользователь", "Имя:")
        if not ok or not name:
            return
        role, ok = QInputDialog.getItem(self, "Роль", "Роль пользователя:", ["analyst", "admin"], 0, False)
        if not ok:
            return
        pwd, ok = QInputDialog.getText(self, "Пароль", "Пароль:", QLineEdit.EchoMode.Password)
        if not ok:
            return
        try:
            self.project.add_user(name, pwd, role)
        except Exception as exc:
            error(self, str(exc))
        self.refresh()

    def unlock(self) -> None:
        k = selected_key(self.users)
        if k:
            self.project.unlock_user(k)
            self.refresh()


# ====================================================================== Наблюдение
class ObservationPage(Page):
    title = "Наблюдение"

    def __init__(self, main):
        super().__init__(main)
        g = QGroupBox("Готовность источников событий")
        gl = QVBoxLayout(g)
        self.checks = make_table(["Проверка", "Результат", "Сведения", "Рекомендация"], 2)
        gl.addWidget(self.checks)
        gl.addWidget(self.button("Проверить", self.check))
        self.lay.addWidget(g, 1)

        g2 = QGroupBox("Сбор событий")
        f = QFormLayout(g2)
        self.kind = QComboBox()
        self.kind.addItem("Период наблюдения (легитимная активность)", "observation")
        self.kind.addItem("Сценарий атаки", "attack")
        self.kind.addItem("Отложенная выборка", "holdout")
        self.scenario = QLineEdit()
        self.scenario.setPlaceholderText("например, A-01 (для сценариев атак)")
        f.addRow("Назначение данных", self.kind)
        f.addRow("Идентификатор сценария", self.scenario)
        row = QHBoxLayout()
        row.addWidget(self.button("Импорт файлов EVTX/JSONL…", self.import_files, "collect"))
        self.live_btn = self.button("Начать сбор в реальном времени", self.toggle_live, "collect")
        self.live_btn.setEnabled(IS_WINDOWS)
        row.addWidget(self.live_btn)
        row.addStretch()
        f.addRow(row)
        self.stats = QLabel()
        f.addRow("Накоплено", self.stats)
        self.lay.addWidget(g2)

        g3 = QGroupBox("Показатель новизны S_t (по последней модели)")
        l3 = QVBoxLayout(g3)
        self.chart = NoveltyChart()
        self.stab = QLabel()
        l3.addWidget(self.chart)
        l3.addWidget(self.stab)
        self.lay.addWidget(g3, 2)

    def refresh(self) -> None:
        st = self.project.event_stats()
        self.stats.setText(", ".join(f"{k}: {v}" for k, v in st.items()))
        m = self.project.current_model()
        if m:
            stable_at = m.stats.get("stabilized_at")
            self.chart.set_data(novelty_series(self.project.db, m.model_id), self.project.settings.novelty_eps,
                                stable_at)
            self.stab.setText(f"Модель v{m.version}: длительность {m.stats.get('duration_days')} сут, окон "
                              f"{m.stats.get('windows')}; " + (f"стабилизировалась {ts_to_iso(stable_at)}" if stable_at
                                                               else "стабилизация не достигнута – продолжите наблюдение"))
        else:
            self.chart.set_data([], self.project.settings.novelty_eps)
            self.stab.setText("Модель не построена")
        self.live_btn.setText("Остановить сбор" if self.project.live else "Начать сбор в реальном времени")

    def check(self) -> None:
        res = self.project.readiness()
        fill_table(self.checks, [[c.name, "OK" if c.ok else "нет", c.details, "" if c.ok else c.hint] for c in res])

    def import_files(self) -> None:
        files, _ = QFileDialog.getOpenFileNames(self, "Файлы журналов", "",
                                                "Журналы (*.evtx *.jsonl *.json *.ndjson *.xml);;Все файлы (*)")
        if not files:
            return
        kind = self.kind.currentData()
        scen = self.scenario.text().strip() or None
        if kind == "attack" and not scen and len(files) == 1:
            scen = os.path.splitext(os.path.basename(files[0]))[0]
        if kind == "attack" and len(files) > 1 and not scen:
            # каждый файл – отдельный сценарий
            def fn(prog):
                return sum(self.project.import_files([f], kind, os.path.splitext(os.path.basename(f))[0], prog)
                           for f in files)
        else:
            def fn(prog):
                return self.project.import_files(files, kind, scen, prog)
        def done(n):
            self.refresh()
            info(self, f"Импортировано событий: {n}")
        self.main.run_task("Импорт событий", fn, done)

    def toggle_live(self) -> None:
        try:
            if self.project.live:
                self.project.stop_live()
            else:
                self.project.start_live()
        except Exception as exc:
            error(self, str(exc))
        self.refresh()


# ====================================================================== Модель
class ModelPage(Page):
    title = "Модель"

    def __init__(self, main):
        super().__init__(main)
        row = QHBoxLayout()
        row.addWidget(self.button("Контроль чистоты периода наблюдения", self.clean_check, "build_model"))
        row.addWidget(self.button("Построить модель", self.build, "build_model"))
        row.addWidget(self.button("Зафиксировать модель", self.freeze, "freeze_model"))
        row.addStretch()
        self.lay.addLayout(row)
        self.summary = QLabel()
        self.summary.setWordWrap(True)
        self.lay.addWidget(self.summary)
        split = QSplitter(Qt.Orientation.Vertical)
        g = QGroupBox("Подозрительные события (отмеченные исключаются из модели)")
        gl = QVBoxLayout(g)
        self.sus = make_table(["Исключить", "Время", "Узел", "Правила", "Уровень"], 3, checkable=True)
        gl.addWidget(self.sus)
        split.addWidget(g)
        self.tree = QTreeWidget()
        self.tree.setHeaderLabels(["Объект / контекст / признак / значение", "Частота"])
        self.tree.setColumnWidth(0, 640)
        split.addWidget(self.tree)
        split.setSizes([150, 450])
        self.lay.addWidget(split, 1)
        self._sus: list[dict] = []

    def refresh(self) -> None:
        m = self.project.current_model()
        self.tree.clear()
        if not m:
            self.summary.setText("Модель не построена.")
            return
        st = m.stats
        self.summary.setText(
            f"<b>Модель v{m.version}</b> – {'зафиксирована, SHA-256 ' + m.hash if m.frozen else 'не зафиксирована'}. "
            f"Событий: {st.get('events')}, исключено: {st.get('excluded')}, длительность: {st.get('duration_days')} "
            f"сут, стабильна: {'да' if st.get('stable') else 'нет'}. Элементов: "
            + ", ".join(f"{OBJ_RU[o]} – {st.get('elements', {}).get(o, 0)}" for o in ("app", "user", "os")))
        by_obj: dict[str, dict[str, dict[str, dict]]] = {}
        for (o, c, f), vals in m.items.items():
            by_obj.setdefault(o, {}).setdefault(c, {})[f] = vals
        for o in ("app", "user", "os"):
            ctxs = by_obj.get(o, {})
            io = QTreeWidgetItem([f"{OBJ_RU[o]} ({len(ctxs)})", ""])
            self.tree.addTopLevelItem(io)
            for c in sorted(ctxs):
                ic = QTreeWidgetItem([c, str(m.context_total(o, c))])
                io.addChild(ic)
                for f in sorted(ctxs[c]):
                    vals = ctxs[c][f]
                    iff = QTreeWidgetItem([f, str(sum(vals.values()))])
                    ic.addChild(iff)
                    for v, n in sorted(vals.items(), key=lambda kv: -kv[1])[:200]:
                        iff.addChild(QTreeWidgetItem([v, str(n)]))
            io.setExpanded(True)

    def clean_check(self) -> None:
        def done(sus):
            self._sus = sus
            fill_table(self.sus, [["", ts_to_iso(s["ts"]), s["host"], "; ".join(s["rules"]), s["level"]] for s in sus],
                       [s["event_id"] for s in sus], check_col=0, checked=[False] * len(sus))
            info(self, f"Подозрительных событий: {len(sus)}. Отметьте события, которые следует исключить из модели.")
        self.main.run_task("Контроль чистоты", lambda prog: self.project.clean_check(prog), done)

    def _excluded(self) -> set[int]:
        out = set()
        for i in range(self.sus.rowCount()):
            it = self.sus.item(i, 0)
            if it and it.checkState() == Qt.CheckState.Checked:
                out.add(int(it.data(Qt.ItemDataRole.UserRole)))
        return out

    def build(self) -> None:
        excl = self._excluded()
        def done(m):
            self.main.refresh_all()
            info(self, f"Построена модель v{m.version}. Стабильна: {'да' if m.stats.get('stable') else 'нет'}")
        self.main.run_task("Построение модели", lambda prog: self.project.build_model(excl, prog), done)

    def freeze(self) -> None:
        m = self.project.current_model()
        if not m:
            error(self, "Модель не построена")
            return
        if not m.stats.get("stable"):
            from PySide6.QtWidgets import QMessageBox
            if QMessageBox.question(self, "Фиксация", "Модель не достигла стабилизации. Зафиксировать?") != \
                    QMessageBox.StandardButton.Yes:
                return
        h = self.project.freeze_model(m)
        info(self, f"Модель v{m.version} зафиксирована.\nSHA-256: {h}")
        self.main.refresh_all()


# ====================================================================== Базовые правила
class BaseRulesPage(Page):
    title = "Базовые правила"

    def __init__(self, main):
        super().__init__(main)
        row = QHBoxLayout()
        row.addWidget(self.button("Загрузить каталог правил…", self.load_dir, "eval_rules"))
        row.addWidget(self.button("Загрузить файл…", self.load_file, "eval_rules"))
        row.addWidget(self.button("Включить/отключить", self.toggle, "eval_rules"))
        row.addStretch()
        self.lay.addLayout(row)
        split = QSplitter(Qt.Orientation.Vertical)
        self.table = make_table(["Правило", "Уровень", "Категория", "ЛС (обучающая)", "Включено", "Ошибка"], 0)
        self.table.itemSelectionChanged.connect(self.show)
        self.text = QPlainTextEdit()
        self.text.setReadOnly(True)
        mono(self.text)
        split.addWidget(self.table)
        split.addWidget(self.text)
        split.setSizes([400, 250])
        self.lay.addWidget(split, 1)
        self._rows: dict[str, dict] = {}

    def refresh(self) -> None:
        rows = self.project.base_rule_rows()
        self._rows = {r["id"]: r for r in rows}
        fill_table(self.table, [[r["title"], LEVEL_RU.get(r["level"], r["level"]), r["category"], r["fp_train"] or 0,
                                 "да" if r["enabled"] else "нет", r["error"]] for r in rows], [r["id"] for r in rows])

    def show(self) -> None:
        k = selected_key(self.table)
        if k in self._rows:
            r = self._rows[k]
            self.text.setPlainText(f"# {r['path']}\n{r['yaml']}")

    def _load(self, path: str) -> None:
        res = self.project.load_base_rules(path)
        info(self, f"Загружено: {res['loaded']}, отбраковано: {res['errors']}, неприменимо: {res['skipped']}")
        self.refresh()

    def load_dir(self) -> None:
        d = QFileDialog.getExistingDirectory(self, "Каталог правил Sigma")
        if d:
            self._load(d)

    def load_file(self) -> None:
        f, _ = QFileDialog.getOpenFileName(self, "Правило Sigma", "", "Sigma (*.yml *.yaml)")
        if f:
            self._load(f)

    def toggle(self) -> None:
        k = selected_key(self.table)
        if k in self._rows:
            self.project.set_base_rule_enabled(k, not self._rows[k]["enabled"])
            self.refresh()


# ====================================================================== Фильтры
class FiltersPage(Page):
    title = "Фильтры"

    def __init__(self, main):
        super().__init__(main)
        row = QHBoxLayout()
        row.addWidget(self.button("Сформировать фильтры", self.generate, "gen_filters"))
        row.addWidget(self.button("Утвердить", lambda: self.set_status("approved"), "approve"))
        row.addWidget(self.button("Отклонить…", lambda: self.set_status("rejected"), "approve"))
        row.addWidget(self.button("Показать исходные события", self.examples))
        row.addStretch()
        self.lay.addLayout(row)
        split = QSplitter(Qt.Orientation.Vertical)
        self.table = make_table(["Исходное правило", "Условия исключения", "Cov", "W", "ЛС", "Статус"], 1)
        self.table.itemSelectionChanged.connect(self.show)
        split.addWidget(self.table)
        self.text = QPlainTextEdit()
        self.text.setReadOnly(True)
        mono(self.text)
        split.addWidget(self.text)
        g = QGroupBox("Правила, требующие ручной настройки")
        gl = QVBoxLayout(g)
        self.manual = make_table(["Правило", "ЛС", "Не покрыто", "Причина"], 3)
        gl.addWidget(self.manual)
        split.addWidget(g)
        split.setSizes([300, 200, 150])
        self.lay.addWidget(split, 1)
        self._rows: dict[str, dict] = {}

    def refresh(self) -> None:
        rows = self.project.filter_rows()
        self._rows = {r["id"]: r for r in rows}

        def conds(raw):
            return "; ".join(f"{f}{'|cidr' if op == 'cidr' else ''} = {v}" for f, op, v in json.loads(raw or "[]"))
        fill_table(self.table, [[r["rule_title"] or r["rule_id"], conds(r["fields"]), round(r["coverage"], 3),
                                 round(r["width"], 5), r["hits"], STATUS_RU.get(r["status"], r["status"])]
                                for r in rows], [r["id"] for r in rows])
        man = self.project.manual_rows()
        fill_table(self.manual, [[m["title"] or m["rule_id"], m["hits"], m["uncovered"], m["reason"]] for m in man])

    def show(self) -> None:
        k = selected_key(self.table)
        if k in self._rows:
            r = self._rows[k]
            self.text.setPlainText(r["yaml"] + (f"\n# причина отклонения: {r['reason']}" if r["reason"] else ""))

    def generate(self) -> None:
        def done(rep):
            self.refresh()
            info(self, f"Сформировано фильтров: {len(rep.filters)}.\nПравил на ручную настройку: {len(rep.manual)}.\n"
                       f"Отклонено кандидатов: " + ", ".join(f"{k}: {v}" for k, v in sorted(rep.rejected.items())))
        self.main.run_task("Формирование фильтров", lambda prog: self.project.generate_filters(prog), done)

    def set_status(self, status: str) -> None:
        k = selected_key(self.table)
        if not k:
            return
        reason = ""
        if status == "rejected":
            reason, ok = QInputDialog.getText(self, "Отклонение", "Причина отклонения:")
            if not ok:
                return
        self.project.set_filter_status(k, status, reason)
        self.refresh()

    def examples(self) -> None:
        k = selected_key(self.table)
        if not k:
            return
        evs = self.project.filter_examples(k)
        lines = []
        for ev in evs:
            f = {kk: v for kk, v in ev["fields"].items() if kk not in ("EventID", "Computer")}
            lines.append(f"{ts_to_iso(ev['ts'])} {ev['host']} [{ev['channel']}:{ev['event_id']}]\n  " +
                         json.dumps(f, ensure_ascii=False)[:1500])
        self.text.setPlainText("Исходные события обучающей выборки (до 20):\n\n" + "\n\n".join(lines))


# ====================================================================== Правила аномального поведения
class RulesPage(Page):
    title = "Правила"

    def __init__(self, main):
        super().__init__(main)
        row = QHBoxLayout()
        row.addWidget(self.button("Сформировать правила", self.generate, "gen_rules"))
        self.status = QComboBox()
        for s in ("test", "stable", "deprecated"):
            self.status.addItem(STATUS_RU[s], s)
        row.addWidget(QLabel("Статус:"))
        row.addWidget(self.status)
        row.addWidget(self.button("Установить", self.set_status, "approve"))
        row.addStretch()
        self.lay.addLayout(row)
        split = QSplitter(Qt.Orientation.Vertical)
        self.table = make_table(["Шаблон", "Объект", "Название", "Уровень", "Статус", "Срабатываний (контроль)"], 2)
        self.table.itemSelectionChanged.connect(self.show)
        self.text = QPlainTextEdit()
        self.text.setReadOnly(True)
        mono(self.text)
        split.addWidget(self.table)
        split.addWidget(self.text)
        split.setSizes([350, 300])
        self.lay.addWidget(split, 1)
        self._rows: dict[str, dict] = {}

    def refresh(self) -> None:
        rows = self.project.gen_rule_rows()
        self._rows = {r["id"]: r for r in rows}
        fill_table(self.table, [[r["template"], OBJ_RU.get(r["object"], r["object"]), r["title"],
                                 LEVEL_RU.get(r["level"], r["level"]), STATUS_RU.get(r["status"], r["status"]),
                                 r["control_fp"]] for r in rows], [r["id"] for r in rows])

    def show(self) -> None:
        k = selected_key(self.table)
        if k in self._rows:
            self.text.setPlainText(self._rows[k]["yaml"])

    def generate(self) -> None:
        def done(gen):
            self.refresh()
            info(self, f"Сформировано правил: {len(gen)}")
        self.main.run_task("Формирование правил", lambda prog: self.project.generate_rules(prog), done)

    def set_status(self) -> None:
        k = selected_key(self.table)
        if k:
            self.project.set_rule_status(k, self.status.currentData())
            self.refresh()


# ====================================================================== Проверка
class ValidationPage(Page):
    title = "Проверка"

    def __init__(self, main):
        super().__init__(main)
        row = QHBoxLayout()
        self.naive = QCheckBox("Сравнить с «наивными» исключениями")
        self.naive.setChecked(True)
        row.addWidget(self.button("Выполнить проверку", self.run, "validate"))
        row.addWidget(self.naive)
        row.addWidget(self.button("Учесть разметку срабатываний (FP/TP)…", self.labels, "labels"))
        row.addStretch()
        self.lay.addLayout(row)
        self.view = QTextBrowser()
        self.lay.addWidget(self.view, 1)

    def refresh(self) -> None:
        v = self.project.last_validation()
        self.view.setHtml(self.render(v) if v else "<p>Проверка не выполнялась.</p>")

    @staticmethod
    def render(v: dict) -> str:
        e = html.escape
        out = []
        for split, name in (("control", "Контрольная выборка"), ("holdout", "Отложенная выборка")):
            if split not in v:
                continue
            c = v[split]
            out.append(f"<h3>{name}</h3><p>Событий: {c['events']}, узлов: {c['hosts']}, суток: {c['days']}</p>"
                       "<table border=1 cellspacing=0 cellpadding=3>"
                       f"<tr><td>Срабатываний без фильтров FP<sub>0</sub></td><td>{c['FP0']}</td></tr>"
                       f"<tr><td>С фильтрами СЗИ FP<sub>1</sub></td><td>{c['FP1']}</td></tr>"
                       f"<tr><td>С «наивными» исключениями</td><td>{c.get('FP_naive')}</td></tr>"
                       f"<tr><td>Снижение ΔFP, %</td><td><b>{c['dFP']}</b></td></tr>"
                       f"<tr><td>Предупреждений на узел в сутки до / после</td><td>{c['A_d0']} / {c['A_d1']}</td></tr>"
                       f"<tr><td>Срабатываний правил аномального поведения</td><td>{c['FP_generated']}</td></tr></table>")
            out.append("<p>По правилам:</p><table border=1 cellspacing=0 cellpadding=3><tr><th>Правило</th>"
                       "<th>FP<sub>0</sub></th><th>FP<sub>1</sub></th></tr>" +
                       "".join(f"<tr><td>{e(k)}</td><td>{d['FP0']}</td><td>{d['FP1']}</td></tr>"
                               for k, d in c["by_rule"].items() if d["FP0"]) + "</table>")
        att = v.get("attacks", {})
        if att:
            def yn(x):
                return "<span style='color:green'>+</span>" if x else "<span style='color:#a00'>–</span>"
            out.append("<h3>Сценарии эмулированных атак</h3><table border=1 cellspacing=0 cellpadding=3><tr>"
                       "<th>Сценарий</th><th>R0</th><th>R1 (СЗИ)</th><th>Наивные</th><th>R1 + правила СЗИ</th>"
                       "<th>Сработавшие правила</th></tr>" +
                       "".join(f"<tr><td>{e(k)}</td><td>{yn(a['R0'])}</td><td>{yn(a['R1'])}</td><td>{yn(a['naive'])}"
                               f"</td><td>{yn(a['gen'])}</td><td>{e('; '.join(a['rules']))}</td></tr>"
                               for k, a in att.items()) + "</table>")
        out.append("<h3>Метрики</h3><table border=1 cellspacing=0 cellpadding=3><tr><th>Конфигурация</th><th>P</th>"
                   "<th>R</th><th>F1</th><th>FPR</th></tr>" +
                   "".join(f"<tr><td>{e(k)}</td><td>{m['P']}</td><td>{m['R']}</td><td>{m['F1']}</td><td>{m['FPR']}</td>"
                           "</tr>" for k, m in v.get("metrics", {}).items()) + "</table>")
        ok = v.get("recall_preserved")
        out.append(f"<p style='color:{'green' if ok else '#a00'}'><b>Полнота обнаружения при применении фильтров "
                   f"{'сохранена' if ok else 'НЕ сохранена'}</b></p>")
        if v.get("syntax_errors"):
            out.append("<p style='color:#a00'>Синтаксические ошибки:<br>" + "<br>".join(map(e, v["syntax_errors"])))
        return "".join(out)

    def run(self) -> None:
        naive = self.naive.isChecked()
        self.main.run_task("Проверка", lambda prog: self.project.validate(naive, prog), lambda _r: self.refresh())

    def labels(self) -> None:
        f, _ = QFileDialog.getOpenFileName(self, "Файл разметки", "", "Разметка (*.csv *.jsonl *.json)")
        if f:
            res = self.project.import_labels(f)
            info(self, f"Строк: {res['rows']}, FP: {res['FP']}, TP: {res['TP']}, добавлено в модель: "
                       f"{res['added_to_model']}.\nПостройте модель заново, чтобы учесть разметку.")


# ====================================================================== Экспорт
class ExportPage(Page):
    title = "Экспорт"

    def __init__(self, main):
        super().__init__(main)
        g = QGroupBox("Экспорт фильтров и правил")
        f = QFormLayout(g)
        self.dir = QLineEdit()
        b = self.button("Обзор…", self.browse)
        row = QHBoxLayout()
        row.addWidget(self.dir)
        row.addWidget(b)
        f.addRow("Каталог", row)
        self.targets: dict[str, QCheckBox] = {}
        names = {"splunk": "Splunk (SPL)", "lucene": "Elasticsearch / OpenSearch (Lucene)",
                 "kusto": "Microsoft Sentinel / Defender (KQL)", "wazuh": "Wazuh (XML)"}
        for k, n in names.items():
            cb = QCheckBox(n)
            self.targets[k] = cb
            f.addRow("", cb)
        f.addRow(self.button("Экспортировать", self.export, "export"))
        self.lay.addWidget(g)
        g2 = QGroupBox("Отчёт")
        r2 = QHBoxLayout(g2)
        r2.addWidget(self.button("Сохранить отчёт HTML…", self.report_html, "report"))
        r2.addWidget(self.button("Сохранить отчёт PDF…", self.report_pdf, "report"))
        r2.addStretch()
        self.lay.addWidget(g2)
        self.log = QPlainTextEdit()
        self.log.setReadOnly(True)
        self.lay.addWidget(self.log, 1)

    def refresh(self) -> None:
        from ..export import available_backends
        av = set(available_backends()) | {"wazuh"}
        for k, cb in self.targets.items():
            cb.setEnabled(k in av)
            if k not in av:
                cb.setChecked(False)
                cb.setToolTip("Не установлен пакет pySigma-backend")
        if not self.dir.text():
            self.dir.setText(os.path.join(os.path.dirname(self.project.db.path), "export"))

    def browse(self) -> None:
        d = QFileDialog.getExistingDirectory(self, "Каталог экспорта", self.dir.text())
        if d:
            self.dir.setText(d)

    def export(self) -> None:
        targets = [k for k, cb in self.targets.items() if cb.isChecked()]
        out = self.dir.text().strip()
        if not out:
            return

        def done(res):
            lines = [f"Каталог: {res['dir']}", f"YAML: {res['yaml']}"]
            lines += [f"{k}: преобразовано {v['converted']}" + "".join(f"\n   ! {e}" for e in v["errors"])
                      for k, v in res["targets"].items()]
            lines += [f"! {p}" for p in res["problems"]]
            self.log.setPlainText("\n".join(lines))
        self.main.run_task("Экспорт", lambda _prog: self.project.export(out, targets), done)

    def report_html(self) -> None:
        f, _ = QFileDialog.getSaveFileName(self, "Отчёт", "report.html", "HTML (*.html)")
        if f:
            self.project.report(f)
            from PySide6.QtCore import QUrl
            from PySide6.QtGui import QDesktopServices
            QDesktopServices.openUrl(QUrl.fromLocalFile(f))

    def report_pdf(self) -> None:
        f, _ = QFileDialog.getSaveFileName(self, "Отчёт", "report.pdf", "PDF (*.pdf)")
        if not f:
            return
        from PySide6.QtCore import QByteArray, QUrl
        from PySide6.QtGui import QImage, QPageSize, QPainter, QTextDocument
        from PySide6.QtPrintSupport import QPrinter
        from PySide6.QtSvg import QSvgRenderer

        from ..report import build_report, split_svgs
        from ..security import require
        require(self.project.session, "report")
        text, svgs = split_svgs(build_report(self.project))
        doc = QTextDocument()
        for i, (svg, w, h) in enumerate(svgs):
            img = QImage(w * 2, h * 2, QImage.Format.Format_ARGB32)
            img.fill(Qt.GlobalColor.white)
            p = QPainter(img)
            QSvgRenderer(QByteArray(svg.encode("utf-8"))).render(p)
            p.end()
            doc.addResource(QTextDocument.ResourceType.ImageResource, QUrl(f"chart{i}.png"), img)
        doc.setHtml(text)
        printer = QPrinter(QPrinter.PrinterMode.HighResolution)
        printer.setOutputFormat(QPrinter.OutputFormat.PdfFormat)
        printer.setPageSize(QPageSize(QPageSize.PageSizeId.A4))
        printer.setOutputFileName(f)
        doc.print_(printer)
        self.project._audit("report", f)
        info(self, f"Отчёт сохранён: {f}")


# ====================================================================== Журнал аудита
class AuditPage(Page):
    title = "Журнал аудита"

    def __init__(self, main):
        super().__init__(main)
        row = QHBoxLayout()
        row.addWidget(self.button("Проверить целостность журнала", self.verify))
        row.addWidget(self.button("Обновить", self.refresh))
        self.state = QLabel()
        row.addWidget(self.state)
        row.addStretch()
        self.lay.addLayout(row)
        self.table = make_table(["Время", "Пользователь", "Действие", "Сведения"], 3)
        self.lay.addWidget(self.table, 1)

    def refresh(self) -> None:
        rows = self.project.audit_log(2000)
        fill_table(self.table, [[ts_to_iso(r["ts"]), r["user"], r["action"], r["details"]] for r in rows])

    def verify(self) -> None:
        ok, bad = self.project.verify_audit()
        self.state.setText("<span style='color:green'>Целостность подтверждена</span>" if ok else
                           f"<span style='color:#a00'>Нарушена целостность, запись {bad}</span>")


PAGES = [ProjectPage, ObservationPage, ModelPage, BaseRulesPage, FiltersPage, RulesPage, ValidationPage,
         ExportPage, AuditPage]
