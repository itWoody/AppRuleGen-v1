"""Главное окно, вход в систему, выбор файла проекта."""
from __future__ import annotations

import os
import sys
from typing import Any, Callable

from PySide6.QtCore import QSettings
from PySide6.QtWidgets import (QApplication, QDialog, QDialogButtonBox, QFileDialog, QFormLayout, QHBoxLayout,
                               QLabel, QLineEdit, QListWidget, QMainWindow, QMessageBox, QProgressBar, QPushButton,
                               QStackedWidget, QWidget)

from .. import APP_NAME, __version__
from ..pipeline import Project
from ..security import ROLE_ADMIN, AccessDenied, AuthError, create_user
from .pages import PAGES, Page
from .widgets import Task, error


class LoginDialog(QDialog):
    def __init__(self, project: Project, create: bool, parent=None):
        super().__init__(parent)
        self.project = project
        self.create = create
        self.setWindowTitle("Создание администратора СЗИ" if create else f"Вход – {APP_NAME}")
        f = QFormLayout(self)
        if create:
            f.addRow(QLabel("В проекте нет пользователей. Создайте учётную запись администратора СЗИ."))
        self.user = QLineEdit("admin")
        self.pwd = QLineEdit()
        self.pwd.setEchoMode(QLineEdit.EchoMode.Password)
        f.addRow("Пользователь", self.user)
        f.addRow("Пароль", self.pwd)
        if create:
            self.pwd2 = QLineEdit()
            self.pwd2.setEchoMode(QLineEdit.EchoMode.Password)
            f.addRow("Повтор пароля", self.pwd2)
        bb = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel)
        bb.accepted.connect(self.try_accept)
        bb.rejected.connect(self.reject)
        f.addRow(bb)

    def try_accept(self) -> None:
        try:
            if self.create:
                if self.pwd.text() != self.pwd2.text():
                    raise ValueError("Пароли не совпадают")
                create_user(self.project.db, self.user.text().strip(), self.pwd.text(), ROLE_ADMIN)
            self.project.login(self.user.text().strip(), self.pwd.text())
        except (AuthError, ValueError) as exc:
            QMessageBox.warning(self, "Вход", str(exc))
            return
        self.accept()


class MainWindow(QMainWindow):
    def __init__(self, project: Project):
        super().__init__()
        self.project = project
        self.tasks: list[Task] = []
        self.setWindowTitle(f"{APP_NAME} {__version__} – {os.path.basename(project.db.path)}")
        self.resize(1280, 820)
        central = QWidget()
        lay = QHBoxLayout(central)
        self.nav = QListWidget()
        self.nav.setFixedWidth(190)
        self.stack = QStackedWidget()
        self.pages: list[Page] = []
        for cls in PAGES:
            page = cls(self)
            self.pages.append(page)
            self.nav.addItem(cls.title)
            self.stack.addWidget(page)
        self.nav.currentRowChanged.connect(self.switch)
        lay.addWidget(self.nav)
        lay.addWidget(self.stack, 1)
        self.setCentralWidget(central)
        self.progress = QProgressBar()
        self.progress.setMaximumWidth(320)
        self.progress.setVisible(False)
        self.status_label = QLabel()
        self.statusBar().addWidget(self.status_label, 1)
        self.statusBar().addPermanentWidget(self.progress)
        self.apply_permissions()
        self.nav.setCurrentRow(0)

    def apply_permissions(self) -> None:
        s = self.project.session
        for page in self.pages:
            for b in page.findChildren(QPushButton):
                perm = b.property("perm")
                if perm:
                    b.setEnabled(bool(s and s.can(perm)))
        self.status_label.setText(f"Пользователь: {s.user} ({s.role})" if s else "")

    def switch(self, row: int) -> None:
        self.stack.setCurrentIndex(row)
        self.refresh_page(self.pages[row])

    def refresh_page(self, page: Page) -> None:
        try:
            page.refresh()
        except RuntimeError as exc:   # например, нет зафиксированной модели
            self.status_label.setText(str(exc))
        except AccessDenied as exc:
            error(self, str(exc))

    def refresh_all(self) -> None:
        self.refresh_page(self.pages[self.stack.currentIndex()])

    def run_task(self, title: str, fn: Callable[[Callable], Any], on_done: Callable[[Any], Any] | None = None) -> None:
        if any(t.isRunning() for t in self.tasks):
            error(self, "Дождитесь завершения текущей операции")
            return
        task = Task(fn, self)
        self.tasks.append(task)
        self.progress.setVisible(True)
        self.progress.setRange(0, 0)
        self.status_label.setText(f"{title}…")

        def on_progress(msg: str, n: int, total: int) -> None:
            if total:
                self.progress.setRange(0, total)
                self.progress.setValue(n)
            self.status_label.setText(f"{msg}: {n}" + (f" из {total}" if total else ""))

        def finish() -> None:
            self.progress.setVisible(False)
            self.status_label.setText(f"{title}: выполнено")
            if task in self.tasks:
                self.tasks.remove(task)

        def done(res: Any) -> None:
            finish()
            if on_done:
                try:
                    on_done(res)
                except Exception as exc:
                    error(self, str(exc))

        def failed(msg: str) -> None:
            finish()
            self.status_label.setText(f"{title}: ошибка")
            error(self, msg)
        task.progress.connect(on_progress)
        task.done.connect(done)
        task.failed.connect(failed)
        task.start()

    def closeEvent(self, event) -> None:  # noqa: N802
        if any(t.isRunning() for t in self.tasks):
            if QMessageBox.question(self, "Выход", "Выполняется операция. Завершить работу?") != \
                    QMessageBox.StandardButton.Yes:
                event.ignore()
                return
            for t in self.tasks:
                t.wait(3000)
        self.project.close()
        event.accept()


def choose_project(settings: QSettings) -> str | None:
    last = settings.value("last_project", "")
    box = QMessageBox()
    box.setWindowTitle(APP_NAME)
    box.setText("Выберите файл проекта СЗИ")
    b_open = box.addButton("Открыть…", QMessageBox.ButtonRole.AcceptRole)
    b_new = box.addButton("Создать…", QMessageBox.ButtonRole.AcceptRole)
    b_last = box.addButton(f"Последний: {os.path.basename(last)}", QMessageBox.ButtonRole.AcceptRole) \
        if last and os.path.exists(last) else None
    box.addButton("Выход", QMessageBox.ButtonRole.RejectRole)
    box.exec()
    clicked = box.clickedButton()
    if clicked is b_last and b_last is not None:
        return str(last)
    if clicked is b_open:
        f, _ = QFileDialog.getOpenFileName(None, "Проект", "", "Проект AppRuleGen (*.db)")
        return f or None
    if clicked is b_new:
        f, _ = QFileDialog.getSaveFileName(None, "Новый проект", "project.db", "Проект AppRuleGen (*.db)")
        return f or None
    return None


def main() -> int:
    app = QApplication(sys.argv)
    app.setApplicationName(APP_NAME)
    app.setOrganizationName("AppRuleGen")
    settings = QSettings()
    path = sys.argv[1] if len(sys.argv) > 1 and sys.argv[1].endswith(".db") else choose_project(settings)
    if not path:
        return 0
    try:
        project = Project(path)
    except Exception as exc:
        QMessageBox.critical(None, APP_NAME, f"Не удалось открыть проект: {exc}")
        return 1
    dlg = LoginDialog(project, project.needs_setup())
    if not dlg.exec():
        project.db.close()
        return 0
    settings.setValue("last_project", os.path.abspath(path))
    w = MainWindow(project)
    w.show()
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
