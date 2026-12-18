"""Вспомогательные элементы графического интерфейса: фоновые задачи, таблицы, график S_t."""
from __future__ import annotations

from typing import Any, Callable

from PySide6.QtCore import QPointF, QRectF, Qt, QThread, Signal
from PySide6.QtGui import QColor, QFont, QPainter, QPen, QPolygonF
from PySide6.QtWidgets import (QAbstractItemView, QHeaderView, QMessageBox, QTableWidget, QTableWidgetItem,
                               QWidget)


class Task(QThread):
    """Длительная операция в отдельном потоке (интерфейс не блокируется)."""
    progress = Signal(str, int, int)
    done = Signal(object)
    failed = Signal(str)

    def __init__(self, fn: Callable[[Callable[[str, int, int], None]], Any], parent=None):
        super().__init__(parent)
        self.fn = fn

    def _progress(self, msg: str, n: int, total: int) -> None:
        self.progress.emit(msg, int(n), int(total))

    def run(self) -> None:  # noqa: D401
        try:
            res = self.fn(self._progress)
        except Exception as exc:  # ошибка передаётся в основной поток
            self.failed.emit(f"{type(exc).__name__}: {exc}")
            return
        self.done.emit(res)


def make_table(headers: list[str], stretch_col: int | None = None, checkable: bool = False) -> QTableWidget:
    t = QTableWidget(0, len(headers))
    t.setHorizontalHeaderLabels(headers)
    t.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
    t.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection if not checkable
                       else QAbstractItemView.SelectionMode.ExtendedSelection)
    t.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
    t.verticalHeader().setVisible(False)
    t.setAlternatingRowColors(True)
    hh = t.horizontalHeader()
    hh.setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
    if stretch_col is not None:
        hh.setSectionResizeMode(stretch_col, QHeaderView.ResizeMode.Stretch)
    return t


def fill_table(t: QTableWidget, rows: list[list[Any]], keys: list[Any] | None = None,
               check_col: int | None = None, checked: list[bool] | None = None) -> None:
    """Заполнение таблицы; keys сохраняются в Qt.UserRole первой ячейки строки."""
    t.setSortingEnabled(False)
    t.setRowCount(len(rows))
    for i, row in enumerate(rows):
        for j, val in enumerate(row):
            if isinstance(val, float):
                text = f"{val:.4g}"
            else:
                text = "" if val is None else str(val)
            item = QTableWidgetItem(text)
            if isinstance(val, (int, float)) and not isinstance(val, bool):
                item.setData(Qt.ItemDataRole.DisplayRole, val)
                item.setTextAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            if j == 0 and keys is not None:
                item.setData(Qt.ItemDataRole.UserRole, keys[i])
            if check_col is not None and j == check_col:
                item.setFlags(item.flags() | Qt.ItemFlag.ItemIsUserCheckable)
                item.setCheckState(Qt.CheckState.Checked if (checked and checked[i]) else Qt.CheckState.Unchecked)
            t.setItem(i, j, item)
    t.setSortingEnabled(True)


def selected_key(t: QTableWidget) -> Any:
    rows = t.selectionModel().selectedRows()
    if not rows:
        return None
    item = t.item(rows[0].row(), 0)
    return item.data(Qt.ItemDataRole.UserRole) if item else None


def error(parent: QWidget, text: str) -> None:
    QMessageBox.critical(parent, "Ошибка", text)


def info(parent: QWidget, text: str) -> None:
    QMessageBox.information(parent, "AppRuleGen", text)


class NoveltyChart(QWidget):
    """График показателя новизны S_t по окнам наблюдения с пороговым значением ε."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.points: list[tuple[float, float]] = []
        self.eps = 0.05
        self.stable_at: float | None = None
        self.setMinimumHeight(220)

    def set_data(self, points: list[tuple[float, float]], eps: float, stable_at: float | None = None) -> None:
        self.points, self.eps, self.stable_at = points, eps, stable_at
        self.update()

    def paintEvent(self, _event) -> None:  # noqa: N802
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        p.fillRect(self.rect(), QColor("white"))
        left, right, top, bottom = 48, 16, 16, 30
        w = self.width() - left - right
        h = self.height() - top - bottom
        p.setPen(QPen(QColor("#000000"), 1))
        p.drawLine(left, top, left, top + h)
        p.drawLine(left, top + h, left + w, top + h)
        font = QFont(self.font())
        font.setPointSize(8)
        p.setFont(font)
        if not self.points:
            p.drawText(QRectF(left, top, w, h), Qt.AlignmentFlag.AlignCenter, "Модель не построена")
            p.end()
            return
        x0 = self.points[0][0]
        x1 = max(self.points[-1][0], x0 + 1)
        ymax = max(max(s for _, s in self.points), self.eps * 2, 0.01)

        def X(x: float) -> float:
            return left + (x - x0) / (x1 - x0) * w

        def Y(y: float) -> float:
            return top + h - y / ymax * h
        for i in range(5):
            yv = ymax * i / 4
            p.setPen(QPen(QColor("#dddddd"), 1))
            p.drawLine(QPointF(left, Y(yv)), QPointF(left + w, Y(yv)))
            p.setPen(QPen(QColor("#000000"), 1))
            p.drawText(QRectF(2, Y(yv) - 8, left - 6, 16), Qt.AlignmentFlag.AlignRight, f"{yv:.2f}")
        days = (x1 - x0) / 86400.0
        for i in range(6):
            xv = x0 + (x1 - x0) * i / 5
            p.drawText(QRectF(X(xv) - 30, top + h + 4, 60, 16), Qt.AlignmentFlag.AlignCenter, f"{days * i / 5:.1f} сут")
        p.setPen(QPen(QColor("#a00000"), 1, Qt.PenStyle.DashLine))
        p.drawLine(QPointF(left, Y(self.eps)), QPointF(left + w, Y(self.eps)))
        p.drawText(QPointF(left + w - 60, Y(self.eps) - 4), f"ε = {self.eps}")
        if self.stable_at:
            p.setPen(QPen(QColor("#008000"), 1, Qt.PenStyle.DotLine))
            p.drawLine(QPointF(X(self.stable_at), top), QPointF(X(self.stable_at), top + h))
        p.setPen(QPen(QColor("#1f4e9c"), 1.5))
        p.drawPolyline(QPolygonF([QPointF(X(x), Y(y)) for x, y in self.points]))
        p.end()
