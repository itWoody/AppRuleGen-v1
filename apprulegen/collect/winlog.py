"""Сбор событий в реальном времени из журналов Windows (Windows Event Log API, pywin32).

Используется подписка EvtSubscribe (pull-модель с сигнальным объектом); при запуске
выполняется догрузка пропущенных событий по сохранённой закладке EventRecordID
(ТЗ п. 4.4.3 – продолжение сбора с последней обработанной записи)."""
from __future__ import annotations

import threading
from typing import Callable

from ..util import IS_WINDOWS
from .parse import CHANNEL_PATHS, parse_event_xml


class LiveCollector:
    def __init__(self, channels: list[str], on_events: Callable[[list[dict]], None],
                 bookmarks: dict[str, int] | None = None, batch: int = 200):
        if not IS_WINDOWS:
            raise RuntimeError("Сбор в реальном времени доступен только в ОС Windows. "
                               "Используйте импорт файлов EVTX/JSONL.")
        self.channels = channels
        self.on_events = on_events
        self.bookmarks = dict(bookmarks or {})
        self.batch = batch
        self._stop = threading.Event()
        self._lock = threading.Lock()   # обработка пакетов разных журналов выполняется последовательно
        self._threads: list[threading.Thread] = []

    # ---------------------------------------------------------------- управление
    def start(self) -> None:
        for ch in self.channels:
            t = threading.Thread(target=self._run_channel, args=(ch,), daemon=True)
            t.start()
            self._threads.append(t)

    def stop(self) -> None:
        self._stop.set()
        for t in self._threads:
            t.join(timeout=5)

    @property
    def running(self) -> bool:
        return any(t.is_alive() for t in self._threads)

    # ---------------------------------------------------------------- реализация
    def _render(self, handles) -> list[dict]:
        import win32evtlog  # type: ignore
        out = []
        for h in handles:
            try:
                xml_text = win32evtlog.EvtRender(h, win32evtlog.EvtRenderEventXml)
            except Exception:
                continue
            ev = parse_event_xml(xml_text)
            if ev:
                out.append(ev)
        return out

    def _catch_up(self, channel: str) -> None:
        """Догрузка событий, записанных после последней обработанной записи."""
        import win32evtlog  # type: ignore
        last = self.bookmarks.get(channel, 0)
        query = f"*[System[EventRecordID>{last}]]" if last else "*"
        try:
            handle = win32evtlog.EvtQuery(CHANNEL_PATHS[channel],
                                          win32evtlog.EvtQueryChannelPath | win32evtlog.EvtQueryForwardDirection,
                                          query)
        except Exception:
            return
        while not self._stop.is_set():
            try:
                events = win32evtlog.EvtNext(handle, self.batch)
            except Exception:
                break
            if not events:
                break
            parsed = self._render(events)
            self._emit(channel, parsed)

    def _emit(self, channel: str, parsed: list[dict]) -> None:
        with self._lock:
            last = self.bookmarks.get(channel, 0)
            parsed = [e for e in parsed if e["record_id"] > last]   # исключение повторов после догрузки
            if not parsed:
                return
            self.bookmarks[channel] = max(e["record_id"] for e in parsed)
            self.on_events(parsed)

    def _run_channel(self, channel: str) -> None:
        import win32event  # type: ignore
        import win32evtlog  # type: ignore
        # подписка оформляется до догрузки, чтобы не потерять события между ними; повторы отбрасываются в _emit
        signal = win32event.CreateEvent(None, 0, 0, None)
        sub = win32evtlog.EvtSubscribe(CHANNEL_PATHS[channel], win32evtlog.EvtSubscribeToFutureEvents,
                                       SignalEvent=signal, Query="*")
        self._catch_up(channel)
        win32event.SetEvent(signal)
        while not self._stop.is_set():
            rc = win32event.WaitForSingleObject(signal, 1000)
            if rc != win32event.WAIT_OBJECT_0:
                continue
            while not self._stop.is_set():
                try:
                    events = win32evtlog.EvtNext(sub, self.batch, 0)
                except Exception:
                    break
                if not events:
                    break
                self._emit(channel, self._render(events))
