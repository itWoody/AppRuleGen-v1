"""Проверка готовности источников событий (функция Ф2, ТЗ п. 4.1.5) и инвентаризация ПО."""
from __future__ import annotations

import csv
import io
import subprocess
from dataclasses import dataclass

from ..util import IS_WINDOWS
from .parse import CHANNEL_PATHS

# GUID подкатегорий расширенной политики аудита (не зависят от языка ОС)
AUDIT_SUBCATEGORIES = {
    "{0CCE9215-69AE-11D9-BED3-505054503030}": "Вход в систему (4624, 4625, 4648)",
    "{0CCE921B-69AE-11D9-BED3-505054503030}": "Специальный вход (4672)",
    "{0CCE922B-69AE-11D9-BED3-505054503030}": "Создание процесса (4688)",
    "{0CCE9227-69AE-11D9-BED3-505054503030}": "Другие события доступа к объектам (4698)",
    "{0CCE9235-69AE-11D9-BED3-505054503030}": "Управление учётными записями (4720)",
    "{0CCE9237-69AE-11D9-BED3-505054503030}": "Управление группами безопасности (4732)",
}
SYSMON_REQUIRED_IDS = {1: "создание процесса", 3: "сетевое соединение", 7: "загрузка образа",
                       10: "доступ к процессу", 11: "создание файла", 13: "изменение реестра", 22: "DNS-запрос"}


@dataclass
class Check:
    name: str
    ok: bool
    details: str
    hint: str = ""


def _run(cmd: list[str]) -> str:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=30,
                              creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)).stdout
    except Exception as exc:  # pragma: no cover - зависит от ОС
        return f"ERROR: {exc}"


def check_sysmon_service() -> Check:
    for svc in ("Sysmon64", "Sysmon"):
        out = _run(["sc", "query", svc])
        if "RUNNING" in out.upper():
            return Check("Служба Sysmon", True, f"служба {svc} запущена")
    return Check("Служба Sysmon", False, "служба Sysmon не найдена или остановлена",
                 "Установите Sysmon с конфигурацией data/sysmon_config.xml: sysmon64 -accepteula -i sysmon_config.xml")


def check_channel(channel: str) -> tuple[Check, set[int]]:
    import win32evtlog  # type: ignore
    seen: set[int] = set()
    try:
        h = win32evtlog.EvtQuery(CHANNEL_PATHS[channel],
                                 win32evtlog.EvtQueryChannelPath | win32evtlog.EvtQueryReverseDirection, "*")
        from .parse import parse_event_xml
        total = 0
        while total < 5000:
            evs = win32evtlog.EvtNext(h, 500)
            if not evs:
                break
            for e in evs:
                ev = parse_event_xml(win32evtlog.EvtRender(e, win32evtlog.EvtRenderEventXml))
                if ev:
                    seen.add(ev["event_id"])
            total += len(evs)
        return Check(f"Журнал {CHANNEL_PATHS[channel]}", True, f"доступен для чтения, типов событий: {len(seen)}"), seen
    except Exception as exc:
        return Check(f"Журнал {CHANNEL_PATHS[channel]}", False, f"нет доступа: {exc}",
                     "Запустите СЗИ от имени учётной записи с правом чтения журналов (группа Event Log Readers)"), seen


def check_audit_policy() -> list[Check]:
    out = _run(["auditpol", "/get", "/category:*", "/r"])
    checks = []
    rows = {}
    try:
        for row in csv.reader(io.StringIO(out)):
            if len(row) >= 5 and row[3].startswith("{"):
                rows[row[3].upper()] = row[4]
    except Exception:  # pragma: no cover
        pass
    for guid, name in AUDIT_SUBCATEGORIES.items():
        val = rows.get(guid)
        if val is None:
            checks.append(Check(f"Аудит: {name}", False, "не удалось определить (нужны права администратора)",
                                "Выполните СЗИ от имени администратора или проверьте auditpol вручную"))
            continue
        disabled = any(w in val.lower() for w in ("no auditing", "нет аудита", "без аудита"))
        checks.append(Check(f"Аудит: {name}", not disabled, val,
                            "" if not disabled else f"auditpol /set /subcategory:\"{guid}\" /success:enable /failure:enable"))
    return checks


def run_readiness() -> list[Check]:
    if not IS_WINDOWS:
        return [Check("Платформа", False, "не Windows: сбор в реальном времени недоступен",
                      "Доступен импорт файлов EVTX/JSONL, экспортированных с узлов")]
    checks = [check_sysmon_service()]
    sysmon_check, ids = check_channel("sysmon")
    checks.append(sysmon_check)
    if sysmon_check.ok:
        missing = [f"{i} ({d})" for i, d in SYSMON_REQUIRED_IDS.items() if i not in ids]
        checks.append(Check("Конфигурация Sysmon", not missing,
                            "все необходимые типы событий присутствуют" if not missing
                            else "нет событий: " + ", ".join(missing),
                            "" if not missing else "Примените конфигурацию data/sysmon_config.xml: sysmon64 -c sysmon_config.xml"))
    for ch in ("security", "system"):
        checks.append(check_channel(ch)[0])
    checks.extend(check_audit_policy())
    return checks


def inventory_windows() -> list[dict]:
    """Инвентаризация установленного ПО по разделам реестра Uninstall."""
    if not IS_WINDOWS:
        return []
    import winreg  # type: ignore
    roots = [
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
        (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
    ]
    apps: dict[str, dict] = {}
    for hive, path in roots:
        try:
            key = winreg.OpenKey(hive, path)
        except OSError:
            continue
        for i in range(winreg.QueryInfoKey(key)[0]):
            try:
                sub = winreg.OpenKey(key, winreg.EnumKey(key, i))
            except OSError:
                continue

            def val(name: str) -> str:
                try:
                    return str(winreg.QueryValueEx(sub, name)[0])
                except OSError:
                    return ""
            name = val("DisplayName")
            loc = val("InstallLocation").strip().strip('"').rstrip("\\")
            if name and loc and name not in apps:
                apps[name] = {"name": name, "install_dir": loc, "version": val("DisplayVersion"),
                              "publisher": val("Publisher"), "source": "registry"}
    return sorted(apps.values(), key=lambda a: a["name"].lower())
