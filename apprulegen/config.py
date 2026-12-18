"""Параметры СЗИ по умолчанию (значения соответствуют ТЗ, п. 4.3.1, 4.4.2)."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
import json


@dataclass
class Settings:
    # --- модель легитимного поведения ---
    window_seconds: int = 3600          # длительность окна Δt
    novelty_eps: float = 0.05           # порог показателя новизны ε
    novelty_k: int = 24                 # число окон подряд для стабилизации k
    min_observation_days: float = 5.0   # минимальный период наблюдения, сут
    laplace_alpha: float = 1.0          # параметр сглаживания α
    hour_min_prob: float = 0.02         # p_min для типичного часа активности
    train_fraction: float = 0.8         # доля обучающей выборки E_об в периоде наблюдения

    # --- минимизация ложных срабатываний ---
    w_max: float = 0.01                 # допустимая широта фильтра W_max
    max_filters_per_rule: int = 8
    max_candidate_fields: int = 3

    # --- правила аномального поведения ---
    anomaly_threshold: float = 12.0     # порог θ оценки A(e)
    min_context_events: int = 20        # минимум событий контекста для генерации правила
    weights: dict = field(default_factory=lambda: {
        "child_image": 3.0, "module": 1.5, "net_dst": 1.5, "dns": 1.0,
        "logon": 2.5, "hour": 1.0, "admin_tool": 3.0, "proc_image": 0.5,
        "service": 3.0, "sched_task": 3.0, "sys_parent_child": 3.0,
        "autorun": 3.0, "proc_access": 3.0, "file_create": 0.5, "reg": 1.0,
        "explicit_cred": 2.0, "priv": 1.0, "account_change": 3.0,
    })

    # --- безопасность ---
    max_login_attempts: int = 5
    min_password_length: int = 8
    raw_event_retention_days: int = 90
    pseudonymize_raw_users: bool = True

    def to_json(self) -> str:
        return json.dumps(asdict(self), ensure_ascii=False, indent=1)

    @classmethod
    def from_json(cls, text: str) -> "Settings":
        data = json.loads(text)
        s = cls()
        for k, v in data.items():
            if hasattr(s, k):
                setattr(s, k, v)
        return s


# Системные утилиты, требующие дополнительного контекста в фильтрах (ограничение G1)
LOLBINS = {
    "powershell.exe", "pwsh.exe", "cmd.exe", "rundll32.exe", "regsvr32.exe", "mshta.exe",
    "certutil.exe", "wscript.exe", "cscript.exe", "bitsadmin.exe", "msiexec.exe",
    "wmic.exe", "schtasks.exe", "sc.exe", "reg.exe", "net.exe", "net1.exe", "psexec.exe",
    "psexesvc.exe", "installutil.exe", "msbuild.exe", "regasm.exe", "regsvcs.exe",
    "cmstp.exe", "forfiles.exe", "curl.exe", "bash.exe", "wsl.exe", "vssadmin.exe",
}

# Административные инструменты (шаблон 6)
ADMIN_TOOLS = {
    "powershell.exe", "pwsh.exe", "mmc.exe", "psexec.exe", "psexec64.exe", "mstsc.exe",
    "wmic.exe", "winrs.exe", "regedit.exe", "sc.exe", "schtasks.exe", "net.exe",
    "netsh.exe", "dsquery.exe", "nltest.exe", "whoami.exe",
}

# Системные учётные записи (не псевдонимизируются, относятся к ОС)
SYSTEM_ACCOUNTS = {
    "system", "nt authority\\system", "local service", "nt authority\\local service",
    "network service", "nt authority\\network service", "local system", "anonymous logon",
    "nt authority\\anonymous logon", "dwm-1", "umfd-0", "umfd-1",
}

# Системные процессы-родители для шаблона 8
SYSTEM_PARENTS = {"services.exe", "svchost.exe", "wmiprvse.exe", "lsass.exe", "winlogon.exe", "smss.exe"}

# Каталоги, доступные пользователю на запись (ограничение G3)
USER_WRITABLE_MARKERS = ["\\appdata\\", "\\temp\\", "\\downloads\\", "\\users\\public\\", "%temp%", "%appdata%",
                         "%localappdata%", "%userprofile%", "\\windows\\temp\\", "\\programdata\\"]
