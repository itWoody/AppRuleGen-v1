"""Нормализация событий и отнесение к субъектам модели (функции Ф3, Ф4; записка п. 2.5).

Каждое событие порождает элементы модели вида (объект, контекст, признак, значение),
где объект – user | app | os, контекст – псевдоним пользователя, приложение или узел."""
from __future__ import annotations

import ipaddress
import json
import re
from datetime import datetime, timezone

from .config import ADMIN_TOOLS, SYSTEM_ACCOUNTS, SYSTEM_PARENTS, Settings
from .security import Pseudonymizer
from .util import basename, dirname, sha256_text

# ------------------------------------------------------------------ пути и значения
_ENV_PREFIXES = [
    (re.compile(r"^c:\\users\\[^\\]+\\appdata\\roaming"), "%appdata%"),
    (re.compile(r"^c:\\users\\[^\\]+\\appdata\\local\\temp"), "%temp%"),
    (re.compile(r"^c:\\users\\[^\\]+\\appdata\\local"), "%localappdata%"),
    (re.compile(r"^c:\\users\\[^\\]+"), "%userprofile%"),
    (re.compile(r"^c:\\program files \(x86\)"), "%programfiles(x86)%"),
    (re.compile(r"^c:\\program files"), "%programfiles%"),
    (re.compile(r"^c:\\programdata"), "%programdata%"),
    (re.compile(r"^c:\\windows\\temp"), "%windir%\\temp"),
    (re.compile(r"^c:\\windows"), "%windir%"),
]
_ENV_TO_SIGMA = [
    ("%appdata%", "C:\\Users\\*\\AppData\\Roaming"),
    ("%temp%", "C:\\Users\\*\\AppData\\Local\\Temp"),
    ("%localappdata%", "C:\\Users\\*\\AppData\\Local"),
    ("%userprofile%", "C:\\Users\\*"),
    ("%programfiles(x86)%", "C:\\Program Files (x86)"),
    ("%programfiles%", "C:\\Program Files"),
    ("%programdata%", "C:\\ProgramData"),
    ("%windir%", "C:\\Windows"),
]
_GUID = re.compile(r"\{?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}?")
_VERSION = re.compile(r"(?<=[\\_ -])\d+(\.\d+){1,3}(?=[\\_ -]|$)")
_HEX = re.compile(r"\b[0-9a-f]{12,}\b")
_DIGITS = re.compile(r"\d{4,}")
_TMPNAME = re.compile(r"\\(tmp|~)[0-9a-z]{2,8}\.tmp$")
_SID = re.compile(r"s-1-5-21(-\d+){3,4}(_classes)?")


def norm_path(path: str) -> str:
    """Обобщение пути: переменные окружения, GUID, версии, временные имена."""
    if not path:
        return ""
    p = path.strip().strip('"').replace("/", "\\").lower()
    if p.startswith("\\??\\"):
        p = p[4:]
    if p.startswith("\\device\\harddiskvolume"):
        parts = p.split("\\")
        p = "c:\\" + "\\".join(parts[3:])
    for rx, env in _ENV_PREFIXES:
        if rx.match(p):
            p = rx.sub(env.replace("\\", "\\\\"), p, count=1)
            break
    p = _GUID.sub("{guid}", p)
    p = _VERSION.sub("*", p)
    p = _TMPNAME.sub(r"\\\1*.tmp", p)
    p = _HEX.sub("*", p)
    p = _DIGITS.sub("*", p)
    return p


def path_to_sigma(norm: str) -> str:
    """Обратное преобразование нормализованного пути в шаблон для правила Sigma."""
    out = norm
    for env, real in _ENV_TO_SIGMA:
        if out.startswith(env):
            out = real + out[len(env):]
            break
    out = out.replace("{guid}", "*")
    return sigma_escape(out)


def sigma_escape(pattern: str) -> str:
    """Экранирование шаблона Sigma, в котором символы * и ? являются подстановочными:
    обратная косая черта перед *, ? или \\ удваивается (иначе она считалась бы экранирующей)."""
    return re.sub(r"\\(?=[*?\\])", r"\\\\", pattern)


def sigma_literal(text: str) -> str:
    """Запись произвольной строки как точного значения Sigma (без подстановочных символов)."""
    out = []
    for i, ch in enumerate(text):
        nxt = text[i + 1] if i + 1 < len(text) else ""
        if ch in "*?":
            out.append("\\" + ch)
        elif ch == "\\" and nxt in ("*", "?", "\\"):
            out.append("\\\\")
        else:
            out.append(ch)
    return "".join(out)


def sigma_unescape(value: str) -> str:
    """Значение Sigma без подстановочных символов -> исходная строка."""
    return re.sub(r"\\([*?\\])", r"\1", value)


_TOKEN = re.compile(r'"[^"]*"|\S+')
_B64 = re.compile(r"^[A-Za-z0-9+/=]{40,}$")
_URL = re.compile(r"^(https?|ftp)://", re.I)


def cmd_template(cmd: str) -> str:
    """Шаблон командной строки: исполняемый файл, ключи и типы аргументов."""
    if not cmd:
        return ""
    toks = _TOKEN.findall(cmd.strip())
    if not toks:
        return ""
    out = [basename(toks[0].strip('"')).lower()]
    for t in toks[1:12]:
        raw = t.strip('"')
        if raw.startswith(("-", "/")) and len(raw) <= 30 and not raw.startswith("//"):
            out.append(raw.lower())
        elif _URL.match(raw):
            out.append("<url>")
        elif _B64.match(raw):
            out.append("<b64>")
        elif "\\" in raw or (len(raw) > 2 and raw[1] == ":"):
            out.append("<path>")
        elif raw.isdigit():
            out.append("<num>")
        elif _GUID.fullmatch(raw.lower()):
            out.append("<guid>")
        else:
            out.append("<arg>")
    return " ".join(out)


def ip_class(ip: str) -> str:
    """Класс адреса: local / loopback / lan:<подсеть> / ext:<подсеть> / multicast / unknown."""
    if ip in ("", "-", None):
        return "local"
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return "unknown"
    if addr.is_loopback:
        return "local"
    if addr.is_multicast:
        return "multicast"
    prefix = 24 if addr.version == 4 else 64
    net = ipaddress.ip_network(f"{ip}/{prefix}", strict=False)
    if addr.is_private or addr.is_link_local:
        return f"lan:{net}"
    return f"ext:{net}"


def net_class(ip: str, port: str | int | None, proto: str | None = None) -> str:
    return f"{ip_class(ip)}|{port}/{(proto or 'tcp').lower()}"


def norm_reg(key: str) -> str:
    k = (key or "").lower()
    k = _SID.sub("{sid}", k)
    k = _GUID.sub("{guid}", k)
    k = _DIGITS.sub("*", k)
    return k


def norm_domain(q: str) -> str:
    parts = [p for p in (q or "").lower().strip(".").split(".") if p]
    return ".".join(parts[-3:]) if parts else ""


def is_human_account(name: str) -> bool:
    n = (name or "").strip().lower()
    if not n or n in ("-", "n/a"):
        return False
    short = n.split("\\")[-1]
    if n in SYSTEM_ACCOUNTS or short in SYSTEM_ACCOUNTS:
        return False
    if short.endswith("$") or short.startswith(("dwm-", "umfd-")):
        return False
    return True


def hour_slot(ts: float) -> str:
    d = datetime.fromtimestamp(ts, timezone.utc)
    return f"{'we' if d.weekday() >= 5 else 'wd'}:{d.hour:02d}"


# ------------------------------------------------------------------ нормализатор
class Normalizer:
    """Состояние: дерево процессов (ProcessGuid), каталоги приложений, псевдонимизатор."""

    def __init__(self, settings: Settings, pseudonymizer: Pseudonymizer | None, apps: list[dict] | None = None):
        self.s = settings
        self.pseudo = pseudonymizer
        self.tree: dict[str, dict] = {}
        self.app_dirs = sorted(((norm_path(a["install_dir"]), a["name"]) for a in (apps or []) if a.get("install_dir")),
                               key=lambda x: -len(x[0]))

    # --- приложения
    def app_of_image(self, image: str) -> str | None:
        p = norm_path(image)
        for d, name in self.app_dirs:
            if d and p.startswith(d + "\\"):
                return name
        for prefix in ("%programfiles%\\", "%programfiles(x86)%\\", "%localappdata%\\programs\\"):
            if p.startswith(prefix):
                rest = p[len(prefix):]
                if "\\" in rest:
                    return rest.split("\\", 1)[0]
        return None

    # --- пользователи
    def user_ctx(self, account: str, sid: str = "") -> str | None:
        if not is_human_account(account):
            return None
        if self.pseudo is None:
            return "U-" + sha256_text(account.lower())[:12]
        return self.pseudo.pseudonym(sid, account)

    def _mask_user(self, fields: dict, key: str, sid_key: str | None = None) -> str | None:
        acc = fields.get(key, "")
        if not is_human_account(acc):
            return None
        ctx = self.user_ctx(acc, fields.get(sid_key, "") if sid_key else "")
        if self.s.pseudonymize_raw_users and ctx:
            fields[key] = ctx
        return ctx

    # --- основной метод
    def process(self, ev: dict) -> tuple[dict, dict, list]:
        """Возвращает (поля для хранения, нормализованные признаки, субъекты)."""
        f = dict(ev["fields"])
        ch, eid, host = ev["channel"], ev["event_id"], (ev.get("host") or "").lower()
        items: list[list[str]] = []
        subjects: list[list[str]] = []
        norm: dict = {}

        def add(obj: str, ctx: str | None, feat: str, val: str) -> None:
            if ctx and val:
                items.append([obj, ctx, feat, val])
                if [obj, ctx] not in subjects:
                    subjects.append([obj, ctx])

        if ch == "sysmon":
            image = f.get("Image", "")
            guid = (f.get("ProcessGuid") or "").lower()
            if eid == 1:
                parent = f.get("ParentImage", "")
                pguid = (f.get("ParentProcessGuid") or "").lower()
                pinfo = self.tree.get(pguid, {})
                parent_app = pinfo.get("app") or self.app_of_image(parent)
                own_app = self.app_of_image(image)
                app = own_app or parent_app
                user = f.get("User", "")
                uctx = self._mask_user(f, "User")
                self.tree[guid] = {"image": image, "app": app, "user": uctx}
                if len(self.tree) > 200_000:  # ограничение памяти
                    for k in list(self.tree)[:50_000]:
                        del self.tree[k]
                child = basename(image).lower()
                pbase = basename(parent).lower()
                if parent_app and pbase != child:
                    add("app", parent_app, "child_image", child)
                if own_app:
                    add("app", own_app, "proc_image", norm_path(image))
                if uctx:
                    add("user", uctx, "proc_image", norm_path(image))
                    add("user", uctx, "hour", hour_slot(ev["ts"]))
                    if child in ADMIN_TOOLS:
                        add("user", uctx, "admin_tool", child)
                if pbase in SYSTEM_PARENTS or not is_human_account(user):
                    add("os", host, "sys_parent_child", f"{pbase}>{child}")
                norm["cmd_template"] = cmd_template(f.get("CommandLine", ""))
                norm["cmd_hash"] = sha256_text(f.get("CommandLine", ""))[:16]
            else:
                pinfo = self.tree.get(guid, {})
                app = pinfo.get("app") or self.app_of_image(image or f.get("SourceImage", ""))
                if "User" in f:
                    self._mask_user(f, "User")
                ctx_obj, ctx = ("app", app) if app else ("os", host)
                if eid == 3:
                    add(ctx_obj, ctx, "net_dst", net_class(f.get("DestinationIp", ""), f.get("DestinationPort"),
                                                           f.get("Protocol")))
                elif eid == 7:
                    if app:
                        sig = f.get("Signature") or ("unsigned" if str(f.get("Signed", "")).lower() == "false" else "-")
                        add("app", app, "module", f"{dirname(norm_path(f.get('ImageLoaded', '')))}|{sig.lower()}")
                elif eid in (8, 10):
                    src = f.get("SourceImage", image)
                    sapp = self.app_of_image(src) or app
                    o, c = ("app", sapp) if sapp else ("os", host)
                    add(o, c, "proc_access", f"{basename(f.get('TargetImage', '')).lower()}:{f.get('GrantedAccess', '')}")
                elif eid == 11:
                    if app:
                        tf = norm_path(f.get("TargetFilename", ""))
                        ext = tf.rsplit(".", 1)[-1] if "." in basename(tf) else ""
                        add("app", app, "file_create", f"{dirname(tf)}|{ext}")
                elif eid in (12, 13, 14):
                    key = norm_reg(f.get("TargetObject", ""))
                    if "\\currentversion\\run" in key:
                        add(ctx_obj, ctx, "autorun", f"{basename(image).lower()}|{key}")
                        add("os", host, "autorun", f"{basename(image).lower()}|{key}")
                    else:
                        add(ctx_obj, ctx, "reg", key)
                elif eid == 22:
                    if app:
                        add("app", app, "dns", norm_domain(f.get("QueryName", "")))
        elif ch == "security":
            if eid in (4624, 4625):
                uctx = self._mask_user(f, "TargetUserName", "TargetUserSid")
                if uctx and eid == 4624:
                    add("user", uctx, "logon", f"{f.get('LogonType', '')}|{ip_class(f.get('IpAddress', ''))}|{host}")
                    add("user", uctx, "hour", hour_slot(ev["ts"]))
                elif uctx:
                    subjects.append(["user", uctx])
                self._mask_user(f, "SubjectUserName", "SubjectUserSid")
            elif eid == 4648:
                uctx = self._mask_user(f, "SubjectUserName", "SubjectUserSid")
                add("user", uctx, "explicit_cred", (f.get("TargetServerName") or "").lower())
                self._mask_user(f, "TargetUserName")
            elif eid == 4672:
                uctx = self._mask_user(f, "SubjectUserName", "SubjectUserSid")
                add("user", uctx, "priv", "special")
            elif eid == 4698:
                self._mask_user(f, "SubjectUserName", "SubjectUserSid")
                add("os", host, "sched_task", norm_reg(f.get("TaskName", "")))
            elif eid in (4720, 4732):
                self._mask_user(f, "SubjectUserName", "SubjectUserSid")
                tgt = f.get("TargetUserName", "")
                self._mask_user(f, "TargetUserName")
                add("os", host, "account_change", f"{eid}|{'user' if is_human_account(tgt) else tgt.lower()}")
        elif ch == "system":
            if eid == 7045:
                add("os", host, "service", f"{(f.get('ServiceName') or '').lower()}|{norm_path(f.get('ImagePath', ''))}")
        norm["items"] = items
        return f, norm, subjects


def event_row(session_id: int, ev: dict, fields: dict, norm: dict, subjects: list, split: str | None = None) -> tuple:
    return (session_id, ev["ts"], ev.get("host", ""), ev["channel"], ev["event_id"], ev.get("record_id", 0),
            json.dumps(fields, ensure_ascii=False), json.dumps(norm, ensure_ascii=False),
            json.dumps(subjects, ensure_ascii=False), ev.get("scenario"), split)
