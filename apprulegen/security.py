"""Подсистема безопасности СЗИ (ТЗ п. 4.4.8): идентификация и аутентификация,
разграничение доступа по ролям, журнал аудита с цепочкой хешей, контроль
целостности, псевдонимизация учётных записей (HMAC-SHA256), защита ключа (DPAPI)."""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets
from dataclasses import dataclass

from .storage import Storage
from .util import IS_WINDOWS, now_ts, sha256_text

ROLE_ADMIN = "admin"      # администратор СЗИ
ROLE_ANALYST = "analyst"  # аналитик

# Права ролей
PERMISSIONS = {
    ROLE_ADMIN: {"view", "collect", "build_model", "freeze_model", "eval_rules", "gen_filters", "gen_rules",
                 "approve", "validate", "export", "labels", "users", "settings", "identities", "report"},
    ROLE_ANALYST: {"view", "labels", "validate", "report"},
}


class AccessDenied(Exception):
    pass


class AuthError(Exception):
    pass


@dataclass
class Session:
    user: str
    role: str

    def can(self, action: str) -> bool:
        return action in PERMISSIONS.get(self.role, set())


# ------------------------------------------------------------------ пароли
def _hash_password(password: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 200_000)


def create_user(db: Storage, name: str, password: str, role: str, actor: str = "system") -> None:
    s = db.settings()
    if role not in PERMISSIONS:
        raise ValueError(f"Неизвестная роль: {role}")
    if len(password) < s.min_password_length:
        raise ValueError(f"Длина пароля должна быть не менее {s.min_password_length} символов")
    salt = secrets.token_bytes(16)
    db.execute("INSERT OR REPLACE INTO users(name, salt, pwd_hash, role, failed, locked, created_at) "
               "VALUES(?,?,?,?,0,0,?)", (name, salt, _hash_password(password, salt), role, now_ts()))
    audit(db, actor, "user_create", f"{name} ({role})")


def has_users(db: Storage) -> bool:
    return db.query_one("SELECT 1 FROM users LIMIT 1") is not None


def login(db: Storage, name: str, password: str) -> Session:
    s = db.settings()
    row = db.query_one("SELECT * FROM users WHERE name=?", (name,))
    if row is None:
        audit(db, name, "login_fail", "неизвестный пользователь")
        raise AuthError("Неверное имя пользователя или пароль")
    if row["locked"]:
        audit(db, name, "login_fail", "учётная запись заблокирована")
        raise AuthError("Учётная запись заблокирована. Обратитесь к администратору СЗИ")
    if not hmac.compare_digest(_hash_password(password, row["salt"]), row["pwd_hash"]):
        failed = int(row["failed"]) + 1
        locked = 1 if failed >= s.max_login_attempts else 0
        db.execute("UPDATE users SET failed=?, locked=? WHERE name=?", (failed, locked, name))
        audit(db, name, "login_fail", f"неудачная попытка {failed}" + ("; блокировка" if locked else ""))
        raise AuthError("Неверное имя пользователя или пароль")
    db.execute("UPDATE users SET failed=0 WHERE name=?", (name,))
    audit(db, name, "login", row["role"])
    return Session(name, row["role"])


def unlock_user(db: Storage, actor: Session, name: str) -> None:
    require(actor, "users")
    db.execute("UPDATE users SET failed=0, locked=0 WHERE name=?", (name,))
    audit(db, actor.user, "user_unlock", name)


def require(session: Session | None, action: str) -> None:
    if session is None or not session.can(action):
        role = session.role if session else "нет сеанса"
        raise AccessDenied(f"Операция «{action}» недоступна для роли «{role}»")


# ------------------------------------------------------------------ журнал аудита
def audit(db: Storage, user: str, action: str, details: str = "") -> None:
    last = db.query_one("SELECT hash FROM audit ORDER BY id DESC LIMIT 1")
    prev = last["hash"] if last else "0" * 64
    ts = now_ts()
    h = sha256_text(f"{prev}|{ts:.6f}|{user}|{action}|{details}")
    db.execute("INSERT INTO audit(ts, user, action, details, prev_hash, hash) VALUES(?,?,?,?,?,?)",
               (ts, user, action, details, prev, h))


def verify_audit(db: Storage) -> tuple[bool, int | None]:
    """Проверка целостности цепочки журнала аудита. Возвращает (ok, id первой нарушенной записи)."""
    prev = "0" * 64
    for r in db.query("SELECT * FROM audit ORDER BY id"):
        h = sha256_text(f"{prev}|{r['ts']:.6f}|{r['user']}|{r['action']}|{r['details']}")
        if r["prev_hash"] != prev or r["hash"] != h:
            return False, int(r["id"])
        prev = r["hash"]
    return True, None


# ------------------------------------------------------------------ контроль целостности
def object_hash(text: str) -> str:
    return sha256_text(text)


def verify_object(text: str, expected: str) -> bool:
    return hmac.compare_digest(object_hash(text), expected or "")


# ------------------------------------------------------------------ защита секретов
def _protect(data: bytes) -> bytes:
    if IS_WINDOWS:
        try:
            import win32crypt  # type: ignore
            return b"DPAPI:" + win32crypt.CryptProtectData(data, "AppRuleGen", None, None, None, 0)
        except Exception:  # pragma: no cover - зависит от окружения
            pass
    return b"PLAIN:" + base64.b64encode(data)


def _unprotect(blob: bytes) -> bytes:
    if blob.startswith(b"DPAPI:"):
        import win32crypt  # type: ignore
        return win32crypt.CryptUnprotectData(blob[6:], None, None, None, 0)[1]
    if blob.startswith(b"PLAIN:"):
        return base64.b64decode(blob[6:])
    raise ValueError("Неизвестный формат защищённых данных")


def key_path(db: Storage) -> str:
    return os.path.splitext(db.path)[0] + ".key"


def load_or_create_key(db: Storage) -> bytes:
    """Секретный ключ псевдонимизации K хранится отдельно от хранилища (DPAPI на Windows)."""
    path = key_path(db)
    if os.path.exists(path):
        with open(path, "rb") as f:
            return _unprotect(f.read())
    key = secrets.token_bytes(32)
    with open(path, "wb") as f:
        f.write(_protect(key))
    try:
        os.chmod(path, 0o600)
    except OSError:  # pragma: no cover
        pass
    return key


class Pseudonymizer:
    """u = HMAC-SHA256(K, SID). Сопоставление псевдонима и имени хранится защищённым."""

    def __init__(self, db: Storage):
        self.db = db
        self.key = load_or_create_key(db)
        self._known: set[str] = {r["pseudonym"] for r in db.query("SELECT pseudonym FROM identities")}
        self._pending: list[tuple] = []

    def pseudonym(self, sid: str, account: str | None = None) -> str:
        # основа псевдонима – краткое имя учётной записи (без домена), чтобы события Sysmon (DOMAIN\\user)
        # и Security (TargetUserName + SID) одного пользователя относились к одному псевдониму
        short = (account or "").strip().split("\\")[-1].split("@")[0]
        basis = (short or sid or "").strip().upper()
        p = "U-" + hmac.new(self.key, basis.encode("utf-8"), hashlib.sha256).hexdigest()[:12]
        if p not in self._known and account:
            self._known.add(p)
            self._pending.append((p, _protect(account.encode("utf-8")), now_ts()))
        return p

    def flush(self) -> None:
        if self._pending:
            self.db.executemany("INSERT OR IGNORE INTO identities(pseudonym, protected_name, created_at) "
                                "VALUES(?,?,?)", self._pending)
            self._pending.clear()


def resolve_identity(db: Storage, session: Session, pseudonym: str) -> str | None:
    """Раскрытие псевдонима – только для администратора СЗИ, с регистрацией в журнале."""
    require(session, "identities")
    row = db.query_one("SELECT protected_name FROM identities WHERE pseudonym=?", (pseudonym,))
    if not row:
        return None
    audit(db, session.user, "identity_resolve", pseudonym)
    return _unprotect(row["protected_name"]).decode("utf-8")
