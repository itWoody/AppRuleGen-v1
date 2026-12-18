"""Модульные тесты СЗИ AppRuleGen (запуск: python -m unittest discover -s tests)."""
from __future__ import annotations

import os
import re
import shutil
import tempfile
import unittest

from apprulegen.config import Settings
from apprulegen.fpmin import Cond, CondMatcher, check_guards, generalize, rule_forbidden
from apprulegen.normalize import (Normalizer, cmd_template, ip_class, norm_path, path_to_sigma, sigma_escape,
                                  sigma_literal, sigma_unescape)
from apprulegen.security import (AccessDenied, AuthError, Pseudonymizer, Session, audit, create_user, login,
                                 object_hash, require, verify_audit, verify_object)
from apprulegen.sigma_engine import Engine, load_text, wildcard_to_regex
from apprulegen.storage import Storage

PROC_RULE = r"""
title: Test encoded PowerShell
id: 11111111-1111-1111-1111-111111111111
level: high
logsource:
    category: process_creation
    product: windows
detection:
    sel_img:
        Image|endswith: '\powershell.exe'
    sel_cli:
        CommandLine|contains|windash: ' -enc '
    condition: all of sel_*
"""

FILTER = r"""
title: Filter agent
logsource:
    category: process_creation
    product: windows
filter:
    rules:
        - 11111111-1111-1111-1111-111111111111
    selection:
        ParentImage: 'C:\Program Files\Agent\agent.exe'
    condition: not selection
"""


def proc_event(image: str, cmd: str, parent: str = "C:\\Windows\\explorer.exe", user: str = "CORP\\ivanov",
               ts: float = 1_789_000_000.0) -> dict:
    return {"id": 1, "ts": ts, "host": "ws-01", "channel": "sysmon", "event_id": 1,
            "fields": {"Image": image, "CommandLine": cmd, "ParentImage": parent, "User": user, "EventID": 1},
            "norm": {}, "subjects": []}


class TestNormalize(unittest.TestCase):
    def test_norm_path(self):
        self.assertEqual(norm_path(r"C:\Users\ivanov\AppData\Roaming\App\x.exe"), r"%appdata%\app\x.exe")
        self.assertEqual(norm_path(r"C:\Program Files\App 2.5.1\app.exe"), r"%programfiles%\app *\app.exe")
        self.assertIn("{guid}", norm_path(r"C:\Windows\Temp\{12345678-1234-1234-1234-123456789ABC}\a.exe"))

    def test_path_to_sigma_escapes_wildcard(self):
        s = path_to_sigma(r"%userprofile%\downloads\a.exe")
        self.assertEqual(s, "C:\\Users\\\\*\\downloads\\a.exe")
        self.assertTrue(re.fullmatch(wildcard_to_regex(s), r"C:\Users\petrov\downloads\a.exe", re.I))

    def test_literal_roundtrip(self):
        for t in [r"net use z: \\fs-01\share", "a*b?c", r"\\srv\x*"]:
            lit = sigma_literal(t)
            self.assertEqual(sigma_unescape(lit), t)
            self.assertTrue(re.fullmatch(wildcard_to_regex(lit), t, re.S))
        self.assertEqual(sigma_escape(r"C:\Users\*"), "C:\\Users\\\\*")

    def test_cmd_template(self):
        t = cmd_template('powershell.exe -NoProfile -EncodedCommand ' + "A" * 60)
        self.assertEqual(t, "powershell.exe -noprofile -encodedcommand <b64>")

    def test_ip_class(self):
        self.assertEqual(ip_class("10.10.1.5"), "lan:10.10.1.0/24")
        self.assertEqual(ip_class("8.8.8.8"), "ext:8.8.8.0/24")
        self.assertEqual(ip_class("-"), "local")

    def test_normalizer_items_and_masking(self):
        n = Normalizer(Settings(), None, [{"name": "Notepad++", "install_dir": r"C:\Program Files\Notepad++"}])
        ev = proc_event(r"C:\Windows\System32\cmd.exe", "cmd.exe /c build", r"C:\Program Files\Notepad++\notepad++.exe")
        ev["fields"]["ProcessGuid"] = "{A}"
        fields, norm, subjects = n.process(ev)
        self.assertIn(["app", "Notepad++", "child_image", "cmd.exe"], norm["items"])
        self.assertTrue(fields["User"].startswith("U-"))       # имя пользователя заменено псевдонимом
        self.assertTrue(any(s[0] == "user" for s in subjects))


class TestSigmaEngine(unittest.TestCase):
    def test_rule_and_filter(self):
        docs, errs = load_text(PROC_RULE + "\n---\n" + FILTER)
        self.assertFalse(errs)
        rules = [d for d in docs if d.kind == "rule"]
        filters = [d for d in docs if d.kind == "filter"]
        eng = Engine(rules, filters)
        bad = proc_event(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", "powershell.exe /enc AAAA")
        ok = proc_event(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", "powershell.exe -enc AAAA",
                        r"C:\Program Files\Agent\agent.exe")
        self.assertEqual(len(eng.match(bad)), 1)                 # windash: /enc == -enc
        self.assertEqual(len(eng.match(ok)), 0)                  # подавлено фильтром
        self.assertEqual(len(eng.match(ok, with_filters=False)), 1)

    def test_condition_syntax(self):
        text = """
title: t
logsource: {product: windows, service: security}
detection:
    a: {EventID: 4624}
    b: {LogonType: [3, 10]}
    c: {IpAddress|cidr: 10.0.0.0/8}
    condition: a and (b and not c)
"""
        docs, errs = load_text(text)
        self.assertFalse(errs)
        r = docs[0]
        ev = {"ts": 0, "channel": "security", "event_id": 4624,
              "fields": {"EventID": 4624, "LogonType": "3", "IpAddress": "185.1.1.1"}}
        self.assertTrue(r.matcher(ev))
        ev["fields"]["IpAddress"] = "10.1.2.3"
        self.assertFalse(r.matcher(ev))

    def test_invalid_rule_rejected(self):
        _docs, errs = load_text("title: x\nlogsource: {category: process_creation}\ndetection: {condition: sel}\n")
        self.assertTrue(errs)


class TestFpGuards(unittest.TestCase):
    def setUp(self):
        docs, _ = load_text(PROC_RULE)
        self.rule = docs[0]

    def test_generalize_user_dropped(self):
        self.assertIsNone(generalize("User", "CORP\\ivanov"))
        self.assertIsNotNone(generalize("User", "NT AUTHORITY\\SYSTEM"))

    def test_generalize_cmd(self):
        c = generalize("CommandLine", r'cmd.exe /c "C:\Users\petrov\build.py" 123456')
        self.assertEqual(c.op, "wild")
        m = CondMatcher((c,))
        self.assertTrue(m.match_fields({"CommandLine": r'cmd.exe /c "C:\Users\ivanov\build.py" 987654'}))

    def test_guards(self):
        lol = (Cond("Image", "eq", r"c:\windows\system32\windowspowershell\v1.0\powershell.exe"),)
        self.assertTrue(check_guards(lol, self.rule).startswith("G1"))
        user_only = (Cond("User", "eq", "nt authority\\system"),)
        self.assertTrue(check_guards(user_only, self.rule).startswith("G"))
        wild_user_dir = (Cond("Image", "wild", "c:\\users\\\\*\\appdata\\x.exe"),
                         Cond("CommandLine", "eq", "x.exe"))
        self.assertTrue(check_guards(wild_user_dir, self.rule).startswith("G3"))
        good = (Cond("ParentImage", "eq", r"c:\program files\agent\agent.exe"),
                Cond("Image", "eq", r"c:\windows\system32\windowspowershell\v1.0\powershell.exe"))
        self.assertIsNone(check_guards(good, self.rule))
        crit, _ = load_text(PROC_RULE.replace("level: high", "level: critical"))
        self.assertTrue(rule_forbidden(crit[0]).startswith("G4"))


class TestSecurity(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.db = Storage(os.path.join(self.dir, "t.db"))

    def tearDown(self):
        self.db.close()
        shutil.rmtree(self.dir, ignore_errors=True)

    def test_login_lockout(self):
        create_user(self.db, "admin", "Secret-123", "admin")
        self.assertEqual(login(self.db, "admin", "Secret-123").role, "admin")
        for _ in range(5):
            with self.assertRaises(AuthError):
                login(self.db, "admin", "wrong")
        with self.assertRaises(AuthError):
            login(self.db, "admin", "Secret-123")        # заблокирована

    def test_short_password(self):
        with self.assertRaises(ValueError):
            create_user(self.db, "u", "123", "analyst")

    def test_roles(self):
        require(Session("a", "admin"), "export")
        with self.assertRaises(AccessDenied):
            require(Session("b", "analyst"), "export")

    def test_audit_chain(self):
        for i in range(5):
            audit(self.db, "admin", "act", str(i))
        self.assertEqual(verify_audit(self.db), (True, None))
        self.db.execute("UPDATE audit SET details='подмена' WHERE id=3")
        ok, bad = verify_audit(self.db)
        self.assertFalse(ok)
        self.assertEqual(bad, 3)

    def test_pseudonym_stable(self):
        p = Pseudonymizer(self.db)
        a = p.pseudonym("S-1-5-21-1-2-3-1001", "CORP\\ivanov")
        self.assertEqual(a, p.pseudonym("S-1-5-21-1-2-3-1001", "CORP\\ivanov"))
        self.assertNotEqual(a, p.pseudonym("S-1-5-21-1-2-3-1002", "CORP\\petrov"))
        self.assertRegex(a, r"^U-[0-9a-f]{12}$")
        p.flush()

    def test_integrity(self):
        h = object_hash("title: x")
        self.assertTrue(verify_object("title: x", h))
        self.assertFalse(verify_object("title: y", h))


class TestEvtx(unittest.TestCase):
    def test_read_vendor_sample(self):
        try:
            import Evtx  # noqa: F401
        except ImportError:
            self.skipTest("python-evtx не установлен")
        from apprulegen.collect.readers import read_evtx
        path = os.environ.get("APPRULEGEN_TEST_EVTX", "")
        if not path or not os.path.exists(path):
            self.skipTest("укажите файл EVTX в переменной APPRULEGEN_TEST_EVTX")
        n = 0
        for ev in read_evtx(path):
            self.assertIn("event_id", ev)
            n += 1
            if n > 200:
                break
        self.assertGreater(n, 0)


if __name__ == "__main__":
    unittest.main()
