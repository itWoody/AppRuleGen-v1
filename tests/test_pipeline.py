"""Сквозной тест на демонстрационном наборе: построение модели, фильтры, правила, проверка, экспорт.
Длительность – около минуты."""
from __future__ import annotations

import glob
import json
import os
import shutil
import tempfile
import unittest

from apprulegen.demo import generate
from apprulegen.pipeline import Project
from apprulegen.security import ROLE_ADMIN, ROLE_ANALYST, AccessDenied, create_user

RULES = os.path.join(os.path.dirname(__file__), "..", "apprulegen", "data", "base_rules")


class TestPipeline(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.mkdtemp()
        data = os.path.join(cls.dir, "data")
        generate(data, days=6, seed=7)
        p = Project(os.path.join(cls.dir, "t.db"))
        create_user(p.db, "admin", "admin-pass", ROLE_ADMIN)
        create_user(p.db, "analyst", "analyst-pass", ROLE_ANALYST)
        p.login("admin", "admin-pass")
        with open(os.path.join(data, "apps.json"), encoding="utf-8") as f:
            for a in json.load(f):
                p.add_app(a["name"], a["install_dir"])
        p.load_base_rules(RULES)
        p.import_files([os.path.join(data, "observation.jsonl")], "observation")
        p.import_files([os.path.join(data, "holdout.jsonl")], "holdout")
        for f in sorted(glob.glob(os.path.join(data, "attacks", "*.jsonl"))):
            p.import_files([f], "attack", os.path.basename(f).split(".")[0])
        m = p.build_model()
        p.freeze_model(m)
        cls.rep = p.generate_filters()
        cls.gen = p.generate_rules()
        cls.res = p.validate()
        cls.exp = p.export(os.path.join(cls.dir, "out"), ["wazuh"])
        cls.p = p

    @classmethod
    def tearDownClass(cls):
        cls.p.close()
        shutil.rmtree(cls.dir, ignore_errors=True)

    def test_filters_reduce_fp(self):
        c = self.res["control"]
        self.assertGreater(c["FP0"], 0)
        self.assertLess(c["FP1"], c["FP0"])

    def test_recall_preserved(self):
        self.assertTrue(self.res["recall_preserved"])
        self.assertEqual(len(self.res["attacks"]), 14)

    def test_no_syntax_errors(self):
        self.assertEqual(self.res["syntax_errors"], [])

    def test_generated_rules(self):
        self.assertTrue(self.gen)
        self.assertTrue({g.template for g in self.gen} >= {1, 2, 4, 7, 8})

    def test_export_files(self):
        d = self.exp["dir"]
        self.assertTrue(glob.glob(os.path.join(d, "filters", "*.yml")))
        self.assertTrue(os.path.exists(os.path.join(d, "wazuh", "apprulegen_rules.xml")))
        # имена пользователей раскрываются только в экспортированных правилах
        text = ""
        for f in glob.glob(os.path.join(d, "rules", "*.yml")):
            self.assertNotRegex(os.path.basename(f), r"U-[0-9a-f]{12}")
            with open(f, encoding="utf-8") as fh:
                text += fh.read()
        self.assertNotRegex(text, r"U-[0-9a-f]{12}")

    def test_lsass_rule_not_filtered(self):
        titles = [r.title for r, *_ in self.rep.manual]
        self.assertTrue(any("LSASS" in t for t in titles))

    def test_frozen_model_tamper_detected(self):
        row = self.p.db.query_one("SELECT model_id, object, context, feature, value FROM model_items LIMIT 1")
        self.p.db.execute("UPDATE model_items SET count=count+1000 WHERE model_id=? AND object=? AND context=? "
                          "AND feature=? AND value=?", tuple(row))
        with self.assertRaises(RuntimeError):
            self.p.frozen_model()
        self.p.db.execute("UPDATE model_items SET count=count-1000 WHERE model_id=? AND object=? AND context=? "
                          "AND feature=? AND value=?", tuple(row))

    def test_analyst_cannot_export(self):
        q = Project(self.p.db.path)
        q.login("analyst", "analyst-pass")
        with self.assertRaises(AccessDenied):
            q.export(os.path.join(self.dir, "x"), [])
        q.db.close()

    def test_audit_intact(self):
        self.assertEqual(self.p.verify_audit(), (True, None))


if __name__ == "__main__":
    unittest.main()
