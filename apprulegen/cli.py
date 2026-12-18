"""Интерфейс командной строки СЗИ (ТЗ п. 4.4.5): пакетная обработка и автоматизация.

Примеры:
  python -m apprulegen init        --db project.db --admin admin
  python -m apprulegen check       --db project.db
  python -m apprulegen rules-load  --db project.db --path rules\\
  python -m apprulegen collect     --db project.db --file Sysmon.evtx --file Security.evtx
  python -m apprulegen collect     --db project.db --live
  python -m apprulegen build-model --db project.db --freeze
  python -m apprulegen gen-filters --db project.db
  python -m apprulegen gen-rules   --db project.db
  python -m apprulegen validate    --db project.db
  python -m apprulegen export      --db project.db --out out\\ --target splunk --target wazuh
  python -m apprulegen demo-run    --dir demo\\
Пароль запрашивается интерактивно или берётся из переменной окружения APPRULEGEN_PASSWORD."""
from __future__ import annotations

import argparse
import getpass
import glob
import json
import os
import sys
import time

from . import APP_NAME, __version__
from .security import AccessDenied, AuthError, ROLE_ADMIN, create_user


def _progress(msg: str, n: int, total: int) -> None:
    tail = f"{n}/{total}" if total else str(n)
    print(f"\r  {msg}: {tail}        ", end="", file=sys.stderr, flush=True)


def _password(prompt: str = "Пароль: ") -> str:
    return os.environ.get("APPRULEGEN_PASSWORD") or getpass.getpass(prompt)


def _open(args, need_login: bool = True):
    from .pipeline import Project
    p = Project(args.db)
    if need_login:
        if p.needs_setup():
            sys.exit("В проекте нет пользователей. Выполните команду init.")
        p.login(args.user, _password())
    return p


def _print_json(obj) -> None:
    print(json.dumps(obj, ensure_ascii=False, indent=1, default=str))


# ------------------------------------------------------------------ команды
def cmd_init(a) -> None:
    from .pipeline import Project
    p = Project(a.db)
    if not p.needs_setup():
        sys.exit("Проект уже инициализирован.")
    pwd = _password("Пароль администратора: ")
    create_user(p.db, a.admin, pwd, ROLE_ADMIN)
    print(f"Создан проект {a.db}, администратор {a.admin}")


def cmd_user_add(a) -> None:
    p = _open(a)
    from .security import require
    require(p.session, "users")
    create_user(p.db, a.name, _password(f"Пароль пользователя {a.name}: "), a.role, p.session.user)
    print("Пользователь создан")


def cmd_check(a) -> None:
    p = _open(a)
    for c in p.readiness():
        print(f"[{'OK ' if c.ok else 'НЕТ'}] {c.name}: {c.details}" + (f"\n      → {c.hint}" if not c.ok and c.hint else ""))


def cmd_inventory(a) -> None:
    p = _open(a)
    if a.add:
        name, path = a.add.split("=", 1)
        p.add_app(name, path)
    elif a.scan:
        print("Найдено приложений:", p.inventory())
    for app in p.apps():
        print(f"  {app['name']:<35} {app['install_dir']}")


def cmd_rules_load(a) -> None:
    p = _open(a)
    _print_json(p.load_base_rules(a.path))


def cmd_collect(a) -> None:
    p = _open(a)
    if a.live:
        p.start_live()
        print("Сбор событий в реальном времени. Ctrl+C – остановка.")
        try:
            while True:
                time.sleep(5)
                print(f"\r  событий: {p.event_stats()}", end="", flush=True)
        except KeyboardInterrupt:
            p.stop_live()
            print()
        return
    files = [f for pat in a.file for f in glob.glob(pat)]
    if not files:
        sys.exit("Файлы не найдены")
    n = p.import_files(files, a.kind, a.scenario, _progress)
    print(f"\nИмпортировано событий: {n}")
    _print_json(p.event_stats())


def cmd_build_model(a) -> None:
    p = _open(a)
    exclude = None
    if a.clean_check:
        sus = p.clean_check()
        print(f"Подозрительных событий в периоде наблюдения: {len(sus)}")
        for s in sus[:20]:
            print(f"  #{s['event_id']} {s['host']} {', '.join(s['rules'])}")
        if a.exclude_suspicious:
            exclude = {s["event_id"] for s in sus}
    m = p.build_model(exclude, _progress)
    print()
    _print_json({"version": m.version, **m.stats})
    if a.freeze:
        print("SHA-256:", p.freeze_model(m))


def cmd_freeze(a) -> None:
    p = _open(a)
    m = p.current_model()
    if not m:
        sys.exit("Модель не построена")
    print("SHA-256:", p.freeze_model(m))


def cmd_gen_filters(a) -> None:
    p = _open(a)
    rep = p.generate_filters(_progress)
    print()
    for fr in rep.filters:
        conds = ", ".join(f"{c.sigma_key()}={c.value}" for c in fr.conds)
        print(f"  [{fr.rule.title}] Cov={fr.coverage:.3f} W={fr.width:.5f} :: {conds}")
    for rule, hits, unc, why in rep.manual:
        print(f"  ручная настройка: {rule.title} (ЛС {hits}, не покрыто {unc}): {why}")
    print(f"Фильтров: {len(rep.filters)}; отклонено кандидатов: {dict(rep.rejected)}")


def cmd_gen_rules(a) -> None:
    p = _open(a)
    gen = p.generate_rules(_progress)
    print()
    for g in gen:
        print(f"  T{g.template} [{g.status}, FP={g.control_fp}] {g.doc.get('title')}")


def cmd_validate(a) -> None:
    p = _open(a)
    res = p.validate(not a.no_naive, _progress)
    print()
    _print_summary(res)
    if a.json:
        with open(a.json, "w", encoding="utf-8") as f:
            json.dump(res, f, ensure_ascii=False, indent=1, default=str)


def _print_summary(res: dict) -> None:
    for split in ("control", "holdout"):
        if split in res:
            c = res[split]
            print(f"[{split}] событий {c['events']}, FP0={c['FP0']}, FP1={c['FP1']}, наивные={c['FP_naive']}, "
                  f"ΔFP={c['dFP']}%, A_д: {c['A_d0']} → {c['A_d1']}, срабатываний правил СЗИ: {c['FP_generated']}")
    for k, v in res.get("attacks", {}).items():
        print(f"  {k}: R0={'+' if v['R0'] else '-'} R1={'+' if v['R1'] else '-'} "
              f"наивн={'+' if v['naive'] else '-'} R1+правила={'+' if v['gen'] else '-'}")
    for k, m in res.get("metrics", {}).items():
        print(f"  {k}: P={m['P']} R={m['R']} F1={m['F1']} FPR={m['FPR']}")
    print("Полнота сохранена:", res.get("recall_preserved"))
    if res.get("syntax_errors"):
        print("Синтаксические ошибки:", *res["syntax_errors"], sep="\n  ")


def cmd_export(a) -> None:
    p = _open(a)
    _print_json(p.export(a.out, a.target or []))


def cmd_labels(a) -> None:
    p = _open(a)
    _print_json(p.import_labels(a.file))


def cmd_report(a) -> None:
    p = _open(a)
    print("Отчёт:", p.report(a.out))


def cmd_audit(a) -> None:
    p = _open(a)
    ok, bad = p.verify_audit()
    print("Целостность журнала:", "подтверждена" if ok else f"нарушена (запись {bad})")
    for r in reversed(p.audit_log(a.limit)):
        print(f"  {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(r['ts']))} {r['user']:<10} {r['action']:<20} {r['details']}")


def cmd_demo(a) -> None:
    from .demo import generate
    _print_json(generate(a.dir, a.days, a.seed))


def cmd_demo_run(a) -> None:
    """Полный цикл на демонстрационных данных (без интерактивного ввода)."""
    from .demo import generate
    from .pipeline import Project
    data = os.path.join(a.dir, "data")
    print("1. Генерация демонстрационного набора:", generate(data, a.days, a.seed))
    db = os.path.join(a.dir, "demo.db")
    for path in (db, db + "-wal", db + "-shm", os.path.splitext(db)[0] + ".key"):
        if os.path.exists(path):
            os.remove(path)
    p = Project(db)
    pwd = "demo-password"
    create_user(p.db, "admin", pwd, ROLE_ADMIN)
    p.login("admin", pwd)
    with open(os.path.join(data, "apps.json"), encoding="utf-8") as f:
        for app in json.load(f):
            p.add_app(app["name"], app["install_dir"])
    rules_dir = a.rules or os.path.join(os.path.dirname(__file__), "data", "base_rules")
    print("2. Базовые правила:", p.load_base_rules(rules_dir))
    t0 = time.time()
    print("3. Импорт:", p.import_files([os.path.join(data, "observation.jsonl")], "observation", None, _progress))
    p.import_files([os.path.join(data, "holdout.jsonl")], "holdout", None, _progress)
    for fpath in sorted(glob.glob(os.path.join(data, "attacks", "*.jsonl"))):
        p.import_files([fpath], "attack", os.path.basename(fpath).split(".")[0])
    print("\n  ", p.event_stats(), f"{time.time() - t0:.1f} с")
    sus = p.clean_check()
    print(f"4. Контроль чистоты: подозрительных событий {len(sus)} (решение об исключении принимает администратор)")
    m = p.build_model(None, _progress)
    print(f"\n5. Модель v{m.version}:", m.stats)
    print("   SHA-256:", p.freeze_model(m))
    rep = p.generate_filters(_progress)
    print(f"\n6. Фильтров: {len(rep.filters)}; на ручную настройку: {len(rep.manual)}; отклонено: {dict(rep.rejected)}")
    gen = p.generate_rules(_progress)
    print(f"\n7. Правил аномального поведения: {len(gen)}")
    res = p.validate(True, _progress)
    print("\n8. Проверка:")
    _print_summary(res)
    out = os.path.join(a.dir, "export")
    exp = p.export(out, ["splunk", "lucene", "kusto", "wazuh"])
    print("9. Экспорт:", exp["dir"], {k: v["converted"] for k, v in exp["targets"].items()},
          "проблем:", len(exp["problems"]))
    print("10. Отчёт:", p.report(os.path.join(a.dir, "report.html")))
    p.close()


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="apprulegen", description=f"{APP_NAME} {__version__} – формирование правил "
                                 "обнаружения вторжений на основе модели легитимного поведения")
    ap.add_argument("--version", action="version", version=__version__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    def add(name, fn, help_, db=True, login=True):
        sp = sub.add_parser(name, help=help_)
        if db:
            sp.add_argument("--db", required=True, help="файл проекта (SQLite)")
        if login:
            sp.add_argument("--user", default="admin", help="имя пользователя СЗИ")
        sp.set_defaults(fn=fn)
        return sp

    sp = add("init", cmd_init, "создать проект и учётную запись администратора", login=False)
    sp.add_argument("--admin", default="admin")
    sp = add("user-add", cmd_user_add, "добавить пользователя СЗИ")
    sp.add_argument("--name", required=True)
    sp.add_argument("--role", choices=["admin", "analyst"], default="analyst")
    add("check", cmd_check, "проверка готовности источников событий")
    sp = add("inventory", cmd_inventory, "перечень анализируемых приложений")
    sp.add_argument("--scan", action="store_true", help="найти установленные приложения (реестр Windows)")
    sp.add_argument("--add", help="добавить вручную: Имя=C:\\Program Files\\App")
    sp = add("rules-load", cmd_rules_load, "загрузить базовые правила Sigma")
    sp.add_argument("--path", required=True)
    sp = add("collect", cmd_collect, "сбор событий (файлы EVTX/JSONL или реальное время)")
    sp.add_argument("--file", action="append", default=[], help="файл или маска; можно несколько")
    sp.add_argument("--live", action="store_true", help="подписка на журналы Windows")
    sp.add_argument("--kind", choices=["observation", "attack", "holdout"], default="observation")
    sp.add_argument("--scenario", help="идентификатор сценария атаки")
    sp = add("build-model", cmd_build_model, "построить модель легитимного поведения")
    sp.add_argument("--freeze", action="store_true")
    sp.add_argument("--clean-check", action="store_true", help="проверить период наблюдения правилами high/critical")
    sp.add_argument("--exclude-suspicious", action="store_true", help="исключить подозрительные события из модели")
    add("freeze-model", cmd_freeze, "зафиксировать последнюю модель")
    add("gen-filters", cmd_gen_filters, "сформировать фильтры ложных срабатываний")
    add("gen-rules", cmd_gen_rules, "сформировать правила аномального поведения")
    sp = add("validate", cmd_validate, "проверка фильтров и правил")
    sp.add_argument("--no-naive", action="store_true")
    sp.add_argument("--json", help="сохранить результаты в файл JSON")
    sp = add("export", cmd_export, "экспорт фильтров и правил")
    sp.add_argument("--out", required=True)
    sp.add_argument("--target", action="append", choices=["splunk", "lucene", "kusto", "wazuh"])
    sp = add("import-labels", cmd_labels, "учесть разметку срабатываний (FP/TP)")
    sp.add_argument("--file", required=True)
    sp = add("report", cmd_report, "сформировать отчёт HTML")
    sp.add_argument("--out", required=True)
    sp = add("audit", cmd_audit, "просмотр и проверка журнала аудита")
    sp.add_argument("--limit", type=int, default=50)
    sp = add("demo", cmd_demo, "сгенерировать демонстрационный набор данных", db=False, login=False)
    sp.add_argument("--dir", required=True)
    sp.add_argument("--days", type=int, default=10)
    sp.add_argument("--seed", type=int, default=2026)
    sp = add("demo-run", cmd_demo_run, "полный цикл на демонстрационных данных", db=False, login=False)
    sp.add_argument("--dir", required=True)
    sp.add_argument("--days", type=int, default=10)
    sp.add_argument("--seed", type=int, default=2026)
    sp.add_argument("--rules", help="каталог базовых правил (по умолчанию встроенный набор)")
    return ap


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        args.fn(args)
    except (AuthError, AccessDenied) as exc:
        print("Отказ:", exc, file=sys.stderr)
        return 2
    except (RuntimeError, ValueError, FileNotFoundError) as exc:
        print("Ошибка:", exc, file=sys.stderr)
        return 1
    return 0
