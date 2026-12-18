"""Точка входа: без аргументов – графический интерфейс, с аргументами – командная строка."""
import sys


def run() -> int:
    if len(sys.argv) > 1 and not sys.argv[1].lower().endswith(".db"):
        from .cli import main
        return main()
    from .gui.app import main as gui_main
    return gui_main()


if __name__ == "__main__":
    sys.exit(run())
