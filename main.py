"""Точка входа для запуска приложения из корня проекта.

Владелец: Участник 4. ТЗ: ТЗ/Участник 4 — gui, main, запуск.md
"""
import sys


def main() -> int:
    """Запускает GUI или CLI в зависимости от аргументов.

    Returns:
        int: Код возврата приложения.
    """
    if len(sys.argv) == 1 or "--gui" in sys.argv:
        from phishing_detector.gui import App
        App().mainloop()
        return 0

    from phishing_detector.main import main as cli
    return cli()


if __name__ == "__main__":
    raise SystemExit(main())