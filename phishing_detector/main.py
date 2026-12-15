"""Разбор параметров командной строки и запуск приложения.

Модуль реализует CLI-интерфейс для проверки ссылок без графической
оболочки.

Владелец: Участник 4. ТЗ: ТЗ/Участник 4 — gui, main, запуск.md
"""
import sys

from .analyzer import analyze
from .exceptions import PhishingDetectorError


def main(argv: list[str] | None = None) -> int:
    """Запускает проверку ссылки в режиме командной строки.

    Args:
        argv (list[str] | None): Список аргументов командной строки.
            Если не передан, используется sys.argv[1:].

    Returns:
        int: Код возврата:
            - 0: ссылка безопасна (вероятность ниже 0.7);
            - 1: обнаружен фишинг (вероятность 0.7 и выше);
            - 2: ошибка анализа или отсутствует аргумент URL.
    """
    argv = argv if argv is not None else sys.argv[1:]
    if not argv:
        print(
            "Использование: python -m phishing_detector <url>",
            file=sys.stderr,
        )
        return 2

    try:
        report = analyze(argv[0])
    except PhishingDetectorError as e:
        print(f"Ошибка: {e}", file=sys.stderr)
        return 2

    print(f"URL: {argv[0]}\nВероятность: {report.probability:.0%}")
    for c in report.checks:
        if c.skipped:
            mark = "SKIP"
        elif c.triggered:
            mark = "RISK"
        else:
            mark = "OK"
        print(f"  [{mark}] {c.title}: {c.details}")

    if report.probability >= 0.7:
        return 1
    return 0