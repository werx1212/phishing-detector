"""Разбор параметров командной строки и запуск приложения.

Владелец: Участник 4. ТЗ: ТЗ/Участник 4 — gui, main, запуск.md
"""
import argparse
import inspect
import logging
import os
import sys

from .analyzer import Analyzer
from .exceptions import ConfigError, InvalidURLError, PhishingDetectorError
from . import scoring


def status_text(result) -> str:
    """Возвращает текстовую метку статуса проверки.

    Args:
        result (CheckResult): Результат одной проверки.

    Returns:
        str: «пропущено», «признак найден» или «в норме».
    """
    if result.skipped:
        return "пропущено"
    if result.triggered:
        return "признак найден"
    return "в норме"


def build_parser() -> argparse.ArgumentParser:
    """Создаёт парсер аргументов командной строки.

    Returns:
        argparse.ArgumentParser: Настроенный парсер аргументов.
    """
    parser = argparse.ArgumentParser(description="Детектор фишинговых ссылок")
    parser.add_argument("url", nargs="?", help="Ссылка для проверки")
    parser.add_argument(
        "--cache-dir",
        default="data/cache",
        help="Каталог кэша чёрных списков (по умолчанию data/cache)",
    )
    parser.add_argument("--log-file", help="Файл для записи логов")
    parser.add_argument("--weights", help="Путь к файлу весов")
    parser.add_argument("--timeout", type=float, default=5.0, help="Таймаут запросов")
    parser.add_argument("--cache-ttl", type=int, help="Время жизни кэша в секундах")
    parser.add_argument("--offline", action="store_true", help="Без сетевых проверок")
    parser.add_argument("--no-blacklist", action="store_true", help="Отключить чёрные списки")
    return parser


def setup_logging(log_file=None) -> None:
    """Настраивает логирование в файл и/или консоль.

    Args:
        log_file (str | None): Путь к файлу логов или None.
    """
    handlers = [logging.StreamHandler(sys.stderr)]
    if log_file:
        handlers.append(logging.FileHandler(log_file, encoding="utf-8"))
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
        handlers=handlers,
        force=True,
    )


def build_analyzer(args) -> Analyzer:
    """Создаёт анализатор с параметрами из аргументов.

    Args:
        args (argparse.Namespace): Разобранные аргументы CLI.

    Returns:
        Analyzer: Готовый экземпляр анализатора.

    Raises:
        ConfigError: Если не удалось загрузить веса или создать компоненты.
    """
    try:
        weights = scoring.load_weights(args.weights)
    except (OSError, ValueError) as exc:
        raise ConfigError(f"не удалось загрузить веса: {exc}") from exc

    blacklists = None
    if not args.no_blacklist:
        try:
            from .blacklist import BlacklistManager
        except ImportError as exc:
            raise ConfigError("модуль blacklist недоступен") from exc

        cache_dir = args.cache_dir or "data/cache"
        try:
            os.makedirs(cache_dir, exist_ok=True)
        except OSError as exc:
            raise ConfigError(f"не удалось создать каталог кэша: {exc}") from exc

        sig = inspect.signature(BlacklistManager.__init__)
        kwargs = {}
        for name, value in (
            ("cache_dir", cache_dir),
            ("cache_ttl", args.cache_ttl),
            ("timeout", args.timeout),
            ("offline", args.offline),
        ):
            if name in sig.parameters:
                kwargs[name] = value

        try:
            blacklists = BlacklistManager(**kwargs)
        except (OSError, ValueError, TypeError) as exc:
            raise ConfigError(f"не удалось создать чёрный список: {exc}") from exc

    try:
        return Analyzer(
            weights=weights,
            blacklists=blacklists,
            timeout=args.timeout,
            offline=args.offline,
        )
    except (OSError, ValueError, TypeError) as exc:
        raise ConfigError(f"не удалось создать анализатор: {exc}") from exc


def run_console(analyzer: Analyzer, url: str, out=None) -> int:
    """Проверяет URL и печатает результат в консоль.

    Args:
        analyzer (Analyzer): Готовый анализатор.
        url (str): Проверяемая ссылка.
        out: Поток вывода (по умолчанию sys.stdout).

    Returns:
        int: 0 — чисто, 2 — подозрительно или опасно.
    """
    out = out or sys.stdout
    report = analyzer.analyze(url)
    print(f"URL: {url}", file=out)
    print(f"Вероятность: {report.probability:.0%}", file=out)
    print(f"Уровень: {report.level}", file=out)
    print(f"Итог: {report.summary}", file=out)
    for item in report.results:
        print(f"  [{status_text(item)}] {item.title}: {item.details}", file=out)
    if report.level in ("warning", "danger", "suspicious", "dangerous"):
        return 2
    return 0


def main(argv=None) -> int:
    """Точка входа CLI.

    Args:
        argv (list[str] | None): Список аргументов. Если не передан,
            используется sys.argv[1:].

    Returns:
        int: 0 — чисто, 2 — подозрительно/опасно, 1 — ошибка.
    """
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        setup_logging(args.log_file)
        analyzer = build_analyzer(args)
        if not args.url:
            from .gui import run_gui
            run_gui(analyzer)
            return 0
        return run_console(analyzer, args.url)
    except InvalidURLError as exc:
        print(f"Ошибка URL: {exc}", file=sys.stderr)
        return 1
    except PhishingDetectorError as exc:
        print(f"Ошибка: {exc}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"Ошибка ввода-вывода: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("Прервано пользователем", file=sys.stderr)
        return 1