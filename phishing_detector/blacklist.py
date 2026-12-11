"""Проверка ссылки по открытым чёрным спискам фишинговых адресов.

Владелец: Участник 3. ТЗ: ТЗ/Участник 3 — blacklist, analyzer.md
"""
from urllib.parse import urlsplit, urlunsplit
from phishing_detector.exceptions import BlacklistError

DEFAULT_PORTS = {"http": 80, "https": 443}


def canonical_url(url: str) -> str:
    """Приводит ссылку к единому виду для сравнения со списками.
    Убирает лишние пробелы и '/' в конце, переводит сайт и схему
    в нижний регистр, убирает стандартный порт (нестандартный
    остаётся), выбрасывает фрагмент и сохраняет запрос.

    Args:
        url: Ссылка, которую нужно привести к единому виду.

    Returns:
        str: Ссылка в едином виде для дальнейшей работы с ней.

    Raises:
        BlacklistError: Если в ссылке некорректный порт.
    """
    try:
        parts = urlsplit(url.strip())
        port = parts.port
    except ValueError as exc:
        raise BlacklistError(f"некорректная ссылка {url}") from exc
    host = parts.hostname
    if not host:
        raise BlacklistError(f"в ссылке нет адреса сайта: {url}")
    if ":" in host:
        host = "[" + host + "]"
    scheme = parts.scheme
    path = parts.path.rstrip('/')
    query = parts.query
    if port is None or port == DEFAULT_PORTS.get(scheme):
        return urlunsplit((scheme, host, path, query, ""))
    return urlunsplit((scheme, host + ':' + str(port), path, query, ""))


def parse_feed(text):
    """Разбирает текст списка: одна ссылка на строку.

    Пустые строки и строки-комментарии (начинаются с ``#``) пропускаются.

    Args:
        text (str): Содержимое файла списка.

    Returns:
        set[str]: Множество нормализованных ссылок.
    """
    urls = set()
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            urls.add(canonical_url(line))
        except BlacklistError:
            continue
    return urls
