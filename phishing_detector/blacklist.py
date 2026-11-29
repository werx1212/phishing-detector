
"""Проверка ссылки по открытым чёрным спискам фишинговых адресов.

Владелец: Участник 3. ТЗ: ТЗ/Участник 3 — blacklist, analyzer.md
"""
from urllib.parse import urlsplit, urlunsplit
from phishing_detector.exceptions import BlacklistError


def canonical_url(url: str) -> str:
    """Приводит ссылку к единому виду для сравнения со списками.
    Если точнее убирает лишние пробелы и '/' в конце,
    меняет сайт и схему в нижний регистр,
    убирает стандартный порт, а нестандартный остается,
    фрагмент выбрасывается, а запрос остается.

    :param url: ссылка, которую вводит пользователь.
    :type url: str
    :returns: возвращает ссылку в едином виде для дальнейшей работы с ней
    :rtype: str
    :raises BlacklistError: когда пользователь вводит некорректную ссылку
    """
    try:
        parts = urlsplit(url.strip())
        port = parts.port
    except ValueError as exc:
        raise BlacklistError(f"некорректная ссылка {url}") from exc
    host = parts.hostname
    scheme = parts.scheme
    path = parts.path.rstrip('/')
    query = parts.query
    default_port = {"http": 80, "https": 443}
    if port is None or port == default_port.get(scheme):
        return urlunsplit((scheme, host, path, query, ""))
    return urlunsplit((scheme, host + ':' + str(port), path, query, ""))
