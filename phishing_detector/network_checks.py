"""Проверки ссылки через сторонние сервисы (WHOIS, SSL, переадресации, HTTPS).

Модуль узнаёт возраст домена через WHOIS, читает SSL-сертификат сайта
и проверяет переадресации.

Владелец: Участник 2.
"""

import socket
import ssl
from datetime import datetime, timezone
from urllib.parse import urlsplit

import requests

from phishing_detector.exceptions import NetworkCheckError
from phishing_detector.models import CheckResult
#from phishing_detector.static_checks import extract_host

#: Возраст домена в днях, младше которого домен считается очень молодым.
YOUNG_DOMAIN_DAYS = 180

#: Возраст домена в днях, младше которого домен считается новым.
NEW_DOMAIN_DAYS = 365

#: Возраст сертификата в днях, младше которого он считается свежим.
FRESH_CERT_DAYS = 30

#: Сколько переадресаций допустимо до того, как это станет подозрительным.
MAX_REDIRECTS = 2

#: Бесплатные центры сертификации (ищутся как подстрока в названии эмитента).
FREE_ISSUERS = ("let's encrypt", "zerossl", "cpanel", "buypass")

#: Зоны второго уровня, где домен регистрируется на третьем уровне, а не на втором.
SECOND_LEVEL_ZONES = {
    "co.uk", "org.uk", "ac.uk", "com.ru", "net.ru", "org.ru", "msk.ru",
    "spb.ru", "com.ua", "com.br", "com.au", "co.jp", "com.cn", "com.tr"
}


def registered_domain(host):
    """Получает из полного хоста домен, который покупают у регистратора.

    Нужен для WHOIS и для сравнения доменов при переадресации.
    Например, ``login.example.com`` → ``example.com``,
    ``a.b.example.co.uk`` → ``example.co.uk``.

    Args:
        host (str): Полное имя хоста.

    Returns:
        str: Регистрируемый домен в нижнем регистре.
    """
    labels = host.lower().strip(".").split(".")
    if len(labels) >= 3 and ".".join(labels[-2:]) in SECOND_LEVEL_ZONES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def _first_date(value):
    """Достаёт одну дату из ответа WHOIS.

    Разные серверы WHOIS могут вернуть сразу несколько дат,
    поэтому из списка берётся самая ранняя. Дата без часового
    пояса считается датой в UTC.

    Args:
        value (datetime | list | tuple | None): Значение поля
            ``creation_date`` из ответа WHOIS.

    Returns:
        datetime | None: Дата с часовым поясом или ``None``,
        если даты в ответе нет.
    """
    if isinstance(value, (list, tuple)):
        dates = [item for item in value if isinstance(item, datetime)]
        value = min(dates) if dates else None
    if not isinstance(value, datetime):
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo = timezone.utc)
    return value


def _default_whois(domain):
    """Запрашивает WHOIS для домена через библиотеку python-whois.

    Библиотека импортируется внутри функции, чтобы программа запускалась
    и тесты проходили даже без неё.

    Args:
        domain (str): Регистрируемый домен.

    Returns:
        object: Ответ python-whois с полями ``creation_date``,
        ``registrar`` и другими.

    Raises:
        NetworkCheckError: Библиотека не установлена или
            WHOIS-сервер не ответил.
    """
    try:
        import whois
    except ImportError as exc:
        raise NetworkCheckError("Не установлена библиотека python-whois") from exc
    try:
        return whois.whois(domain)
    except Exception as exc:
        raise NetworkCheckError(f"WHOIS-сервер не ответил ({exc})") from exc
