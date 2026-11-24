"""Проверки ссылки через сторонние сервисы (WHOIS, SSL, переадресации, HTTPS).

Владелец: Участник 2.
"""

# Импортируем библиотеки

import socket
import ssl
from datetime import datetime, timezone
from urllib.parse import urlsplit

import requests

# Импортируем функции из exceptions.py, models.py и static_checks.py

from phishing_detector.exceptions import NetworkCheckError
from phishing_detector.models import CheckResult
#from phishing_detector.static_checks import extract_host



# Константы

YOUNG_DOMAIN_DAYS = 180
NEW_DOMAIN_DAYS = 365
FRESH_CERT_DAYS = 30
MAX_REDIRECTS = 2

# Бесплатные центры сертификации

FREE_ISSUERS = ("let's encrypt", "serossl", "cpanel", "buypass")

# Зоны второго уровня, где домен регистрируется на третьем, хотя обычно на втором

SECOND_LEVEL_ZONES = {
    "co.uk", "org.uk", "ac.uk", "com.ru", "net.ru", "org.ru", "msk.ru",
    "spb.ru", "com.ua", "com.br", "com.au", "co.jp", "com.cn", "com.tr"
}



# Функции

# Определяем какой домен куплен

def registered_domain(host):
    """
    Из полного хоста получает домен,
    который покупают у регистратора:
    login.example.com → example.com, 
    a.b.example.co.uk → example.co.uk
    Нужен для WHOIS и для сравнения доменов при переадресации.
    """
    labels = host.lower().strip(".").split(".")
    if len(labels) >= 3 and ".".join(labels[-2:]) in SECOND_LEVEL_ZONES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])

# Достаем дату из ответа WHOIS (приводим к одной дате, так как разные сервера
# WHOIS отдают разные даты, то есть мы получаем несколько дат сразу)

def _first_date(value):
    """
    Достает дату из ответа WHOIS
    (приводит к одной дате, так как разные сервера WHOIS отдают разные даты, то есть мы получаем несколько дат сразу)
    """
    if isinstance(value, (list, tuple)):
        dates = [item for item in value if isinstance(item, datetime)]
        value = min(dates) if dates else None
    if not isinstance(value, datetime):
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo = timezone.utc)
    return value

# Импортируем whois внутри функции, чтобы программа запускалась
# и тесты проходили даже без установленной библиотеки

def _default_whois(domain):
    """
    Импорт whois внутри функции;
    нет библиотеки -> NetworkCheckError("Не установлена библиотека python-whois")
    Вызов whois.whois(domain);
    любое исключение -> NetworkCheckError с причиной
    """
    try:
        import whois
    except ImportError as exc:
        raise NetworkCheckError("Не установлена библиотека python-whois") from exc
    try:
        return whois.whois(domain)
    except Exception as exc:
        raise NetworkCheckError(f"WHOIS-сервер не ответил ({exc})") from exc
