"""Тесты для network_checks.py (WHOIS, SSL, переадресации, HTTPS).

Настоящий WHOIS в тестах не вызывается: модуль ``whois`` подменяется
поддельным через ``patch.dict(sys.modules, ...)``, после теста всё
возвращается как было.

Владелец: Участник 2.
"""

import sys
import types
from datetime import datetime, timezone, timedelta
from unittest.mock import patch

import pytest

from phishing_detector.exceptions import NetworkCheckError
from phishing_detector.network_checks import (
    _default_whois,
    _first_date,
    check_whois,
    registered_domain,
    _issuer_name
)


def make_cert(issuer, not_before):
    """Создаёт сертификат в формате ``getpeercert``."""
    return {
        "issuer": ((("countryName", "US"),), (("organizationName", issuer),)),
        "notBefore": not_before,
    }


@pytest.mark.parametrize("host, expected", [
    ("example.com", "example.com"),
    ("login.example.com", "example.com"),
    ("a.b.example.co.uk", "example.co.uk"),
    ("shop.example.com.ru", "example.com.ru"),
    ("LOGIN.Example.COM", "example.com"),
    ("example.com.", "example.com"),
])
def test_registered_domain(host, expected):
    """Проверяет, что из полного хоста получается купленный домен.

    Покрывает обычные домены, поддомены, зоны второго уровня
    (co.uk, com.ru), большие буквы и точку в конце.

    Args:
        host (str): Полное имя хоста.
        expected (str): Ожидаемый регистрируемый домен.
    """
    assert registered_domain(host) == expected


def test_first_date_naive_gets_utc():
    """Проверяет, что дата без часового пояса получает UTC."""
    result = _first_date(datetime(2020, 1, 1))
    assert result == datetime(2020, 1, 1, tzinfo=timezone.utc)


def test_first_date_aware_unchanged():
    """Проверяет, что дата с часовым поясом возвращается без изменений."""
    value = datetime(2020, 1, 1, tzinfo=timezone.utc)
    assert _first_date(value) == value


def test_first_date_list_returns_min():
    """Проверяет выбор самой ранней даты из списка.

    WHOIS может вернуть несколько дат сразу. Элементы,
    которые не являются датой, игнорируются.
    """
    dates = [datetime(2021, 5, 5), datetime(2019, 3, 3), "мусор"]
    assert _first_date(dates) == datetime(2019, 3, 3, tzinfo=timezone.utc)


@pytest.mark.parametrize("value", [None, "2020-01-01", [], ["мусор"]])
def test_first_date_invalid_returns_none(value):
    """Проверяет, что без даты функция возвращает ``None``.

    Args:
        value: ``None``, строка, пустой список или список без дат.
    """
    assert _first_date(value) is None


def test_default_whois_ok():
    """Проверяет, что при ответе WHOIS функция возвращает этот ответ.

    Модуль ``whois`` подменяется через ``patch.dict``, поэтому
    настоящий сервер не вызывается.
    """
    fake = types.SimpleNamespace(whois=lambda domain: {"domain": domain})
    with patch.dict(sys.modules, {"whois": fake}):
        assert _default_whois("example.com") == {"domain": "example.com"}


def test_default_whois_server_error():
    """Проверяет обработку падения сервера WHOIS.

    Поддельный ``whois`` бросает исключение, функция должна
    превратить его в ``NetworkCheckError``.
    """
    def boom(domain):
        raise TimeoutError("timeout")
    fake = types.SimpleNamespace(whois=boom)
    with patch.dict(sys.modules, {"whois": fake}):
        with pytest.raises(NetworkCheckError, match="WHOIS-сервер не ответил"):
            _default_whois("example.com")


def test_default_whois_no_library():
    """Проверяет случай, когда библиотека python-whois не установлена.

    ``None`` в ``sys.modules`` заставляет ``import whois`` выдать
    ``ImportError``, функция должна бросить ``NetworkCheckError``.
    """
    with patch.dict(sys.modules, {"whois": None}):
        with pytest.raises(NetworkCheckError, match="python-whois"):
            _default_whois("example.com")


NOW = datetime(2025, 1, 1, tzinfo=timezone.utc)


def fake_whois(days_ago, registrar="Test Registrar"):
    """Создаёт поддельную функцию WHOIS с заданным возрастом домена.

    Args:
        days_ago (int): Сколько дней назад зарегистрирован домен.
        registrar (str | None): Имя регистратора в ответе.

    Returns:
        callable: Функция, которая принимает домен и возвращает
        ответ с полями ``creation_date`` и ``registrar``.
    """
    record = types.SimpleNamespace(
        creation_date=NOW - timedelta(days=days_ago),
        registrar=registrar,
    )
    return lambda domain: record


@pytest.mark.parametrize("days_ago, severity", [
    (10, 1.0),
    (179, 1.0),
    (180, 0.5),
    (364, 0.5),
    (365, 0.0),
    (3000, 0.0),
])
def test_check_whois_severity(days_ago, severity):
    """Проверяет силу признака в зависимости от возраста домена.

    Младше 180 дней даёт 1.0, младше 365 дней даёт 0.5,
    старше даёт 0.0. Граничные значения тоже проверяются.

    Args:
        days_ago (int): Возраст домена в днях.
        severity (float): Ожидаемая сила признака.
    """
    result = check_whois("https://example.com", fake_whois(days_ago), NOW)
    assert result.key == "whois"
    assert result.severity == severity
    assert result.triggered == (severity > 0)


def test_check_whois_uses_registered_domain():
    """Проверяет, что в WHOIS уходит купленный домен, а не поддомен."""
    asked = []

    def whois_func(domain):
        asked.append(domain)
        return fake_whois(1000)(domain)

    check_whois("https://login.example.co.uk/path", whois_func, NOW)
    assert asked == ["example.co.uk"]


def test_check_whois_details():
    """Проверяет, что в пояснении есть домен, дата, возраст и регистратор."""
    result = check_whois("https://example.com", fake_whois(10), NOW)
    assert "example.com" in result.details
    assert "22.12.2024" in result.details
    assert "10 дн. назад" in result.details
    assert "Test Registrar" in result.details


def test_check_whois_unknown_registrar():
    """Проверяет, что без регистратора в пояснении пишется «неизвестен»."""
    result = check_whois("https://example.com", fake_whois(10, None), NOW)
    assert "неизвестен" in result.details


def test_check_whois_no_creation_date():
    """Проверяет, что без даты регистрации бросается ``NetworkCheckError``."""
    def whois_func(domain):
        return types.SimpleNamespace(creation_date=None, registrar=None)

    with pytest.raises(NetworkCheckError, match="дату регистрации"):
        check_whois("https://example.com", whois_func, NOW)


def test_check_whois_error_passes_through():
    """Проверяет, что ошибка запроса WHOIS не глотается, а пробрасывается."""
    def whois_func(domain):
        raise NetworkCheckError("WHOIS-сервер не ответил")

    with pytest.raises(NetworkCheckError, match="не ответил"):
        check_whois("https://example.com", whois_func, NOW)


@pytest.mark.parametrize("pairs, expected", [
    ([("countryName", "US"), ("organizationName", "Let's Encrypt"),
      ("commonName", "R3")], "Let's Encrypt"),
    ([("countryName", "US"), ("commonName", "R3")], "R3"),
    ([("organizationName", ""), ("commonName", "R3")], "R3"),
    ([("countryName", "US")], "?"),
    ([], "?"),
])
def test_issuer_name(pairs, expected):
    """Проверяет выбор имени эмитента: O, затем CN, затем ``"?"``.

    Каждая пара ``(атрибут, значение)`` кладётся в отдельный RDN,
    как в ответе :meth:`ssl.SSLSocket.getpeercert`.
    """
    issuer = tuple((pair,) for pair in pairs)
    assert _issuer_name({"issuer": issuer}) == expected


def test_issuer_name_without_issuer_field():
    """Сертификат без поля ``issuer`` даёт ``"?"``, а не ошибку."""
    assert _issuer_name({}) == "?"


def test_issuer_name_multi_value_rdn():
    """Несколько атрибутов в одном RDN разбираются, O важнее CN."""
    cert = {"issuer": ((("organizationName", "DigiCert Inc"),
                        ("commonName", "DigiCert CA")),)}
    assert _issuer_name(cert) == "DigiCert Inc"


def test_issuer_name_from_make_cert():
    """Имя эмитента читается из сертификата хелпера ``make_cert``."""
    cert = make_cert("Sectigo", "Jan  1 00:00:00 2020 GMT")
    assert _issuer_name(cert) == "Sectigo"
