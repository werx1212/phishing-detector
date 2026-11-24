"""Тесты для network_checks.py (WHOIS, SSL, переадресации, HTTPS).

Настоящий WHOIS в тестах не вызывается: модуль ``whois`` подменяется
поддельным через ``patch.dict(sys.modules, ...)``, после теста всё
возвращается как было.

Владелец: Участник 2.
"""

import sys
import types
from datetime import datetime, timezone
from unittest.mock import patch

import pytest

from phishing_detector.exceptions import NetworkCheckError
from phishing_detector.network_checks import (
    _default_whois,
    _first_date,
    registered_domain,
)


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
