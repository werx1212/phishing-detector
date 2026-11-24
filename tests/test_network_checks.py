"""Тесты для network_checks.py (WHOIS, SSL, переадресации, HTTPS).

Владелец: Участник 2.
"""

# Импортируем библиотеки

import sys
import types
from datetime import datetime, timezone
from unittest.mock import patch

import pytest

# Импортируем исключение и проверяемые функции

from phishing_detector.exceptions import NetworkCheckError
from phishing_detector.network_checks import (
    _default_whois,
    _first_date,
    registered_domain,
)



# Тесты registered_domain

# Проверяем, что из полного хоста получаем купленный домен

@pytest.mark.parametrize("host, expected", [
    ("example.com", "example.com"),
    ("login.example.com", "example.com"),
    ("a.b.example.co.uk", "example.co.uk"),
    ("shop.example.com.ru", "example.com.ru"),
    ("LOGIN.Example.COM", "example.com"),
    ("example.com.", "example.com"),
])
def test_registered_domain(host, expected):
    """
    Проверяет обычные домены, поддомены,
    зоны второго уровня (co.uk, com.ru),
    большие буквы и точку в конце
    """
    assert registered_domain(host) == expected



# Тесты _first_date

# Дата без часового пояса должна получить UTC

def test_first_date_naive_gets_utc():
    """
    Дата без часового пояса -> та же дата с UTC
    """
    result = _first_date(datetime(2020, 1, 1))
    assert result == datetime(2020, 1, 1, tzinfo=timezone.utc)

# Дата с часовым поясом не должна меняться

def test_first_date_aware_unchanged():
    """
    Дата уже с часовым поясом -> возвращается без изменений
    """
    value = datetime(2020, 1, 1, tzinfo=timezone.utc)
    assert _first_date(value) == value

# Из списка дат берем самую раннюю, мусор пропускаем

def test_first_date_list_returns_min():
    """
    Список из нескольких дат (как отдает WHOIS) -> самая ранняя дата;
    элементы, которые не являются датой, игнорируются
    """
    dates = [datetime(2021, 5, 5), datetime(2019, 3, 3), "мусор"]
    assert _first_date(dates) == datetime(2019, 3, 3, tzinfo=timezone.utc)

# Если даты нет, получаем None

@pytest.mark.parametrize("value", [None, "2020-01-01", [], ["мусор"]])
def test_first_date_invalid_returns_none(value):
    """
    None, строка, пустой список или список без дат -> None
    """
    assert _first_date(value) is None



# Тесты _default_whois

# Настоящий WHOIS не вызываем: через patch.dict подменяем модуль whois
# на поддельный, после теста всё возвращается как было

def test_default_whois_ok():
    """
    whois отвечает -> функция возвращает его ответ
    """
    fake = types.SimpleNamespace(whois=lambda domain: {"domain": domain})
    with patch.dict(sys.modules, {"whois": fake}):
        assert _default_whois("example.com") == {"domain": "example.com"}

# Сервер WHOIS упал -> ждем NetworkCheckError

def test_default_whois_server_error():
    """
    whois бросает исключение -> NetworkCheckError("WHOIS-сервер не ответил ...")
    """
    def boom(domain):
        raise TimeoutError("timeout")
    fake = types.SimpleNamespace(whois=boom)
    with patch.dict(sys.modules, {"whois": fake}):
        with pytest.raises(NetworkCheckError, match="WHOIS-сервер не ответил"):
            _default_whois("example.com")

# Библиотеки нет -> ждем NetworkCheckError

def test_default_whois_no_library():
    """
    None в sys.modules заставляет import whois выдать ImportError ->
    NetworkCheckError("Не установлена библиотека python-whois")
    """
    with patch.dict(sys.modules, {"whois": None}):
        with pytest.raises(NetworkCheckError, match="python-whois"):
            _default_whois("example.com")
