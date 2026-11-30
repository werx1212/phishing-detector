"""Тесты модуля blacklist.

Владелец: Участник 3.
"""
from phishing_detector.blacklist import canonical_url
from phishing_detector.exceptions import BlacklistError
from pytest import raises


def test_canonical_url_lower():
    """Проверяет перевод в нижний регистр и удаление '/' в конце."""
    result = canonical_url("HTTPS://Evil.COM/Login/")
    assert result == "https://evil.com/Login"


def test_canonical_url_default_port():
    """Проверяет, что стандартный порт для схемы убирается."""
    result = canonical_url("https://evil.com:443/Login/")
    assert result == "https://evil.com/Login"
    result = canonical_url("http://evil.com:80/Login/")
    assert result == "http://evil.com/Login"


def test_canonical_url_custom_port():
    """Проверяет, что нестандартный порт остаётся в ссылке."""
    result = canonical_url("ftp://evil.com:8080/Login/")
    assert result == "ftp://evil.com:8080/Login"


def test_canonical_url_bad_port():
    """Проверяет, что при некорректном порте выбрасывается ошибка."""
    with raises(BlacklistError):
        canonical_url("https://evil.com:99999999/Login")


def test_canonical_url_fragment():
    """Проверяет, что фрагмент #frag убирается."""
    result = canonical_url("HTTPS://Evil.COM:443/Login/#frag")
    assert result == "https://evil.com/Login"


def test_canonical_url_custom_port_empty_path():
    """Проверяет, что нестандартный порт остаётся, а '/' убирается."""
    result = canonical_url("http://a.com:8080/")
    assert result == "http://a.com:8080"


def test_canonical_url_query():
    """Проверяет, что query (параметры после '?') сохраняется."""
    result = canonical_url("https://evil.com/login?id=1")
    assert result == "https://evil.com/login?id=1"


def test_canonical_url_spaces():
    """Проверяет, что пробелы по краям ссылки обрезаются."""
    result = canonical_url(" https://evil.com/login ")
    assert result == "https://evil.com/login"


def test_canonical_url_no_host():
    """Проверяет, что ссылка без адреса сайта даёт ошибку."""
    with raises(BlacklistError):
        canonical_url("http://:8080/")


def test_canonical_url_ipv6():
    """Проверяет, что у IPv6-адреса сохраняются квадратные скобки."""
    result = canonical_url("http://[::1]:8080/")
    assert result == "http://[::1]:8080"
