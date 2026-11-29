"""Тесты модуля blacklist.

Владелец: Участник 3.
"""
from phishing_detector.blacklist import canonical_url
from phishing_detector.exceptions import BlacklistError
from pytest import raises


def test_canonical_url_lower():
    result = canonical_url("HTTPS://Evil.COM/Login/")
    assert result == "https://evil.com/Login"


def test_canonical_url_default_port():
    result = canonical_url("https://evil.com:443/Login/")
    assert result == "https://evil.com/Login"
    result = canonical_url("http://evil.com:80/Login/")
    assert result == "http://evil.com/Login"


def test_canonical_url_custom_port():
    result = canonical_url("ftp://evil.com:8080/Login/")
    assert result == "ftp://evil.com:8080/Login"


def test_canonical_url_bad_port():
    with raises(BlacklistError):
        canonical_url("https://evil.com:99999999/Login")
