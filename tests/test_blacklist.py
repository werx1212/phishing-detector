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


def test_canonical_url_fragment():
    result = canonical_url("HTTPS://Evil.COM:443/Login/#frag")
    assert result == "https://evil.com/Login"


def test_canonical_url_custom_port_empty_path():
    result = canonical_url("http://a.com:8080/")
    assert result == "http://a.com:8080"


def test_canonical_url_query():
    result = canonical_url("https://evil.com/login?id=1")
    assert result == "https://evil.com/login?id=1"


def test_canonical_url_spaces():
    result = canonical_url(" https://evil.com/login ")
    assert result == "https://evil.com/login"
