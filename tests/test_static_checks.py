"""Тесты модуля static_checks.

Владелец: Участник 1.
"""
import ipaddress
import pytest
from phishing_detector.static_checks import (
    normalize_url, 
    extract_host,
    _parse_ip, 
)
from phishing_detector.exceptions import InvalidURLError
<<<<<<< HEAD
=======

>>>>>>> 66120dde8da99cf025e998deb4f786b19dbe46c7


def test_normalize_url():
    """Проверяет, является ли введённая ссылка корректной."""

    assert normalize_url("https://example.com") == "https://example.com"


def test_normalize_url_without_http():
    """Проверяет, добавление схемы http:// при её отсутствии и 
    приводит ссылку к корректному виду.
    """
    assert normalize_url("  example.com ") == "http://example.com"


def test_normalize_url_is_empty():
    """Проверяет, является ли введённая ссылка пустой/пробелом."""
    
    with pytest.raises(InvalidURLError):
        normalize_url("   ")

    with pytest.raises(InvalidURLError):
        normalize_url("")


def test_normalize_url_has_a_space_inside():
    """Проверяет, есть ли пробелы внутри ссылки."""
    with pytest.raises(InvalidURLError):
        normalize_url("exa mple.com")


def test_normalize_url_is_none():
    """Проверяет, что при передаче None возникает ошибка."""
    with pytest.raises(InvalidURLError):
        normalize_url(None)



<<<<<<< HEAD
def test_extract_host_domain():
=======
def test_extract_host():
>>>>>>> 66120dde8da99cf025e998deb4f786b19dbe46c7
    """Проверяет, что при разборе ссылки извлекается 
    домен без порта в нижнем регистре.
    """
    assert extract_host("https://Example.COM:8443/x") == "example.com"

    assert extract_host("https://example.com") == "example.com"


def test_extract_host_with_unsupported_scheme():
    """Проверяет, является ли схема http/https."""
    with pytest.raises(InvalidURLError):
        extract_host("ftp://example.com")

    with pytest.raises(InvalidURLError):
        extract_host("mailto:user@example.com")


def test_extract_host_without_domain():
    """Проверяет, есть ли домен внутри ссылки."""
    with pytest.raises(InvalidURLError):
        extract_host("http://")

    with pytest.raises(InvalidURLError):
        extract_host("http:///a")



def test_parse_ip_ipv4_ipv6():
    """Проверяет, является ли хост IPv4/IPv6."""
    assert _parse_ip("192.168.1.1") == \
        ipaddress.IPv4Address("192.168.1.1")

    assert _parse_ip("2001:0db8:85a3:0000:0000:8a2e:0370:7334") == \
        ipaddress.IPv6Address("2001:0db8:85a3:0000:0000:8a2e:0370:7334")


def test_parse_ip_decimal_ipv4():
    """Проверяет, является ли хост десятичной записью IPv4-адреса."""
    assert _parse_ip("3232235777") == \
        ipaddress.IPv4Address("192.168.1.1")


def test_parse_ip_hex_ipv4():
    """Проверяет, является ли хост 
    шестнадцатеричной записью IPv4-адреса.
    """
    assert _parse_ip("0xC0A80101") == \
        ipaddress.IPv4Address("192.168.1.1")


def test_parse_ip_str_domain():
    """Проверяет, распознаётся ли хост как IP-адрес."""
    assert _parse_ip("google.com") is None


def test_parse_ip_host_out_of_range():
    """Проверяет, что слишком длинный хост не преобразуется в IPv4."""
<<<<<<< HEAD
    assert _parse_ip("4294967296") is None


def test_parse_ip_negative():
    """Проверяет, является ли хост отрицательным числом."""
    assert _parse_ip("-1") is None


def test_pasre_ip_border():
    """Проверяет границу диапазона."""
    assert _parse_ip("4294967295") == \
        ipaddress.IPv4Address("255.255.255.255")
=======
    assert _parse_ip("4294967296") is None
>>>>>>> 66120dde8da99cf025e998deb4f786b19dbe46c7
