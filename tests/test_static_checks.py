"""Тесты модуля static_checks.

Владелец: Участник 1.
"""
import ipaddress
import pytest
from phishing_detector.static_checks import (
    normalize_url, 
    extract_host,
    _parse_ip, 
    check_ip_address,
    check_url_length,
    check_hyphens_punycode,
    check_https,
    replace_homoglyphs,
    _mixed_scripts,
    _decode_label,
    check_homoglyphs,
    run_static_checks
)
from phishing_detector.exceptions import InvalidURLError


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


def test_extract_host_domain():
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

    assert _parse_ip("4294967296") is None


def test_parse_ip_negative():
    """Проверяет, является ли хост отрицательным числом."""
    assert _parse_ip("-1") is None


def test_parse_ip_border():
    """Проверяет границу диапазона."""
    assert _parse_ip("4294967295") == \
        ipaddress.IPv4Address("255.255.255.255")


def test_check_ip_address_found():
    """Проверяет обнаружение IP-адреса."""
    res1 = check_ip_address("http://192.168.1.10")
    assert res1.key == "ip_address"
    assert res1.triggered is True
    assert res1.severity == 1.0

    res2 = check_ip_address("http://[2001:db8::1]")
    assert res2.key == "ip_address"
    assert res2.triggered is True
    assert res2.severity == 1.0

    res3 = check_ip_address("http://3232235777")
    assert res3.key == "ip_address"
    assert res3.triggered is True
    assert res3.severity == 1.0

    res4 = check_ip_address("http://0xC0A80101")
    assert res4.key == "ip_address"
    assert res4.triggered is True
    assert res4.severity == 1.0


def test_check_ip_address_ip_in_path():
    """Проверяет, что функция не находит IP-адрес в хосте, 
    так как он есть только в пути.
    """
    res = check_ip_address("https://example.com/192.168.1.1")
    assert res.key == "ip_address"
    assert res.triggered is False
    assert res.severity == 0.0


def test_check_ip_address_not_found():
    """Проверяет, что IP-адрес отсутствует в хосте."""
    res = check_ip_address("https://ya.ru")
    assert res.key == "ip_address"
    assert res.triggered is False
    assert res.severity == 0.0


def test_check_url_length_more_than_100():
    """Проверяет, что длина ссылки > 100."""
    res = check_url_length(
    "http://example.com/oioioi6752dynastyprivethelloworld"
    "ourprojectthebestlllallallallallallallallallallalll"
)
    assert res.key == "url_length"
    assert res.triggered is True
    assert res.severity == 1.0


def test_check_url_length_more_than_75():
    """Проверяет, что длина ссылки > 75."""
    res = check_url_length("https://google.com/" + 60 * "a")
    assert res.key == "url_length"
    assert res.triggered is True
    assert res.severity == 0.5


def test_check_url_length_less_than_75():
    """Проверяет, что длина ссылки <= 75."""
    res = check_url_length("http://example.com")
    assert res.key == "url_length"
    assert res.triggered is False
    assert res.severity == 0.0


def test_too_many_hyphens():
    """Проверяет, что дефисов слишком много."""
    res = check_hyphens_punycode("http://secure-login-bank-verify.com")
    assert res.key == "hyphens"
    assert res.triggered is True
    assert res.severity == 0.7


def test_check_is_punycode():
    """Проверяет наличие punycode в домене."""
    res = check_hyphens_punycode("http://xn--pple-43d.com")
    assert res.key == "hyphens"
    assert res.triggered is True
    assert res.severity == 1.0


def test_no_punycode_or_many_hyphens():
    """Проверяет отсутствие punycode и
    большого количества дефисов.
    """
    res = check_hyphens_punycode("http://my-site.ru")
    assert res.key == "hyphens"
    assert res.triggered is False
    assert res.severity == 0.0


def test_check_https_is_here():
    """Проверяет наличие https в схеме."""
    res = check_https("https://example.com")
    assert res.key == "no_https"
    assert res.triggered is False
    assert res.severity == 0.0


def test_check_https_is_not_here():
    """Проверяет отсутствие https в схеме."""
    res = check_https("http://example.com")
    assert res.key == "no_https"
    assert res.triggered is True
    assert res.severity == 1.0


def test_check_invalid_scheme():
    """Проверяет недопустимые схемы."""
    with pytest.raises(InvalidURLError):
        check_https("ftp://example.com")


def test_replace_homoglyphs_without_changing():
    """Проверяет, что строка после функции остается неизменной."""
    res = replace_homoglyphs("https://example.com")
    assert res == "https://example.com"


def test_replace_homoglyphs_changes():
    """Проверяет, что в строке присутвуют гомоглифы."""
    res = replace_homoglyphs("g00gle")
    assert res == "google"

    res = replace_homoglyphs("paypa1")
    assert res == "paypal"


def test_mixed_scripts():
    """Проверяет, что в строке присутствуют 
    латинские и нелатинские буквы."""
    assert _mixed_scripts("gооgle") is True


def test_no_mixed_scripts():
    """Проверяет, что в строке отсутствует 
    совмещение латинских и нелатинских букв."""
    assert _mixed_scripts("google") is False


def test_no_eng():
    """Проверяет наличие в строке только нелатинских букв."""
    assert _mixed_scripts("привет") is False


def test_decode_label():
    """Проверяет наличие в метке punycode и декодирует его."""
    assert _decode_label("xn--pple-43d") == "аpple"


def test_decode_normal_label():
    """Проверяет, что метка обычная и возвращает ее."""
    assert _decode_label("google") == "google"


def test_decode_label_with_unicodeerror():
    """Проверяет, что при punycode произошла ошибка UnicodeError
    и возвращает исходную метку."""
    assert _decode_label("xn--!") == "xn--!"


def test_check_triggering():
    """Проверяет, что метка подозрительна."""
    res1 = check_homoglyphs("https://g00gle.com")
    assert res1.key == "homoglyphs"
    assert res1.triggered is True
    assert res1.severity == 1.0

    res2 = check_homoglyphs("https://paypa1-secure.com")
    assert res2.key == "homoglyphs"
    assert res2.triggered is True
    assert res2.severity == 1.0

    res3 = check_homoglyphs("https://5berbank-online.ru")
    assert res3.key == "homoglyphs"
    assert res3.triggered is True
    assert res3.severity == 1.0

    res4 = check_homoglyphs("https://xn--pple-43d.com")
    assert res4.key == "homoglyphs"
    assert res4.triggered is True
    assert res4.severity == 1.0

    res5 = check_homoglyphs("https://gооgle.com")
    assert res5.key == "homoglyphs"
    assert res5.triggered is True
    assert res5.severity == 1.0


def test_check_no_triggering():
    """Проверяет, что метка домена обычная."""
    res1 = check_homoglyphs("https://google.com")
    assert res1.key == "homoglyphs"
    assert res1.triggered is False
    assert res1.severity == 0.0

    res2 = check_homoglyphs("https://web2.example.com")
    assert res2.key == "homoglyphs"
    assert res2.triggered is False
    assert res2.severity == 0.0

    res3 = check_homoglyphs("https://пример.рф")
    assert res3.key == "homoglyphs"
    assert res3.triggered is False
    assert res3.severity == 0.0

    res4 = check_homoglyphs("https://192.168.0.1")
    assert res4.key == "homoglyphs"
    assert res4.triggered is False
    assert res4.severity == 0.0


def test_run_static_checks():
    """Проверяет, что возвращаются результаты пяти статических проверок."""
    res = run_static_checks("https://google.com")
    assert [el.key for el in res] == ["ip_address", "url_length", 
        "hyphens", "no_https", "homoglyphs"]
    assert len(res) == 5
    assert type(res) is list


def test_run_static_checks_error():
    """Проверяет возникновение ошибки."""
    with pytest.raises(InvalidURLError):
        run_static_checks("ftp://example.com")