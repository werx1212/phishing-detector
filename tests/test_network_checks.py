"""Тесты для network_checks.py (WHOIS, SSL, переадресации, HTTPS).

Настоящий WHOIS в тестах не вызывается: модуль ``whois`` подменяется
поддельным через ``patch.dict(sys.modules, ...)``, после теста всё
возвращается как было.

Владелец: Участник 2.
"""

import socket
import ssl
import sys
import types
from datetime import datetime, timezone, timedelta
from unittest.mock import MagicMock, Mock, patch

import pytest
import requests

from phishing_detector.exceptions import InvalidURLError, NetworkCheckError
from phishing_detector.network_checks import (
    MAX_REDIRECTS,
    _default_whois,
    _first_date,
    check_ssl_certificate,
    check_whois,
    describe_request_error,
    registered_domain,
    _issuer_name,
    describe_request_error,
    follow_redirects,
    check_redirects,
    resolve_host,
    _https_result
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


SSL_NOW = datetime(2026, 10, 20, tzinfo=timezone.utc)


def cert_error(message):
    """Создаёт поддельную функцию сертификата, которая бросает ошибку проверки.

    Args:
        message (str): Текст ``verify_message`` ошибки.

    Returns:
        callable: Функция ``host -> сертификат``, всегда бросающая
        ``ssl.SSLCertVerificationError``.
    """
    def cert_func(host):
        error = ssl.SSLCertVerificationError("bad")
        error.verify_message = message
        raise error
    return cert_func


def test_ssl_old_paid_certificate_is_ok():
    """Старый сертификат платного эмитента не вызывает подозрений."""
    cert = make_cert("DigiCert Inc", "Jan  1 00:00:00 2026 GMT")
    result = check_ssl_certificate("https://example.com",
                                   lambda host: cert, SSL_NOW)
    assert result.key == "ssl"
    assert result.title == "SSL-сертификат"
    assert not result.triggered
    assert result.severity == 0.0
    assert "DigiCert" in result.details


def test_ssl_fresh_free_certificate_is_suspicious():
    """Свежий сертификат бесплатного эмитента даёт 0.6 + 0.3 = 0.9."""
    cert = make_cert("Let's Encrypt", "Oct 15 00:00:00 2026 GMT")
    result = check_ssl_certificate("https://example.com",
                                   lambda host: cert, SSL_NOW)
    assert result.triggered
    assert result.severity == pytest.approx(0.9)
    assert "сертификат выдан недавно" in result.details
    assert "бесплатный эмитент" in result.details


def test_ssl_fresh_paid_certificate():
    """Свежий сертификат платного эмитента даёт только 0.6."""
    cert = make_cert("DigiCert Inc", "Oct 10 00:00:00 2026 GMT")
    result = check_ssl_certificate("https://example.com",
                                   lambda host: cert, SSL_NOW)
    assert result.triggered
    assert result.severity == pytest.approx(0.6)
    assert "бесплатный" not in result.details


@pytest.mark.parametrize("issuer", ["ZeroSSL", "LET'S ENCRYPT", "cPanel, Inc.",
                                    "Buypass AS"])
def test_ssl_old_free_certificate(issuer):
    """Старый сертификат бесплатного эмитента даёт 0.3.

    Название эмитента сравнивается без учёта регистра.

    Args:
        issuer (str): Название бесплатного эмитента.
    """
    cert = make_cert(issuer, "Jan  1 00:00:00 2026 GMT")
    result = check_ssl_certificate("https://example.com",
                                   lambda host: cert, SSL_NOW)
    assert result.triggered
    assert result.severity == pytest.approx(0.3)


@pytest.mark.parametrize("not_before, fresh", [
    ("Sep 20 00:00:00 2026 GMT", False),  # ровно 30 дней — уже не свежий
    ("Sep 21 00:00:00 2026 GMT", True),   # 29 дней — свежий
])
def test_ssl_fresh_boundary(not_before, fresh):
    """Сертификат считается свежим, только если ему меньше 30 дней.

    Args:
        not_before (str): Дата выдачи в формате ``getpeercert``.
        fresh (bool): Ожидается ли срабатывание признака.
    """
    cert = make_cert("DigiCert Inc", not_before)
    result = check_ssl_certificate("https://example.com",
                                   lambda host: cert, SSL_NOW)
    assert result.triggered is fresh


def test_ssl_details_contain_date_and_age():
    """В пояснении есть эмитент, дата выдачи и возраст в днях."""
    cert = make_cert("DigiCert Inc", "Oct 10 00:00:00 2026 GMT")
    result = check_ssl_certificate("https://example.com",
                                   lambda host: cert, SSL_NOW)
    assert "DigiCert Inc" in result.details
    assert "10.10.2026" in result.details
    assert "10 дн. назад" in result.details


def test_ssl_passes_host_to_cert_func():
    """В функцию сертификата уходит только хост: без порта, пути и в нижнем регистре."""
    asked = []

    def cert_func(host):
        asked.append(host)
        return make_cert("DigiCert Inc", "Jan  1 00:00:00 2026 GMT")

    check_ssl_certificate("https://Login.Example.com:8443/a?b=1",
                          cert_func, SSL_NOW)
    assert asked == ["login.example.com"]


def test_ssl_http_link_still_checks_certificate():
    """Для ссылки ``http://`` сертификат всё равно запрашивается у хоста."""
    cert = make_cert("DigiCert Inc", "Jan  1 00:00:00 2026 GMT")
    result = check_ssl_certificate("http://example.com",
                                   lambda host: cert, SSL_NOW)
    assert not result.triggered


@pytest.mark.parametrize("message", ["self-signed certificate",
                                     "certificate has expired",
                                     "Hostname mismatch"])
def test_ssl_invalid_certificate(message):
    """Недействительный сертификат (самоподписан, просрочен, чужой домен) даёт 1.0.

    Args:
        message (str): Причина из ``verify_message``.
    """
    result = check_ssl_certificate("https://example.com",
                                   cert_error(message), SSL_NOW)
    assert result.triggered
    assert result.severity == 1.0
    assert result.details == f"Сертификат недействителен: {message}"


def test_ssl_unreachable_raises():
    """Ошибка подключения не глотается, а пробрасывается в анализатор."""
    def unreachable(host):
        raise NetworkCheckError("нет HTTPS")

    with pytest.raises(NetworkCheckError, match="нет HTTPS"):
        check_ssl_certificate("https://example.com", unreachable, SSL_NOW)


@pytest.mark.parametrize("cert", [
    {"issuer": ()},
    make_cert("DigiCert Inc", "вчера"),
])
def test_ssl_bad_date_raises(cert):
    """Без даты выдачи или с кривой датой бросается ``NetworkCheckError``.

    Args:
        cert (dict): Сертификат без ``notBefore`` или с неверной датой.
    """
    with pytest.raises(NetworkCheckError, match="даты выдачи"):
        check_ssl_certificate("https://example.com",
                              lambda host: cert, SSL_NOW)


def test_ssl_invalid_url_raises():
    """Ссылка с неподдерживаемой схемой даёт ``InvalidURLError``."""
    with pytest.raises(InvalidURLError):
        check_ssl_certificate("ftp://example.com", lambda host: {}, SSL_NOW)


def test_ssl_default_now_is_used():
    """Без ``now`` берётся текущее время: сертификат 2000 года не свежий."""
    cert = make_cert("DigiCert Inc", "Jan  1 00:00:00 2000 GMT")
    result = check_ssl_certificate("https://example.com", lambda host: cert)
    assert not result.triggered


def test_ssl_default_cert_func_timeout():
    """Без ``cert_func`` используется ``fetch_certificate``; тайм-аут даёт ошибку.

    ``socket.create_connection`` подменяется, в сеть тест не ходит.
    """
    with patch("socket.create_connection",
               side_effect=socket.timeout("timed out")):
        with pytest.raises(NetworkCheckError, match="example.com:443"):
            check_ssl_certificate("https://example.com", now=SSL_NOW)


def test_ssl_default_cert_func_connection_refused():
    """Отказ в соединении превращается в ``NetworkCheckError``."""
    with patch("socket.create_connection",
               side_effect=ConnectionRefusedError(111, "refused")):
        with pytest.raises(NetworkCheckError, match="refused"):
            check_ssl_certificate("https://example.com", now=SSL_NOW)


def test_ssl_default_cert_func_success():
    """``fetch_certificate`` отдаёт сертификат из TLS-сокета (всё подменено)."""
    cert = make_cert("DigiCert Inc", "Jan  1 00:00:00 2026 GMT")
    tls = MagicMock()
    tls.__enter__.return_value.getpeercert.return_value = cert
    context = Mock()
    context.wrap_socket.return_value = tls
    with patch("socket.create_connection", MagicMock()), \
            patch("ssl.create_default_context", return_value=context):
        result = check_ssl_certificate("https://example.com", now=SSL_NOW)
    assert not result.triggered
    assert context.wrap_socket.call_args.kwargs["server_hostname"] == \
        "example.com"


def test_ssl_default_cert_func_invalid_certificate():
    """Ошибка проверки сертификата из ``fetch_certificate`` даёт 1.0."""
    error = ssl.SSLCertVerificationError("bad")
    error.verify_message = "certificate has expired"
    context = Mock()
    context.wrap_socket.side_effect = error
    with patch("socket.create_connection", MagicMock()), \
            patch("ssl.create_default_context", return_value=context):
        result = check_ssl_certificate("https://example.com", now=SSL_NOW)
    assert result.severity == 1.0
    assert "expired" in result.details


def http_error(status_code):
    """Создаёт ``requests.HTTPError`` с ответом сервера.

    Args:
        status_code (int): Код ответа сервера.

    Returns:
        requests.HTTPError: Ошибка с поддельным ``response``.
    """
    response = requests.Response()
    response.status_code = status_code
    return requests.HTTPError(response=response)


@pytest.mark.parametrize("exc, expected", [
    (requests.Timeout(), "истёк тайм-аут ожидания ответа"),
    (requests.ReadTimeout(), "истёк тайм-аут ожидания ответа"),
    (requests.ConnectTimeout(), "истёк тайм-аут ожидания ответа"),
    (requests.exceptions.SSLError(), "ошибка защищённого соединения"),
    (requests.ConnectionError(), "не удалось соединиться с сервером"),
    (http_error(404), "сервер вернул код 404"),
    (http_error(500), "сервер вернул код 500"),
])
def test_describe_request_error(exc, expected):
    """Проверяет перевод ошибок ``requests`` на русский язык.

    Args:
        exc (requests.RequestException): Ошибка библиотеки ``requests``.
        expected (str): Ожидаемое описание.
    """
    assert describe_request_error(exc) == expected


def test_describe_request_error_order_ssl_before_connection():
    """``SSLError`` — подкласс ``ConnectionError``, но описывается как ошибка TLS.

    Проверяет, что проверка ``SSLError`` стоит раньше ``ConnectionError``.
    """
    exc = requests.exceptions.SSLError()
    assert isinstance(exc, requests.ConnectionError)
    assert describe_request_error(exc) == "ошибка защищённого соединения"


def test_describe_request_error_order_timeout_before_connection():
    """``ConnectTimeout`` — подкласс и ``Timeout``, и ``ConnectionError``.

    Проверяет, что тайм-аут распознаётся раньше ошибки соединения.
    """
    exc = requests.ConnectTimeout()
    assert isinstance(exc, requests.ConnectionError)
    assert describe_request_error(exc) == "истёк тайм-аут ожидания ответа"


@pytest.mark.parametrize("exc, expected", [
    (requests.HTTPError(), "HTTPError"),
    (requests.TooManyRedirects(), "TooManyRedirects"),
    (requests.RequestException(), "RequestException"),
])
def test_describe_request_error_fallback(exc, expected):
    """Остальные ошибки описываются именем класса.

    ``HTTPError`` без ответа сервера тоже попадает сюда.

    Args:
        exc (requests.RequestException): Ошибка без отдельного описания.
        expected (str): Ожидаемое имя класса.
    """
    assert describe_request_error(exc) == expected


def http_error(status_code):
    """Создаёт ``requests.HTTPError`` с ответом сервера.

    Args:
        status_code (int): Код ответа сервера.

    Returns:
        requests.HTTPError: Ошибка с поддельным ``response``.
    """
    response = requests.Response()
    response.status_code = status_code
    return requests.HTTPError(response=response)


@pytest.mark.parametrize("exc, expected", [
    (requests.Timeout(), "истёк тайм-аут ожидания ответа"),
    (requests.ReadTimeout(), "истёк тайм-аут ожидания ответа"),
    # ConnectTimeout наследует и Timeout, и ConnectionError
    (requests.ConnectTimeout(), "истёк тайм-аут ожидания ответа"),
    # SSLError — подкласс ConnectionError, поэтому важен порядок проверок
    (requests.exceptions.SSLError(), "ошибка защищённого соединения"),
    (requests.ConnectionError(), "не удалось соединиться с сервером"),
    (requests.exceptions.ProxyError(), "не удалось соединиться с сервером"),
    (http_error(404), "сервер вернул код 404"),
    (http_error(500), "сервер вернул код 500"),
    # без response код взять неоткуда
    (requests.HTTPError(), "HTTPError"),
    (requests.TooManyRedirects(), "TooManyRedirects"),
    (requests.RequestException(), "RequestException"),
    (ValueError(), "ValueError"),
])
def test_describe_request_error(exc, expected):
    """Проверяет перевод ошибок ``requests`` в текст на русском.

    Подклассы ``ConnectionError`` (``SSLError``, ``ConnectTimeout``)
    должны попадать в свои ветки, остальные ошибки описываются
    именем класса.

    Args:
        exc (Exception): Ошибка, которую нужно описать.
        expected (str): Ожидаемое описание.
    """
    assert describe_request_error(exc) == expected


def redirect_session(urls=(), error=None):
    """Создаёт поддельную сессию ``requests`` для ``follow_redirects``.

    Args:
        urls (Sequence[str]): Цепочка адресов: исходный, промежуточные,
            конечный.
        error (Exception | None): Ошибка, которую бросит ``session.get``.

    Returns:
        Mock: Сессия, у которой ``get`` возвращает ответ с ``history``
        и ``url`` или бросает ``error``.
    """
    session = Mock()
    session.get.side_effect = error
    if urls:
        history = [Mock(url=u) for u in urls[:-1]]
        session.get.return_value = Mock(history=history, url=urls[-1])
    return session


@pytest.mark.parametrize("urls", [
    ["https://a.com/"],
    ["http://a.com", "https://a.com/"],
    ["http://a.com", "http://b.com", "https://c.com/login"],
])
def test_follow_redirects_chain(urls):
    """Проверяет, что функция возвращает всю цепочку адресов по порядку.

    Args:
        urls (list[str]): Цепочка без переадресаций, с одной и с двумя.
    """
    session = redirect_session(urls)
    assert follow_redirects(urls[0], session=session) == urls


def test_follow_redirects_request_params():
    """Проверяет, какие параметры уходят в ``session.get``."""
    session = redirect_session(["https://a.com/"])
    follow_redirects("https://a.com/", timeout=2.5, session=session)
    session.get.assert_called_once()
    args, kwargs = session.get.call_args
    assert args == ("https://a.com/",)
    assert kwargs["timeout"] == 2.5
    assert kwargs["allow_redirects"] is True
    # stream=True, чтобы не качать тело страницы целиком
    assert kwargs["stream"] is True
    assert "PhishingDetector" in kwargs["headers"]["User-Agent"]


def test_follow_redirects_closes_response():
    """Проверяет, что ответ закрывается и соединение не висит."""
    session = redirect_session(["https://a.com/"])
    follow_redirects("https://a.com/", session=session)
    session.get.return_value.close.assert_called_once()


def test_follow_redirects_default_timeout():
    """Проверяет, что тайм-аут по умолчанию равен 5 секундам."""
    session = redirect_session(["https://a.com/"])
    follow_redirects("https://a.com/", session=session)
    assert session.get.call_args.kwargs["timeout"] == 5.0


def test_follow_redirects_creates_session():
    """Проверяет, что без ``session`` создаётся своя ``requests.Session``."""
    fake = redirect_session(["https://a.com/"])
    with patch("phishing_detector.network_checks.requests.Session",
               return_value=fake):
        assert follow_redirects("https://a.com/") == ["https://a.com/"]
    fake.get.assert_called_once()


def test_follow_redirects_too_many():
    """Проверяет, что ``TooManyRedirects`` превращается в ``NetworkCheckError``.

    Исходная ошибка должна сохраниться в ``__cause__``.
    """
    error = requests.TooManyRedirects()
    session = redirect_session(error=error)
    with pytest.raises(NetworkCheckError,
                       match="бесконечная цепочка") as info:
        follow_redirects("http://a.com", session=session)
    assert info.value.__cause__ is error


@pytest.mark.parametrize("error, reason", [
    (requests.Timeout(), "истёк тайм-аут ожидания ответа"),
    (requests.exceptions.SSLError(), "ошибка защищённого соединения"),
    (requests.ConnectionError(), "не удалось соединиться с сервером"),
    (requests.exceptions.InvalidURL(), "InvalidURL"),
])
def test_follow_redirects_request_error(error, reason):
    """Проверяет, что ошибки ``requests`` дают «сайт не ответил: …».

    Args:
        error (requests.RequestException): Ошибка запроса.
        reason (str): Ожидаемое описание причины.
    """
    session = redirect_session(error=error)
    with pytest.raises(NetworkCheckError) as info:
        follow_redirects("http://a.com", session=session)
    assert str(info.value) == f"сайт не ответил: {reason}"
    assert info.value.__cause__ is error


def test_follow_redirects_other_errors_not_hidden():
    """Проверяет, что ошибки не из ``requests`` не прячутся.

    Такая ошибка — баг в коде, а не недоступный сайт, поэтому она
    пробрасывается как есть.
    """
    session = redirect_session(error=ValueError("bug"))
    with pytest.raises(ValueError):
        follow_redirects("http://a.com", session=session)


def test_check_redirects_none():
    """Проверяет, что без переадресаций признак не срабатывает."""
    session = redirect_session(["https://example.com/"])
    result = check_redirects("https://example.com/", session=session)
    assert result.key == "redirects"
    assert result.title == "Переадресация"
    assert not result.triggered
    assert result.severity == 0.0
    assert result.details == "Переадресации нет"


@pytest.mark.parametrize("urls, severity", [
    (["http://example.com", "https://example.com/"], 0.0),
    (["https://example.com", "https://a.example.com",
      "https://b.example.com/"], 0.0),
    (["https://example.com", "https://a.example.com",
      "https://b.example.com", "https://c.example.com/"], 0.5),
])
def test_check_redirects_same_domain(urls, severity):
    """Проверяет переходы в пределах одного домена.

    До ``MAX_REDIRECTS`` переходов включительно признак не срабатывает,
    больше даёт силу 0.5. Поддомены считаются тем же доменом.

    Args:
        urls (list[str]): Цепочка адресов.
        severity (float): Ожидаемая сила признака.
    """
    # граница в данных выше рассчитана на MAX_REDIRECTS = 2
    assert MAX_REDIRECTS == 2
    session = redirect_session(urls)
    result = check_redirects(urls[0], session=session)
    assert result.severity == severity
    assert result.triggered == (severity > 0)
    assert result.details == (
        f"Переходов в пределах домена: {len(urls) - 1}: "
        + " → ".join(urls))


def test_check_redirects_other_domain():
    """Проверяет, что переход на чужой домен даёт силу 1.0."""
    urls = ["https://bit.ly/abc", "https://login.evil.co.uk/pay"]
    session = redirect_session(urls)
    result = check_redirects(urls[0], session=session)
    assert result.triggered
    assert result.severity == 1.0
    # в пояснении купленный домен, а не полный хост
    assert result.details == (
        "Перенаправляет на другой домен evil.co.uk: "
        "https://bit.ly/abc → https://login.evil.co.uk/pay")


def test_check_redirects_other_domain_wins_over_hops():
    """Проверяет, что чужой домен важнее числа переходов.

    Даже при одном переходе сила 1.0, а не 0.0 или 0.5.
    """
    urls = ["https://example.com", "https://example.net/"]
    result = check_redirects(urls[0], session=redirect_session(urls))
    assert result.severity == 1.0


def test_check_redirects_passes_timeout():
    """Проверяет, что тайм-аут доходит до запроса."""
    session = redirect_session(["https://example.com/"])
    check_redirects("https://example.com/", timeout=1.5, session=session)
    assert session.get.call_args.kwargs["timeout"] == 1.5


def test_check_redirects_network_error():
    """Проверяет, что ошибка сети не прячется, а доходит до вызывающего."""
    session = redirect_session(error=requests.ConnectionError())
    with pytest.raises(NetworkCheckError, match="сайт не ответил"):
        check_redirects("https://example.com/", session=session)


def addrinfo(*ips):
    """Создаёт ответ в формате ``socket.getaddrinfo``.

    Args:
        *ips (str): IP-адреса, по одной записи на адрес.

    Returns:
        list[tuple]: Записи ``(family, type, proto, canonname, sockaddr)``.
    """
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 0))
            for ip in ips]


def test_resolve_host_returns_sorted_unique_ips():
    """Проверяет, что адреса возвращаются отсортированными и без повторов.

    ``getaddrinfo`` отдаёт один адрес несколько раз (для TCP, UDP
    и raw-сокетов), в результате он должен остаться один.
    """
    infos = addrinfo("93.184.216.34", "1.2.3.4", "93.184.216.34",
                     "2606:2800:220:1::248")
    with patch("phishing_detector.network_checks.socket.getaddrinfo",
               return_value=infos) as getaddrinfo:
        result = resolve_host("example.com")
    assert result == ["1.2.3.4", "2606:2800:220:1::248", "93.184.216.34"]
    getaddrinfo.assert_called_once_with("example.com", None)


def test_resolve_host_single_ip():
    """Проверяет, что один адрес возвращается списком из одного элемента."""
    with patch("phishing_detector.network_checks.socket.getaddrinfo",
               return_value=addrinfo("10.0.0.1")):
        assert resolve_host("example.com") == ["10.0.0.1"]


@pytest.mark.parametrize("error", [
    socket.gaierror(socket.EAI_NONAME, "Name or service not known"),
    # так падает кодирование слишком длинного или кривого домена в IDNA
    UnicodeError("label too long"),
])
def test_resolve_host_not_found(error):
    """Проверяет, что ненайденный домен даёт ``NetworkCheckError``.

    Исходная ошибка должна сохраниться в ``__cause__``.

    Args:
        error (Exception): Ошибка, которую бросает ``getaddrinfo``.
    """
    with patch("phishing_detector.network_checks.socket.getaddrinfo",
               side_effect=error):
        with pytest.raises(NetworkCheckError) as info:
            resolve_host("no-such-domain.test")
    assert str(info.value) == "домен no-such-domain.test не найден в DNS"
    assert info.value.__cause__ is error


def test_resolve_host_other_errors_not_hidden():
    """Проверяет, что прочие ошибки сокета не выдаются за «домен не найден».

    Например, ``OSError`` без сети — это не отсутствие домена в DNS.
    """
    with patch("phishing_detector.network_checks.socket.getaddrinfo",
               side_effect=OSError("network is unreachable")):
        with pytest.raises(OSError, match="unreachable"):
            resolve_host("example.com")


@pytest.mark.parametrize("severity, triggered", [
    (0.0, False),
    (0.5, True),
    (0.7, True),
    (1.0, True),
])
def test_https_result(severity, triggered):
    """Проверяет, что результат собирается с ключом ``no_https``.

    Признак срабатывает при любой силе больше нуля, пояснение
    передаётся без изменений.

    Args:
        severity (float): Сила признака.
        triggered (bool): Ожидаемое значение ``triggered``.
    """
    result = _https_result(severity, "пояснение")
    assert result.key == "no_https"
    assert result.title == "Отсутствие HTTPS"
    assert result.triggered is triggered
    assert result.severity == severity
    assert result.details == "пояснение"
