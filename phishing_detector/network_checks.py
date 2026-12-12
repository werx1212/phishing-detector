"""Проверки ссылки через сторонние сервисы (WHOIS, SSL, переадресации, HTTPS).

Модуль узнаёт возраст домена через WHOIS, читает SSL-сертификат сайта
и проверяет переадресации.

Владелец: Участник 2.
"""

import socket
import ssl
from datetime import datetime, timezone
from urllib.parse import urlsplit

import requests

from phishing_detector.exceptions import NetworkCheckError
from phishing_detector.models import CheckResult
from phishing_detector.static_checks import extract_host

#: Возраст домена в днях, младше которого домен считается очень молодым.
YOUNG_DOMAIN_DAYS = 180

#: Возраст домена в днях, младше которого домен считается новым.
NEW_DOMAIN_DAYS = 365

#: Возраст сертификата в днях, младше которого он считается свежим.
FRESH_CERT_DAYS = 30

#: Сколько переадресаций допустимо до того, как это станет подозрительным.
MAX_REDIRECTS = 2

#: Бесплатные центры сертификации (ищутся как подстрока в названии эмитента).
FREE_ISSUERS = ("let's encrypt", "zerossl", "cpanel", "buypass")

#: Зоны второго уровня, где домен регистрируется на третьем уровне, а не на втором.
SECOND_LEVEL_ZONES = {
    "co.uk", "org.uk", "ac.uk", "com.ru", "net.ru", "org.ru", "msk.ru",
    "spb.ru", "com.ua", "com.br", "com.au", "co.jp", "com.cn", "com.tr"
}


def registered_domain(host):
    """Получает из полного хоста домен, который покупают у регистратора.

    Нужен для WHOIS и для сравнения доменов при переадресации.
    Например, ``login.example.com`` → ``example.com``,
    ``a.b.example.co.uk`` → ``example.co.uk``.

    Args:
        host (str): Полное имя хоста.

    Returns:
        str: Регистрируемый домен в нижнем регистре.
    """
    labels = host.lower().strip(".").split(".")
    if len(labels) >= 3 and ".".join(labels[-2:]) in SECOND_LEVEL_ZONES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def _first_date(value):
    """Достаёт одну дату из ответа WHOIS.

    Разные серверы WHOIS могут вернуть сразу несколько дат,
    поэтому из списка берётся самая ранняя. Дата без часового
    пояса считается датой в UTC.

    Args:
        value (datetime | list | tuple | None): Значение поля
            ``creation_date`` из ответа WHOIS.

    Returns:
        datetime | None: Дата с часовым поясом или ``None``,
        если даты в ответе нет.
    """
    if isinstance(value, (list, tuple)):
        dates = [item for item in value if isinstance(item, datetime)]
        value = min(dates) if dates else None
    if not isinstance(value, datetime):
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo = timezone.utc)
    return value


def _default_whois(domain):
    """Запрашивает WHOIS для домена через библиотеку python-whois.

    Библиотека импортируется внутри функции, чтобы программа запускалась
    и тесты проходили даже без неё.

    Args:
        domain (str): Регистрируемый домен.

    Returns:
        object: Ответ python-whois с полями ``creation_date``,
        ``registrar`` и другими.

    Raises:
        NetworkCheckError: Библиотека не установлена или
            WHOIS-сервер не ответил.
    """
    try:
        import whois
    except ImportError as exc:
        raise NetworkCheckError("Не установлена библиотека python-whois") from exc
    try:
        return whois.whois(domain)
    except Exception as exc:
        raise NetworkCheckError(f"WHOIS-сервер не ответил ({exc})") from exc


def check_whois(url, whois_func=None, now=None):
    """Оценивает возраст домена по данным WHOIS.

    Молодые домены часто используются для фишинга: домен младше
    ``YOUNG_DOMAIN_DAYS`` дней даёт силу признака 1.0, младше
    ``NEW_DOMAIN_DAYS`` дней даёт 0.5, более старый даёт 0.0.

    Args:
        url (str): Проверяемая ссылка.
        whois_func (callable, optional): Функция запроса WHOIS, принимает
            домен и возвращает ответ с полями ``creation_date`` и
            ``registrar``. По умолчанию ``_default_whois``; в тестах
            подменяется, чтобы не ходить в сеть.
        now (datetime, optional): Текущий момент с часовым поясом.
            По умолчанию текущее время в UTC; в тестах задаётся вручную.

    Returns:
        CheckResult: Результат с ключом ``"whois"``, силой признака
        и пояснением с датой регистрации, возрастом и регистратором.

    Raises:
        NetworkCheckError: WHOIS не ответил или не сообщил
            дату регистрации домена.
    """
    host = extract_host(url)
    domain = registered_domain(host)
    whois_func = whois_func or _default_whois
    now = now or datetime.now(timezone.utc)
    record = whois_func(domain)
    created = _first_date(getattr(record, "creation_date", None))
    if created is None:
        raise NetworkCheckError(f"WHOIS не сообщает дату регистрации домена {domain}")
    age_days = (now - created).days
    registrar = getattr(record, "registrar", None) or "неизвестен"
    details = (f"Домен {domain} зарегистрирован {created:%d.%m.%Y} "
                 f"({age_days} дн. назад), регистратор: {registrar}")
    if age_days < YOUNG_DOMAIN_DAYS:
        severity = 1.0
    elif age_days < NEW_DOMAIN_DAYS:
        severity = 0.5
    else:
        severity = 0.0
    return CheckResult("whois", "Возраст домена (WHOIS)", severity > 0,
                        severity, details)


def fetch_certificate(host, port=443, timeout=5.0):
    """Подключается к сайту по TLS и получает его SSL-сертификат.

    Ошибка проверки сертификата пробрасывается как есть, без обёртки:
    это сам по себе признак фишинга, и вызывающий код обрабатывает
    его отдельно. Остальные сетевые ошибки превращаются в
    ``NetworkCheckError``.

    Args:
        host (str): Имя хоста сайта.
        port (int, optional): Порт HTTPS. По умолчанию 443.
        timeout (float, optional): Таймаут подключения в секундах.
            По умолчанию 5.0.

    Returns:
        dict: Сертификат в формате ``ssl.SSLSocket.getpeercert()``
        с полями ``issuer``, ``notBefore``, ``notAfter`` и другими.

    Raises:
        ssl.SSLCertVerificationError: Сертификат не прошёл проверку
            (просрочен, самоподписан, выдан на другой домен).
        NetworkCheckError: Не удалось подключиться или установить
            TLS-соединение.
    """
    context = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=host) as tls:
                return tls.getpeercert()
    except ssl.SSLCertVerificationError:
        raise
    except (OSError, ssl.SSLError) as exc:
        reason = getattr(exc, "strerror", None) or type(exc).__name__
        raise NetworkCheckError(f"не удалось подключиться к {host}:{port} по HTTPS ({reason})") from exc


def _issuer_name(cert):
    """Извлекает название организации-эмитента из сертификата.

    Поле ``issuer`` сертификата — кортеж RDN, каждый из которых состоит
    из пар ``(имя_атрибута, значение)``, например
    ``((("countryName", "US"),), (("organizationName", "Let's Encrypt"),))``.
    Функция собирает все пары в словарь и выбирает название эмитента.
    Если атрибут встречается несколько раз, берётся последнее значение.

    Args:
        cert (dict): Сертификат из :func:`fetch_certificate`
            (формат :meth:`ssl.SSLSocket.getpeercert`).

    Returns:
        str: ``organizationName`` эмитента; если его нет или он пустой —
        ``commonName``; если нет и его — строка ``"?"``.
    """
    fields = {}
    for rdn in cert.get("issuer", ()):
        for name, value in rdn:
            fields[name] = value
    return fields.get("organizationName") or fields.get("commonName", "?")

def check_ssl_certificate(url, cert_func=None, now=None):
    """Проверяет эмитента и дату выдачи SSL-сертификата сайта.

    Args:
        url (str): Ссылка со схемой.
        cert_func (callable, optional): Функция ``host -> сертификат``;
            по умолчанию :func:`fetch_certificate`.
        now (datetime, optional): Текущее время (для тестов).

    Returns:
        CheckResult: Результат критерия ``ssl``. Недействительный
        сертификат даёт силу 1.0; сертификат младше 30 дней — 0.6;
        бесплатный эмитент добавляет 0.3.

    Raises:
        NetworkCheckError: Если сервер недоступен по HTTPS.
    """
    host = extract_host(url)
    cert_func = cert_func or fetch_certificate
    now = now or datetime.now(timezone.utc)
    try:
        cert = cert_func(host)
    except ssl.SSLCertVerificationError as exc:
        return CheckResult("ssl", "SSL-сертификат", True, 1.0,
                           f"Сертификат недействителен: {exc.verify_message}")
    issuer = _issuer_name(cert)
    try:
        issued_ts = ssl.cert_time_to_seconds(cert["notBefore"])
    except (KeyError, ValueError) as exc:
        raise NetworkCheckError("В сертификате нет даты выдачи") from exc
    issued = datetime.fromtimestamp(issued_ts, timezone.utc)
    age_days = (now - issued).days
    severity = 0.0
    notes = []
    if age_days < FRESH_CERT_DAYS:
        severity += 0.6
        notes.append("сертификат выдан недавно")
    if any(name in issuer.lower() for name in FREE_ISSUERS):
        severity += 0.3
        notes.append("бесплатный эмитент")
    details = (f"Эмитент: {issuer}, выдан {issued:%d.%m.%Y} "
               f"({age_days} дн. назад)")
    if notes:
        details += " — " + ", ".join(notes)
    return CheckResult("ssl", "SSL-сертификат", severity > 0,
                       min(severity, 1.0), details)

def describe_request_error(exc):
    """Переводит ошибку библиотеки ``requests`` в понятный текст.

    Args:
        exc (requests.RequestException): Возникшая ошибка.

    Returns:
        str: Короткое описание причины на русском языке.
    """
    if isinstance(exc, requests.Timeout):
        return "истёк тайм-аут ожидания ответа"
    if isinstance(exc, requests.exceptions.SSLError):
        return "ошибка защищённого соединения"
    if isinstance(exc, requests.ConnectionError):
        return "не удалось соединиться с сервером"
    if isinstance(exc, requests.HTTPError) and exc.response is not None:
        return f"сервер вернул код {exc.response.status_code}"
    return type(exc).__name__


def describe_request_error(exc):
    """Переводит ошибку библиотеки ``requests`` в понятный текст.

    Args:
        exc (requests.RequestException): Возникшая ошибка.

    Returns:
        str: Короткое описание причины на русском языке.
    """
    if isinstance(exc, requests.Timeout):
        return "истёк тайм-аут ожидания ответа"
    if isinstance(exc, requests.exceptions.SSLError):
        return "ошибка защищённого соединения"
    if isinstance(exc, requests.ConnectionError):
        return "не удалось соединиться с сервером"
    if isinstance(exc, requests.HTTPError) and exc.response is not None:
        return f"сервер вернул код {exc.response.status_code}"
    return type(exc).__name__


def follow_redirects(url, timeout=5.0, session=None):
    """Открывает ссылку и возвращает цепочку переадресаций.

    Args:
        url (str): Ссылка со схемой.
        timeout (float): Тайм-аут запроса в секундах.
        session (requests.Session, optional): Сессия для запросов.

    Returns:
        list[str]: Адреса по порядку: исходный, промежуточные, конечный.

    Raises:
        NetworkCheckError: Если сайт не ответил или переадресаций
            слишком много.
    """
    session = session or requests.Session()
    headers = {"User-Agent": "Mozilla/5.0 (PhishingDetector)"}
    try:
        response = session.get(url, timeout=timeout, allow_redirects=True,
                               headers=headers, stream=True)
        response.close()
    except requests.TooManyRedirects as exc:
        raise NetworkCheckError("бесконечная цепочка переадресаций") from exc
    except requests.RequestException as exc:
        raise NetworkCheckError(
            f"сайт не ответил: {describe_request_error(exc)}") from exc
    return [item.url for item in response.history] + [response.url]


def check_redirects(url, timeout=5.0, session=None):
    """Проверяет, перенаправляет ли ссылка на другой сайт.

    Args:
        url (str): Ссылка со схемой.
        timeout (float): Тайм-аут запроса в секундах.
        session (requests.Session, optional): Сессия для запросов.

    Returns:
        CheckResult: Результат критерия ``redirects``. Переход на другой
        домен даёт силу 1.0, больше двух переходов в пределах домена —
        0.5.

    Raises:
        NetworkCheckError: Если сайт недоступен.
    """
    chain = follow_redirects(url, timeout=timeout, session=session)
    hops = len(chain) - 1
    start = registered_domain(extract_host(url))
    final_host = urlsplit(chain[-1]).hostname or ""
    final = registered_domain(final_host)
    if hops == 0:
        return CheckResult("redirects", "Переадресация", False, 0.0,
                           "Переадресации нет")
    route = " → ".join(chain)
    if final != start:
        return CheckResult("redirects", "Переадресация", True, 1.0,
                           f"Перенаправляет на другой домен {final}: {route}")
    severity = 0.5 if hops > MAX_REDIRECTS else 0.0
    return CheckResult("redirects", "Переадресация", severity > 0, severity,
                       f"Переходов в пределах домена: {hops}: {route}")


def resolve_host(host):
    """Проверяет, что имя хоста существует в DNS.

    Args:
        host (str): Имя хоста или IP-адрес.

    Returns:
        list[str]: IP-адреса хоста.

    Raises:
        NetworkCheckError: Если хост не найден в DNS.
    """
    try:
        infos = socket.getaddrinfo(host, None)
    except (socket.gaierror, UnicodeError) as exc:
        raise NetworkCheckError(f"домен {host} не найден в DNS") from exc
    return sorted({info[4][0] for info in infos})


def _https_result(severity, details):
    """Создаёт результат критерия ``no_https``.

    Args:
        severity (float): Сила признака от 0 до 1.
        details (str): Пояснение для пользователя.

    Returns:
        CheckResult: Результат фактической проверки HTTPS.
    """
    return CheckResult("no_https", "Отсутствие HTTPS", severity > 0,
                       severity, details)


def check_https_support(url, cert_func=None, resolver=None,
                        redirect_func=None):
    """Проверяет по факту, работает ли сайт по HTTPS.

    Программа подключается к порту 443 и проверяет сертификат, а затем
    открывает ссылку и смотрит, по какому протоколу открылась конечная
    страница (с учётом переадресаций).

    Args:
        url (str): Ссылка со схемой.
        cert_func (callable, optional): Функция ``host -> сертификат``;
            по умолчанию :func:`fetch_certificate`.
        resolver (callable, optional): Функция проверки DNS; по
            умолчанию :func:`resolve_host`.
        redirect_func (callable, optional): Функция ``url -> цепочка
            адресов``; по умолчанию :func:`follow_redirects`.

    Returns:
        CheckResult: Результат критерия ``no_https``. Сайт без HTTPS или
        с недействительным сертификатом даёт силу 1.0, переход с HTTPS
        на HTTP — 0.7, ссылка по HTTP на сайт с рабочим HTTPS — 0.5.

    Raises:
        NetworkCheckError: Если домен не существует, и проверить HTTPS
            невозможно.
    """
    host = extract_host(url)
    (resolver or resolve_host)(host)
    try:
        (cert_func or fetch_certificate)(host)
    except ssl.SSLCertVerificationError as exc:
        return _https_result(1.0, "HTTPS не работает: сертификат не "
                                  f"прошёл проверку ({exc.verify_message})")
    except NetworkCheckError:
        return _https_result(1.0, "Сайт не принимает HTTPS-соединения "
                                  "(порт 443 недоступен)")
    start_scheme = urlsplit(url).scheme.lower()
    try:
        chain = (redirect_func or follow_redirects)(url)
        final_scheme = urlsplit(chain[-1]).scheme.lower()
    except NetworkCheckError:
        final_scheme = start_scheme
    if final_scheme == "https":
        if start_scheme == "http":
            return _https_result(0.0, "Сайт работает по HTTPS и сам "
                                      "переводит с HTTP на HTTPS")
        return _https_result(0.0, "Соединение по HTTPS установлено, "
                                  "сертификат действителен")
    if start_scheme == "https":
        return _https_result(0.7, "Сайт перенаправляет с HTTPS на "
                                  "незащищённый HTTP")
    return _https_result(0.5, "Сайт поддерживает HTTPS, но страница "
                              "открывается по незащищённому HTTP")
