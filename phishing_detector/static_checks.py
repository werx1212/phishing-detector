"""Статические проверки ссылки, не требующие обращения к сети.

Владелец: Участник 1. ТЗ: ТЗ/Участник 1 — static_checks, scoring.md
"""
import ipaddress
from urllib.parse import urlsplit
from phishing_detector.exceptions import InvalidURLError
from phishing_detector.models import CheckResult

SUSPICIOUS_LENGTH = 75
DANGEROUS_LENGTH = 100 
MAX_HYPHENS = 3
HOMOGLYPHS = {
    "0": "o",
    "1": "l",
    "3": "e",
    "4": "a",
    "5": "s",
    "7": "t",
    "8": "b",
    "@": "a",
    "$": "s"
}
KNOWN_BRANDS = ("google", "gmail", "youtube", "apple", "icloud", 
                "microsoft","outlook", "office", "paypal", "amazon", 
                "facebook", "instagram", "whatsapp", "telegram", 
                "netflix", "steam", "steamcommunity", "yandex", "mail", 
                "vk", "ok", "sberbank", "sber", "tinkoff", "tbank", 
                "vtb", "alfabank", "gosuslugi", "ozon", "wildberries", 
                "avito", "github", "binance", "coinbase")


def normalize_url(raw_url):

    """Делает из того, что ввёл пользователь, ссылку, которую можно разобрать.

    Args: 
        raw_url (str): ссылка, введённая пользователем.

    Returns:
        str: ссылка нужного формата в виде строки.

    Raises:
        InvalidURLError: введённая строка не является корректной ссылкой.
    """
    if isinstance(raw_url, str):

        raw_url = raw_url.strip()
        if raw_url != '':

            for symbol in raw_url:

                if symbol.isspace():
                    raise InvalidURLError("Пробел внутри")

            if "://" not in raw_url:                        
                raw_url = "http://" + raw_url
                
            return raw_url 
                                     
        else: 
            raise InvalidURLError("Ссылка не введена")        
    else: 
        raise InvalidURLError("Некорректная ссылка")


def extract_host(url) -> str:
    """Достаёт хост (домен или IP) из ссылки.

    Args: 
        url (str): ссылка, введённая пользователем.

    Returns:
        str: домен в нижнем регистре.

    Raises:
        InvalidURLError: введённая строка не является корректной ссылкой.
    """
    try:
        host = urlsplit(url).hostname

    except ValueError:
        raise InvalidURLError("Разбор ссылки не удался") 

    if urlsplit(url).scheme not in ("http", "https"):     
        raise InvalidURLError("Схема не https или http")
        
    if host is None:
            raise InvalidURLError("В ссылке не указан домен")

    return host.lower()


def _parse_ip(host):
    """Понимает, является ли домен IP-адресом, в том числе в скрытой записи.
    
    Args: 
        host (str): ссылка, введённая пользователем.
    
    Returns:
        IPv4Address | IPv6Address | None: IPv4Address, IPv6Address или None.
    """
    try:
        ipp = ipaddress.ip_address(host)
        return ipp
    
    except ValueError:
        pass

    try:
        if host.startswith("0x"):
            ip = int(host, 16)
        else:
            ip = int(host) 

    except ValueError:
        return None

    try:
        ipv4 = ipaddress.IPv4Address(ip)
        return ipv4
    
    except ValueError:
        return None


def check_ip_address(url):
    """Проверяет наличие IP-адреса вместо домена.
        
    Args: 
        url (str): ссылка, введённая пользователем.
        
    Returns:
        объект - CheckResult, ключ - ip_address.
    """
    host = extract_host(url)
    domain = _parse_ip(host)

    if domain is None:
        return CheckResult(
            key = "ip_address",
            title = "IP-адрес вместо домена",
            triggered = False,
            severity = 0.0,
            details = f"Используется доменное имя: {host}")
    
    else:
        return CheckResult(
            key = "ip_address",
            title = "IP-адрес вместо домена",
            triggered = True,
            severity = 1.0,
            details = f"Вместо домена указан IP-адрес: {host}")


def check_url_length(url):
    """Проверяет длину ссылки.
            
    Args: 
        url (str): ссылка, введённая пользователем.
            
    Returns:
        объект - CheckResult, ключ - url_length.
    """
    length = len(url)

    if length > DANGEROUS_LENGTH:
        return CheckResult(
            key = "url_length",
            title = "Длина ссылки",
            triggered = True,
            severity = 1.0,
            details = f"Длина: {length}, норма до 75")
    
    elif length > SUSPICIOUS_LENGTH:
        return CheckResult(
            key = "url_length",
            title = "Длина ссылки",
            triggered = True,
            severity = 0.5,
            details = f"Длина: {length}, норма до 75")
    
    else:
        return CheckResult(
            key = "url_length",
            title = "Длина ссылки",
            triggered = False,
            severity = 0.0,
            details = f"Длина: {length}, норма")


def check_hyphens_punycode(url):
    """Ищет в домене много дефисов и punycode.
                
    Args: 
        url (str): ссылка, введённая пользователем.
                
    Returns:
        объект - CheckResult, ключ - hyphens.
    """
    found = []
    host = extract_host(url)
    m = host.split(".")
    h_count = 0
    severity = 0.0

    for el in m:
        if el.startswith("xn--"):
            found.append(f"Обнаружена метка punycode: {el}")
            el = el[4:]
            severity = 1.0

        h_count += el.count("-")

    if h_count >= MAX_HYPHENS:
        found.append(f"Обнаружено большое количество дефисов: {h_count}")
        severity = max(severity, 0.7)

    if severity > 0.0:        
        return CheckResult(
            key = "hyphens",
            title = "Дефисы и punycode",
            triggered = True,
            severity = severity,
            details = ";".join(found))
    
    else:
        return CheckResult(
            key = "hyphens",
            title = "Дефисы и punycode",
            triggered = False,
            severity = severity,
            details = "Ничего подозрительного не обнаружено")


def check_https(url):
    """Предварительно проверяет, написано ли "https://".
                    
    Args: 
        url (str): ссылка, введённая пользователем.
                    
    Returns:
        объект - CheckResult, ключ - no_https.
    """ 
    extract_host(url)
    scheme = urlsplit(url).scheme

    if scheme != "https":
        return CheckResult(
            key = "no_https",
            title = "Проверка https",
            triggered = True,
            severity = 1.0,
            details = f"По виду ссылки: используется {scheme}, а не https")
    
    else:
        return CheckResult(
            key = "no_https",
            title = "Проверка https",
            triggered = False,
            severity = 0.0,
            details = f"По виду ссылки: используется {scheme}")


def replace_homoglyphs(text) -> str:
    """Каждый символ строки заменяет по словарю HOMOGLYPHS
                        
    Args: 
        text(str): строка, в которой нужно заменить символы-гомоглифы.
                        
    Returns:
        str: строка с заменёнными символами.
    """ 
    new_text = ""

    for symbol in text:

        if symbol in HOMOGLYPHS:
            new_text += HOMOGLYPHS[symbol]

        else:
            new_text += symbol

    return new_text


def _mixed_scripts(label) -> bool:
    """Проверяет, есть ли в метке и латинские, и нелатинские буквы.
                            
    Args: 
        label(str): строка, в которой идет проверка букв.
                            
    Returns:
        bool: True или False.
    """ 
    eng = False
    no_eng = False

    for symbol in label:

        if symbol.isalpha():
        
            if symbol.isascii():
                eng = True
                
            else: 
                no_eng = True

    return eng and no_eng


def _decode_label(label) -> str:
    """Декодирует Punycode.
                                
    Args: 
        label(str): метка домена.
                                
    Returns:
        str: декодированная метка или исходная, если декодирование не удалось.
    """ 
    if label.startswith("xn--"):

        try:
            return label.encode("ascii").decode("idna")
        
        except UnicodeError:
            return label

    return label


def check_homoglyphs(url):
    """Ищет подмену символов в домене.
                        
    Args: 
        url (str): ссылка, введённая пользователем.
                        
    Returns:
        объект - CheckResult, ключ - homoglyphs.
    """ 
    host = extract_host(url)
    is_it_ip = _parse_ip(host)
    
    if is_it_ip:
        return CheckResult(
            key = "homoglyphs",
            title = "Проверка гомоглифов",
            triggered = False,
            severity = 0.0,
            details = "Проверка не нужна")
    
    label = host.split(".")
    find = []

    for l in label:

        dec = _decode_label(l)

        if _mixed_scripts(dec) is True:
            find.append(f"Найдено смешение букв в {dec}")
            continue
        else:
            dec = dec.split("-")

        for word in dec:

            hm = replace_homoglyphs(word)

            if hm in KNOWN_BRANDS:

                if hm != word:
                    find.append(f"{word} похоже на {hm}")

    ff = '; '.join(find)

    if find != []:
        return CheckResult(
            key = "homoglyphs",
            title = "Проверка гомоглифов",
            triggered = True,
            severity = 1.0,
            details = f"{ff}")
    else:
        return CheckResult(
            key = "homoglyphs",
            title = "Проверка гомоглифов",
            triggered = False,
            severity = 0.0,
            details = "Подозрительные совпадения отсутствуют")

STATIC_CHECKS = (check_ip_address, check_url_length, 
                check_hyphens_punycode, check_https, check_homoglyphs)

def run_static_checks(url):
    """Вызывает по очереди все функции из STATIC_CHECKS 
    и возвращает список результатов.
                            
    Args: 
        url (str): ссылка, введённая пользователем.
                            
    Returns:
        5 объектов - CheckResult, ключи - `["ip_address", "url_length", 
        "hyphens", "no_https", "homoglyphs"]`.
    """ 
    ch_r = []
    normal = normalize_url(url)

    for checks in STATIC_CHECKS:

        watch = checks(normal)

        ch_r.append(watch)

    return ch_r