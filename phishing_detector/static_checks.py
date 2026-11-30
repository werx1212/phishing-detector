"""Статические проверки ссылки, не требующие обращения к сети.

Владелец: Участник 1. ТЗ: ТЗ/Участник 1 — static_checks, scoring.md
"""

from phishing_detector.exceptions import InvalidURLError
from urllib.parse import urlsplit
from phishing_detector.models import CheckResult
import ipaddress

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
<<<<<<< HEAD
        raise InvalidURLError("Разбор ссылки не удался") 
=======
            raise InvalidURLError("Разбор ссылки не удался") 
>>>>>>> 66120dde8da99cf025e998deb4f786b19dbe46c7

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
<<<<<<< HEAD
    """
    try:
        ip = ipaddress.ip_address(host)
        return ip
    
    except ValueError:
        pass
=======
       
    Raises:
        InvalidURLError: введённая строка не является корректной ссылкой.
    """
    try:
        ipaddress.ip_address(host)
        return ipaddress.ip_address(host)
    
    except ValueError:
         pass
>>>>>>> 66120dde8da99cf025e998deb4f786b19dbe46c7

    try:
        if host.startswith("0x"):
            ip = int(host, 16)
        else:
<<<<<<< HEAD
            ip = int(host) 

=======
            ip = int(host)
        
>>>>>>> 66120dde8da99cf025e998deb4f786b19dbe46c7
    except ValueError:
        return None

    try:
<<<<<<< HEAD
        ipv4 = ipaddress.IPv4Address(ip)
        return ipv4
=======
        ipaddress.IPv4Address(ip)
        return ipaddress.IPv4Address(ip)
>>>>>>> 66120dde8da99cf025e998deb4f786b19dbe46c7
    
    except ValueError:
        return None