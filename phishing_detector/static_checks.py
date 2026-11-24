"""Статические проверки ссылки, не требующие обращения к сети.

Владелец: Участник 1. ТЗ: ТЗ/Участник 1 — static_checks, scoring.md
"""

from .exceptions import InvalidURLError
from urllib.parse import urlsplit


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
    """
    Достаёт хост (домен или IP) из ссылки.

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

    
    
    
    
