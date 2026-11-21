"""Исключения, которыми обмениваются модули детектора."""


class PhishingDetectorError(Exception):
    """Базовое исключение для всех ошибок детектора."""


class InvalidURLError(PhishingDetectorError):
    """Введённая строка не является корректной ссылкой."""


class NetworkCheckError(PhishingDetectorError):
    """Сетевая проверка (WHOIS, SSL, переадресация) не удалась."""


class BlacklistError(PhishingDetectorError):
    """Не удалось загрузить или прочитать чёрный список."""


class ConfigError(PhishingDetectorError):
    """Некорректные параметры запуска или файл весов."""
