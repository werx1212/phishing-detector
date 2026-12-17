"""Проверка ссылки по открытым чёрным спискам фишинговых адресов.

Владелец: Участник 3. ТЗ: ТЗ/Участник 3 — blacklist, analyzer.md
"""
import time
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

import requests

from phishing_detector.exceptions import BlacklistError
from phishing_detector.models import CheckResult
from phishing_detector.network_checks import describe_request_error

FEEDS = {
    "OpenPhish": "https://openphish.com/feed.txt",
    "URLhaus": "https://urlhaus.abuse.ch/downloads/text_online/",
}

DEFAULT_TTL_HOURS = 6

DEFAULT_PORTS = {"http": 80, "https": 443}


def canonical_url(url: str) -> str:
    """Приводит ссылку к единому виду для сравнения со списками.

    Убирает лишние пробелы и '/' в конце, переводит сайт и схему
    в нижний регистр, убирает стандартный порт (нестандартный
    остаётся), выбрасывает фрагмент и сохраняет запрос.

    Args:
        url: Ссылка, которую нужно привести к единому виду.

    Returns:
        str: Ссылка в едином виде для дальнейшей работы с ней.

    Raises:
        BlacklistError: Если в ссылке некорректный порт
            или нет адреса сайта.
    """
    try:
        parts = urlsplit(url.strip())
        port = parts.port
    except ValueError as exc:
        raise BlacklistError(f"некорректная ссылка {url}") from exc
    host = parts.hostname
    if not host:
        raise BlacklistError(f"в ссылке нет адреса сайта: {url}")
    if ":" in host:
        host = "[" + host + "]"
    scheme = parts.scheme
    path = parts.path.rstrip('/')
    query = parts.query
    if port is None or port == DEFAULT_PORTS.get(scheme):
        return urlunsplit((scheme, host, path, query, ""))
    return urlunsplit((scheme, host + ':' + str(port), path, query, ""))


def parse_feed(text: str) -> set[str]:
    """Разбирает текст списка: одна ссылка на строку.

    Пустые строки и строки-комментарии (начинаются с ``#``) пропускаются.

    Args:
        text (str): Содержимое файла списка.

    Returns:
        set[str]: Множество нормализованных ссылок.
    """
    urls = set()
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            urls.add(canonical_url(line))
        except BlacklistError:
            continue
    return urls


class BlacklistManager:
    """Загружает, кэширует и проверяет открытые чёрные списки."""

    def __init__(self, cache_dir, ttl_hours=DEFAULT_TTL_HOURS,
                 timeout=10.0, feeds=None, session=None):
        """Создаёт менеджер чёрных списков.

        Args:
            cache_dir: Папка, где хранится кэш списков.
            ttl_hours: Через сколько часов кэш устаревает.
            timeout: Сколько секунд ждать ответа при загрузке.
            feeds: Свои списки вместо FEEDS (название → адрес).
            session: HTTP-сессия для загрузки.
        """
        self.cache_dir = Path(cache_dir)
        self.ttl_seconds = ttl_hours * 3600
        self.timeout = timeout
        self.feeds = dict(feeds or FEEDS)
        self.session = session or requests.Session()
        self._entries = {}
        self._hosts = {}

    def update_all(self, force=False, log=None):
        """Загружает все списки в память.

        Args:
            force: Скачать все списки заново, даже свежие.
            log: Функция, которой передаются сообщения о ходе загрузки.

        Returns:
            dict[str, int]: Название списка → число загруженных записей.
        """
        counts = {}
        for name in self.feeds:
            try:
                self.load(name, force=force)
            except BlacklistError as exc:
                if log:
                    log(f"Список {name} недоступен — {exc}")
                continue
            counts[name] = len(self._entries[name])
            if log:
                log(f"Список {name}: {counts[name]} записей")
        return counts

    def is_fresh(self, name):
        """Проверяет, не устарел ли кэш списка.

        Args:
            name: Название списка.

        Returns:
            True, если файл кэша есть и он моложе ttl_seconds.
        """
        path = self.cache_path(name)
        if not path.is_file():
            return False
        if time.time() - path.stat().st_mtime >= self.ttl_seconds:
            return False
        return True

    def download(self, name):
        """Скачивает список и сохраняет его в кэш.

        Args:
            name: Название списка из self.feeds.

        Returns:
            str: Текст скачанного списка.

        Raises:
            BlacklistError: Если скачать список не удалось или не
                удалось сохранить его в кэш.
        """
        url = self.feeds[name]
        try:
            response = self.session.get(url, timeout=self.timeout)
            response.raise_for_status()
        except requests.RequestException as exc:
            raise BlacklistError(
                f"не удалось скачать {name}: {describe_request_error(exc)}"
            ) from exc
        try:
            self.cache_dir.mkdir(parents=True, exist_ok=True)
            self.cache_path(name).write_text(response.text, encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            raise BlacklistError(
                f"не удалось сохранить список {name}: {exc}"
            ) from exc
        return response.text

    def load(self, name, force=False):
        """Загружает список в память, при необходимости скачав его.

        Если кэш устарел или force=True, список скачивается заново.
        Если скачать не удалось, используется старый кэш. Записи без
        пути и запроса означают, что плохой весь сайт: их хосты
        попадают в _hosts.

        Args:
            name: Название списка.
            force: Скачать заново, даже если кэш свежий.

        Returns:
            set[str]: Множество ссылок из списка.

        Raises:
            BlacklistError: Если скачать не удалось и кэша нет, или
                файл кэша не удалось прочитать.
        """
        path = self.cache_path(name)
        if force or not self.is_fresh(name):
            try:
                self.download(name)
            except BlacklistError:
                if not path.is_file():
                    raise
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            raise BlacklistError(
                f"не удалось прочитать кэш списка {name}: {exc}"
            ) from exc
        urls = parse_feed(text)
        self._entries[name] = urls
        hosts = set()
        for url in urls:
            parts = urlsplit(url)
            if not parts.path and not parts.query:
                hosts.add(parts.hostname)
        self._hosts[name] = hosts
        return urls

    def cache_path(self, name):
        """Возвращает путь к файлу кэша для списка.

        Args:
            name: Название списка.

        Returns:
            Path: Путь вида <cache_dir>/<название маленькими буквами>.txt.
        """
        return self.cache_dir / f"{name.lower()}.txt"

    def lookup(self, url):
        """Ищет ссылку в загруженных списках.

        Args:
            url: Ссылка для проверки.

        Returns:
            list[str]: Названия списков, где нашлась ссылка или весь
            её сайт.

        Raises:
            BlacklistError: Если ссылка некорректная.
        """
        url = canonical_url(url)
        host = urlsplit(url).hostname
        found = []
        for name in self._entries:
            if url in self._entries[name] or host in self._hosts[name]:
                found.append(name)
        return found

    def check(self, url, log=None):
        """Проверяет ссылку по чёрным спискам для анализатора.

        Если списки ещё не загружены, сначала загружает их.

        Args:
            url: Ссылка для проверки.
            log: Функция, которой передаются сообщения о ходе загрузки.

        Returns:
            CheckResult: Результат критерия blacklist.

        Raises:
            BlacklistError: Если ни один список загрузить не удалось.
        """
        if not self._entries:
            self.update_all(log=log)
        if not self._entries:
            raise BlacklistError("чёрные списки недоступны: нет сети и кэша")
        found = self.lookup(url)
        if found:
            return CheckResult("blacklist", "Чёрные списки", True, 1.0,
                               "Ссылка найдена в списках: "
                               + ", ".join(found))
        return CheckResult("blacklist", "Чёрные списки", False, 0.0,
                           "В списках не найдена ("
                           + ", ".join(self._entries) + ")")
