"""Последовательный запуск всех проверок и формирование отчёта.

Владелец: Участник 3. ТЗ: ТЗ/Участник 3 — blacklist, analyzer.md
"""

from dataclasses import dataclass, field

from phishing_detector import network_checks, static_checks, scoring
from phishing_detector.exceptions import BlacklistError, NetworkCheckError
from phishing_detector.models import CheckResult

NETWORK_TITLES = {
    "no_https": "Фактическая проверка HTTPS",
    "whois": "Возраст домена (WHOIS)",
    "ssl": "SSL-сертификат",
    "redirects": "Переадресация",
    "blacklist": "Открытые чёрные списки",
}


class Analyzer:
    """Запускает все проверки по очереди и считает итог."""

    def __init__(self, weights, blacklists=None, timeout=5.0,
                 offline=False):
        """Создаёт анализатор.

        Args:
            weights: Веса критериев: ключ → вес.
            blacklists: BlacklistManager или None (без чёрных списков).
            timeout: Тайм-аут сетевых запросов в секундах.
            offline: Если True, сетевые проверки не выполняются.
        """
        self.weights = weights
        self.blacklists = blacklists
        self.timeout = timeout
        self.offline = offline

    def analyze(self, raw_url, log=None):
        """Проверяет ссылку всеми проверками и считает итог.

        Args:
            raw_url: Ссылка, которую ввёл пользователь.
            log: Функция для сообщений в журнал.

        Returns:
            AnalysisReport: Итог проверки.

        Raises:
            InvalidURLError: Если ссылка некорректная.
        """
        if log is None:
            log = silent_log
        url = static_checks.normalize_url(raw_url)
        static_checks.extract_host(url)
        log(f"Начинаю проверку ссылки: {url}")
        log("— Статические проверки —")
        results = []
        for check in static_checks.STATIC_CHECKS:
            result = check(url)
            results.append(result)
            log(format_result(result))
        if self.offline:
            log("Сетевые проверки отключены (режим без сети)")
        else:
            log("— Проверки через сторонние сервисы —")
            for key, func in self.network_steps():
                result = self.run_network_step(key, func, url, log)
                log(format_result(result))
                merge_result(results, result)
        probability = scoring.compute_probability(results, self.weights)
        level, summary = scoring.verdict(probability)
        log(f"Итог: вероятность фишинга {probability:.0%}. {summary}")
        return AnalysisReport(url, results, probability, level, summary)

    def network_steps(self):
        """Возвращает сетевые проверки в порядке запуска.

        Returns:
            list[tuple]: Пары (ключ, функция проверки).
        """
        steps = [
            ("no_https", self.check_https),
            ("whois", network_checks.check_whois),
            ("ssl", self.check_ssl),
            ("redirects", self.check_redirects),
        ]
        if self.blacklists:
            steps.append(("blacklist", self.blacklists.check))
        return steps

    def run_network_step(self, key, func, url, log):
        """Запускает одну сетевую проверку, не давая ей уронить программу.

        Args:
            key: Ключ проверки, например "whois".
            func: Функция проверки.
            url: Проверяемая ссылка.
            log: Функция для сообщений в журнал.

        Returns:
            CheckResult: Результат проверки или «пропущено» при ошибке.
        """
        title = NETWORK_TITLES[key]
        log(f"Проверяю: {title}...")
        try:
            if key == "blacklist":
                return func(url, log=log)
            return func(url)
        except (NetworkCheckError, BlacklistError) as exc:
            return CheckResult(key, title, False, 0.0,
                               f"проверка пропущена ({exc})", skipped=True)

    def check_https(self, url):
        """Проверяет работу HTTPS с нашим тайм-аутом.

        Args:
            url: Ссылка со схемой.

        Returns:
            CheckResult: Результат критерия no_https.

        Raises:
            NetworkCheckError: Если сайт недоступен.
        """
        return network_checks.check_https_support(
            url, cert_func=self.fetch_certificate,
            redirect_func=self.follow_redirects)

    def fetch_certificate(self, host):
        """Получает сертификат сайта с нашим тайм-аутом.

        Args:
            host: Домен или IP-адрес сайта.

        Returns:
            dict: Сертификат сайта.

        Raises:
            NetworkCheckError: Если подключиться не удалось.
        """
        return network_checks.fetch_certificate(host, timeout=self.timeout)

    def follow_redirects(self, url):
        """Проходит переадресации с нашим тайм-аутом.

        Args:
            url: Ссылка со схемой.

        Returns:
            list[str]: Цепочка адресов от исходного до конечного.

        Raises:
            NetworkCheckError: Если открыть ссылку не удалось.
        """
        return network_checks.follow_redirects(url, timeout=self.timeout)

    def check_ssl(self, url):
        """Проверяет SSL-сертификат с нашим тайм-аутом.

        Args:
            url: Ссылка со схемой.

        Returns:
            CheckResult: Результат критерия ssl.

        Raises:
            NetworkCheckError: Если сертификат получить не удалось.
        """
        return network_checks.check_ssl_certificate(
            url, cert_func=self.fetch_certificate)

    def check_redirects(self, url):
        """Проверяет переадресацию с нашим тайм-аутом.

        Args:
            url: Ссылка со схемой.

        Returns:
            CheckResult: Результат критерия redirects.

        Raises:
            NetworkCheckError: Если открыть ссылку не удалось.
        """
        return network_checks.check_redirects(url, timeout=self.timeout)


def silent_log(message):
    """Журнал по умолчанию: никуда не пишет.

    Args:
        message: Текст сообщения (игнорируется).
    """


def format_result(result):
    """Превращает результат проверки в строку для журнала.

    Args:
        result: Результат одной проверки (CheckResult).

    Returns:
        str: Строка вида «[!] Название: пояснение».
    """
    if result.skipped:
        mark = "[?]"
    elif result.triggered:
        mark = "[!]"
    else:
        mark = "[OK]"
    return f"{mark} {result.title}: {result.details}"


def merge_result(results, result):
    """Добавляет результат в список, заменяя старый с тем же ключом.

    Фактическая проверка HTTPS заменяет предварительную по виду
    ссылки, чтобы признак «нет HTTPS» не считался дважды.

    Args:
        results: Список уже полученных результатов (CheckResult).
        result: Новый результат.

    Returns:
        list: Тот же список results после изменения.
    """
    for i in range(len(results)):
        if results[i].key == result.key:
            if not result.skipped:
                results[i] = result
            return results
    results.append(result)
    return results


@dataclass
class AnalysisReport:
    """Итог проверки одной ссылки.

    Attributes:
        url: Ссылка после нормализации.
        results: Результаты всех проверок.
        probability: Вероятность фишинга от 0 до 1.
        level: Уровень опасности: safe, suspicious или danger.
        summary: Итоговая фраза для пользователя.
    """

    url: str
    results: list[CheckResult] = field(default_factory=list)
    probability: float = 0.0
    level: str = "safe"
    summary: str = ""
