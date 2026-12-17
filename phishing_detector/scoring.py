"""Веса критериев и расчёт вероятности того, что ссылка фишинговая.

Владелец: Участник 1. ТЗ: ТЗ/Участник 1 — static_checks, scoring.md

Формула «шумного ИЛИ»

P = 1 - (1 - (w1 * s1)) * (1 - (w2 * s2)) * ... * (1 - (wn * sn))

'w' — вес критерия, 's' — severity.

Учитываются только сработавшие и не пропущенные.
Каждый множитель от 0 до 1, поэтому P никогда не выйдет за 100 %.
Смысл: «вероятность, что ни один признак не врёт», вычтенная из единицы.
"""
import json
from pathlib import Path
from phishing_detector.exceptions import ConfigError

DEFAULT_WEIGHTS = {
    "ip_address": 0.60,
    "url_length": 0.20,
    "hyphens": 0.35,
    "no_https": 0.25,
    "homoglyphs": 0.75,
    "whois": 0.45,
    "ssl": 0.30,
    "redirects": 0.30,
    "blacklist": 0.95
}
VERDICTS = (
    (0.70, "danger", "Высокая вероятность фишинга! Не переходите по ссылке."),
    (0.40, "warning", "Ссылка подозрительная, будьте осторожны."),
    (0.15, "caution", "Есть незначительные признаки риска."),
    (0.00, "safe", "Явных признаков фишинга не найдено.")
)


def validate_weights(weights):
    """Проверяет пользовательские веса на корректность.

    Args:
        weights (dict): словарь с пользовательскими изменениями весов.
    
    Returns:
        dict[str, float]: таблица: значения по умолчанию,
            дополненные переданными весами.

    Raises:
        ConfigError: словарь или его содержимое некорректны.
    """
    if not isinstance(weights, dict):
        raise ConfigError("Переданное не является словарем")

    result = DEFAULT_WEIGHTS.copy()

    for key, value in weights.items():

        if key not in result:
            raise ConfigError(f"Неизвестный критерий в весах: {key}")

        if not isinstance(value, (float, int)) or isinstance(value, bool):
            raise ConfigError(f"Значение критерия {key} не число")
        
        if not 0.0 <= value <= 1.0:
            raise ConfigError(f"Значение критерия {key} за пределами границы")
        
        result[key] = float(value)

    return result


def load_weights(path=None):
    """Загружает веса критериев из JSON-файла.

    Args:
        path (str | pathlib.Path, optional): путь к файлу,
            если не задан, возвращаются веса по умолчанию.

    Returns:
        dict[str, float]: таблица весов.

    Raises:
        ConfigError: файл не найден, повреждён или содержит
            некорректные веса.
    """
    if path is None:
        return dict(DEFAULT_WEIGHTS)
    
    try:
        text = Path(path).read_text(encoding="utf-8")

    except (OSError, UnicodeDecodeError) as exc:
        raise ConfigError(f"Не удалось прочитать файл весов: {exc}") from exc
    
    try:
        data = json.loads(text)
    
    except json.JSONDecodeError as exc:
        raise ConfigError(f"Файл весов не является JSON: {exc}") from exc
    
    return validate_weights(data)


def compute_probability(results, weights=None):
    """Вычисляет вероятность того, что ссылка фишинговая.

    Args:
        results (list[CheckResult]): результаты проверок.
        weights (dict, optional): таблица весов.

    Returns:
        float: вероятность от 0.0 до 1.0.

    Raises:
        ConfigError: для критерия нет веса.
    """
    if weights is None:
        weights = DEFAULT_WEIGHTS

    safe_part = 1.0

    for result in results:

        if result.skipped or not result.triggered:
            continue

        if result.key not in weights:
            raise ConfigError(f"Для критерия {result.key} не задан вес")
        
        severity = min(max(result.severity, 0.0), 1.0)
        safe_part *= 1.0 - weights[result.key] * severity

    return 1.0 - safe_part


def contribution(result, weights=None):
    """Вычисляет вклад одного критерия в итоговую оценку.

    Args:
        result (CheckResult): результат проверки.
        weights (dict, optional): таблица весов.

    Returns:
        float: произведение веса на силу признака (0, если признак
            не сработал или проверка пропущена).
    """
    if weights is None:
        weights = DEFAULT_WEIGHTS
    
    if result.skipped or not result.triggered:
        return 0.0

    severity = min(max(result.severity, 0.0), 1.0)

    return weights.get(result.key, 0.0) * severity


def verdict(probability):
    """Подбирает словесный вывод для вероятности.

    Args:
        probability (float): вероятность от 0 до 1.

    Returns:
        tuple[str, str]: уровень риска ("danger", "warning",
            "caution", "safe") и текст для пользователя.

    Raises:
        ConfigError: вероятность вне диапазона [0, 1].
    """
    if not 0.0 <= probability <= 1.0:
        raise ConfigError(f"Вероятность вне диапазона: {probability}")
    
    for threshold, level, text in VERDICTS:

        if probability >= threshold:
            return level, text