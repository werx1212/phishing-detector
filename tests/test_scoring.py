"""Тесты модуля scoring.

Владелец: Участник 1.
"""
import json
import pytest
from phishing_detector.scoring import (
    DEFAULT_WEIGHTS,
    validate_weights,
    load_weights,
    compute_probability,
    contribution,
    verdict
)
from phishing_detector.exceptions import ConfigError
from phishing_detector.models import CheckResult


def test_validate_weights_overrides_defaults():
    """Проверяет замену пользовательского веса 
    при сохранении остальных стандартных весов."""
    res = validate_weights({"ssl": 0.5})
    assert res["ssl"] == 0.5
    assert len(res) == len(DEFAULT_WEIGHTS)
    assert res is not DEFAULT_WEIGHTS
    assert DEFAULT_WEIGHTS["ssl"] == 0.30


def test_validate_weights_rejects_bad():
    """Проверяет ошибки при передаче неправильных весов."""
    with pytest.raises(ConfigError):
        validate_weights([])

    with pytest.raises(ConfigError):
        validate_weights({"unknown": 0.5})

    with pytest.raises(ConfigError):
        validate_weights({"ssl": 2})

    with pytest.raises(ConfigError):
        validate_weights({"ssl": -0.1})

    with pytest.raises(ConfigError):
        validate_weights({"ssl": "high"})

    with pytest.raises(ConfigError):
        validate_weights({"ssl": True})



def test_load_weights_default():
    """Проверяет загрузку стандартных весов без файла."""
    res = load_weights()
    assert res == DEFAULT_WEIGHTS
    assert res is not DEFAULT_WEIGHTS


def test_load_weights_from_file(tmp_path):
    """Проверяет загрузку весов из JSON-файла."""
    file = tmp_path / "weights.json"

    file.write_text(
        json.dumps({"ssl": 0.5}),
        encoding="utf-8"
    )

    res = load_weights(file)
    assert res["ssl"] == 0.5
    assert res["ip_address"] == 0.60


def test_load_weights_missing_file(tmp_path):
    """Проверяет ошибку при отсутствии файла."""
    file = tmp_path / "missing.json"

    with pytest.raises(ConfigError):
        load_weights(file)


def test_load_weights_broken_json(tmp_path):
    """Проверяет ошибку при неправильном формате JSON."""
    file = tmp_path / "broken.json"
    file.write_text("{broken json", encoding="utf-8")

    with pytest.raises(ConfigError):
        load_weights(file)

def test_probability_no_signals_is_zero():
    """Проверяет вероятность при отсутствии подозрительных признаков."""
    result = compute_probability([])
    assert result == 0.0


def test_probability_single_signal_equals_weight():
    """Проверяет вероятность при срабатывании одного критерия."""
    check = CheckResult(
        key = "blacklist",
        title = "Чёрный список",
        triggered = True,
        severity = 1.0,
        details = "Ссылка найдена в чёрном списке"
    )
    result = compute_probability([check])
    assert result == pytest.approx(0.95)


def test_probability_combines_signals():
    """Проверяет объединение двух признаков по формуле шумного ИЛИ."""
    check1 = CheckResult(
        key = "ip_address",
        title = "IP-адрес",
        triggered = True,
        severity = 1.0,
        details = "Обнаружен IP-адрес"
    )
    check2 = CheckResult(
        key = "url_length",
        title = "Длина ссылки",
        triggered = True,
        severity = 0.5,
        details = "Ссылка длинная"
    )
    results = [check1, check2]

    weights = {
        "ip_address": 0.5,
        "url_length": 0.5
    }
    res = compute_probability(results, weights)
    assert res == pytest.approx(0.625)


def test_probability_ignores_skipped():
    """Проверяет, что пропущенная проверка не влияет на вероятность."""
    check1 = CheckResult(
        key = "ip_address",
        title = "IP-адрес",
        triggered = True,
        severity = 1.0,
        details = "Обнаружен IP-адрес"
    )
    check2 = CheckResult(
        key = "ssl",
        title = "SSL",
        triggered = False,
        severity = 0.0,
        details = "Проверка пропущена",
        skipped = True
    )
    results = [check1, check2]
    res = compute_probability(results)
    assert res == pytest.approx(0.60)


def test_probability_unknown_key_raises():
    """Проверяет ошибку при неизвестном критерии."""
    check = CheckResult(
        key = "unknown",
        title = "Неизвестный критерий",
        triggered = True,
        severity = 1.0,
        details = "Неизвестная проверка"
    )
    with pytest.raises(ConfigError):
        compute_probability([check])


def test_contribution():
    """Проверяет вклад сработавшего, несработавшего 
    и пропущенного критерия."""
    check1 = CheckResult(
        key = "ip_address",
        title = "IP-адрес",
        triggered = True,
        severity = 0.5,
        details = "Обнаружен IP-адрес"
    )
    check2 = CheckResult(
        key = "url_length",
        title = "Длина ссылки",
        triggered = False,
        severity = 0.0,
        details = "Длина нормальная"
    )
    check3 = CheckResult(
        key = "ssl",
        title = "SSL",
        triggered = False,
        severity = 0.0,
        details = "Проверка пропущена",
        skipped = True
    )
    assert contribution(check1) == pytest.approx(0.30)
    assert contribution(check2) == 0.0
    assert contribution(check3) == 0.0



def test_verdict_levels():
    """Проверяет получение четырёх уровней риска."""
    danger = verdict(0.70)
    warning = verdict(0.40)
    caution = verdict(0.15)
    safe = verdict(0.00)

    assert danger[0] == "danger"
    assert warning[0] == "warning"
    assert caution[0] == "caution"
    assert safe[0] == "safe"


def test_verdict_out_of_range():
    """Проверяет ошибку при вероятности за пределами от 0 до 1."""
    with pytest.raises(ValueError):
        verdict(-0.1)

    with pytest.raises(ValueError):
        verdict(1.5)