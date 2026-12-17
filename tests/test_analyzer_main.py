"""Тесты модуля analyzer_main.

Владелец: Участник 3 и 4.
"""
from pytest import raises

from phishing_detector.analyzer import (Analyzer, format_result,
                                        merge_result)
from phishing_detector.blacklist import BlacklistManager
from phishing_detector.exceptions import InvalidURLError, NetworkCheckError
from phishing_detector.models import CheckResult
from phishing_detector.scoring import DEFAULT_WEIGHTS


def make_result(key, triggered=False, skipped=False):
    """Создаёт простой результат проверки для тестов."""
    return CheckResult(key, "T", triggered, 1.0 if triggered else 0.0,
                       "d", skipped)


def test_format_result_triggered():
    """Проверяет метку [!] у сработавшей проверки."""
    result = format_result(make_result("k", triggered=True))
    assert result == "[!] T: d"


def test_format_result_ok():
    """Проверяет метку [OK] у проверки без признаков."""
    result = format_result(make_result("k"))
    assert result == "[OK] T: d"


def test_format_result_skipped():
    """Проверяет метку [?] у пропущенной проверки."""
    result = format_result(make_result("k", skipped=True))
    assert result == "[?] T: d"


def test_merge_result_replace():
    """Проверяет, что новый результат заменяет старый на том же месте."""
    results = [make_result("a"), make_result("no_https")]
    new = make_result("no_https", triggered=True)
    merge_result(results, new)
    assert results == [make_result("a"), new]


def test_merge_result_keep_old():
    """Проверяет, что пропущенный результат не заменяет старый."""
    old = make_result("no_https", triggered=True)
    results = [old]
    merge_result(results, make_result("no_https", skipped=True))
    assert results == [old]


def test_merge_result_append():
    """Проверяет, что результат с новым ключом добавляется в конец."""
    results = [make_result("a")]
    new = make_result("whois")
    merge_result(results, new)
    assert results == [make_result("a"), new]


def ok_check(url):
    """Поддельная сетевая проверка, которая проходит успешно."""
    return make_result("whois")


def broken_check(url):
    """Поддельная сетевая проверка, у которой нет сети."""
    raise NetworkCheckError("нет сети")


def test_run_network_step_ok():
    """Проверяет, что результат успешной проверки возвращается."""
    analyzer = Analyzer({})
    result = analyzer.run_network_step("whois", ok_check,
                                       "https://a.com", print)
    assert result == make_result("whois")


def test_run_network_step_error():
    """Проверяет, что при ошибке сети проверка пропускается."""
    analyzer = Analyzer({})
    result = analyzer.run_network_step("whois", broken_check,
                                       "https://a.com", print)
    assert result.skipped is True


def test_run_network_step_log():
    """Проверяет, что в журнал пишется название проверки."""
    analyzer = Analyzer({})
    messages = []
    analyzer.run_network_step("whois", ok_check, "https://a.com",
                              messages.append)
    assert messages == ["Проверяю: Возраст домена (WHOIS)..."]


def test_network_steps_without_blacklist():
    """Проверяет, что без чёрных списков сетевых проверок четыре."""
    analyzer = Analyzer({})
    result = len(analyzer.network_steps())
    assert result == 4


def test_analyze_offline_danger():
    """Проверяет, что подозрительная ссылка без сети даёт danger."""
    analyzer = Analyzer(DEFAULT_WEIGHTS, offline=True)
    messages = []
    result = analyzer.analyze("http://g00gle-secure-login-verify.com",
                              log=messages.append)
    assert result.level == "danger"
    assert result.probability > 0.7
    assert "[!] Проверка гомоглифов: g00gle похоже на google" in messages


def test_analyze_offline_safe():
    """Проверяет, что нормальная ссылка без сети даёт safe и 0."""
    analyzer = Analyzer(DEFAULT_WEIGHTS, offline=True)
    result = analyzer.analyze("https://example.com")
    assert result.probability == 0.0
    assert result.level == "safe"


def test_analyze_empty_url():
    """Проверяет, что пустая ссылка даёт InvalidURLError."""
    analyzer = Analyzer(DEFAULT_WEIGHTS, offline=True)
    with raises(InvalidURLError):
        analyzer.analyze("")


def https_ok(url):
    """Поддельная фактическая проверка: сайт работает по HTTPS."""
    return CheckResult("no_https", "HTTPS", False, 0.0, "HTTPS работает")


def only_https_steps():
    """Поддельный список сетевых проверок: только HTTPS."""
    return [("no_https", https_ok)]


def test_analyze_real_https_replaces_static():
    """Проверяет, что фактический HTTPS заменяет статический."""
    analyzer = Analyzer(DEFAULT_WEIGHTS)
    analyzer.network_steps = only_https_steps
    result = analyzer.analyze("http://example.com")
    keys = [r.key for r in result.results]
    assert keys.count("no_https") == 1
    assert result.probability == 0.0


def broken_steps():
    """Поддельный список: у трёх сетевых проверок нет сети."""
    return [("no_https", broken_check), ("whois", broken_check),
            ("redirects", broken_check)]


def test_analyze_no_network():
    """Проверяет, что без сети пропускаются только сетевые проверки."""
    analyzer = Analyzer(DEFAULT_WEIGHTS)
    analyzer.network_steps = broken_steps
    result = analyzer.analyze("https://example.com")
    skipped = [r.key for r in result.results if r.skipped]
    assert skipped == ["whois", "redirects"]
    assert result.probability == 0.0


def test_analyze_blacklist(tmp_path):
    """Проверяет, что ссылка из чёрного списка даёт вероятность 0.95."""
    blacklists = BlacklistManager(tmp_path, feeds={"Test": "не адрес"})
    blacklists.cache_path("Test").write_text("https://example.com\n",
                                             encoding="utf-8")
    analyzer = Analyzer(DEFAULT_WEIGHTS, blacklists=blacklists)
    analyzer.network_steps = lambda: [("blacklist", blacklists.check)]
    result = analyzer.analyze("https://example.com")
    assert round(result.probability, 2) == 0.95
