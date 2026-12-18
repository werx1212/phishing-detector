"""Тесты графического интерфейса.

Владелец: Участник 4. ТЗ: ТЗ/Участник 4 — gui, main, запуск.md
"""

import io
from unittest.mock import patch
import pytest
tk = pytest.importorskip("tkinter")

from phishing_detector.analyzer import AnalysisReport
from phishing_detector.exceptions import InvalidURLError
from phishing_detector.main import build_parser, main, run_console, status_text
from phishing_detector.models import CheckResult


def test_status_text_all_cases():
    assert status_text(CheckResult("k", "t", False, 0.0, "d", skipped=True)) == "пропущено"
    assert status_text(CheckResult("k", "t", True, 0.8, "d")) == "признак найден"
    assert status_text(CheckResult("k", "t", False, 0.0, "d")) == "в норме"


def test_parser_flags():
    parser = build_parser()
    args = parser.parse_args(["https://example.com", "--offline", "--timeout", "0"])
    assert args.url == "https://example.com"
    assert args.offline is True
    assert args.timeout == 0.0


def test_parser_no_url():
    parser = build_parser()
    args = parser.parse_args([])
    assert args.url is None


def test_run_console_clean():
    class FakeAnalyzer:
        def analyze(self, url, log=None):
            return AnalysisReport(url, [], 0.1, "safe", "Чисто")

    out = io.StringIO()
    assert run_console(FakeAnalyzer(), "https://example.com", out=out) == 0
    assert "Чисто" in out.getvalue()


def test_run_console_dangerous():
    class FakeAnalyzer:
        def analyze(self, url, log=None):
            return AnalysisReport(url, [], 0.9, "danger", "Опасно")

    out = io.StringIO()
    assert run_console(FakeAnalyzer(), "https://evil.example", out=out) == 2
    assert "Опасно" in out.getvalue()


def test_invalid_url():
    class FakeAnalyzer:
        def analyze(self, url, log=None):
            raise InvalidURLError("bad")

    with pytest.raises(InvalidURLError):
        run_console(FakeAnalyzer(), "ftp://x.com")


def test_main_bad_weights():
    code = main(["https://example.com", "--weights", "no_such_file.json"])
    assert code == 1


def test_gui_builds():
    from phishing_detector.gui import DetectorApp

    try:
        root = tk.Tk()
    except tk.TclError:
        pytest.skip("Нет дисплея")
    root.withdraw()

    class FakeAnalyzer:
        pass

    app = DetectorApp(root, FakeAnalyzer())
    assert app.result_var.get() == "Готово к проверке"
    root.destroy()


def test_run_gui_no_display(capsys):
    from phishing_detector.gui import run_gui

    with patch("tkinter.Tk", side_effect=tk.TclError("no display")):
        run_gui(object())

    captured = capsys.readouterr()
    assert "Окно не открылось" in captured.err