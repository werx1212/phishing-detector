"""Тесты графического интерфейса.

Владелец: Участник 4. ТЗ: ТЗ/Участник 4 — gui, main, запуск.md
"""
import tkinter as tk
import pytest

from phishing_detector.gui import App


def test_window_title() -> None:
    """Проверяет, что окно создается с правильным заголовком.

    Raises:
        pytest.skip.Exception: Если нет графического дисплея.
    """
    try:
        app = App()
    except tk.TclError:
        pytest.skip("Нет графического дисплея")
    assert app.title() == "Детектор фишинга"
    app.destroy()