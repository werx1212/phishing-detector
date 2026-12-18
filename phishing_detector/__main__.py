"""Точка входа для запуска командой python -m phishing_detector.

Владелец: Участник 4. ТЗ: ТЗ/Участник 4 — gui, main, запуск.md
"""
import sys
from .main import main

if __name__ == "__main__":
    sys.exit(main())