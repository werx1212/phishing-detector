"""Графический интерфейс детектора фишинговых ссылок на Tkinter.

Модуль реализует главное окно приложения, поле ввода URL,
кнопку запуска проверки и фоновый поток для анализа ссылки.

Владелец: Участник 4. ТЗ: ТЗ/Участник 4 — gui, main, запуск.md
"""

import queue
import sys
import threading
import tkinter as tk
from tkinter import ttk

from .exceptions import PhishingDetectorError
from .main import status_text

POLL_MS = 100

LEVEL_COLORS = {
    "safe": "#0a7a2f",
    "caution": "#b26a00",
    "warning": "#d97700",
    "danger": "#b00020",
    "suspicious": "#d97700",
    "dangerous": "#b00020",
}


class DetectorApp:
    """Главное окно приложения."""

    def __init__(self, root: tk.Tk, analyzer):
        self.root = root
        self.analyzer = analyzer
        self.queue = queue.Queue()
        self.root.title("Детектор фишинговых ссылок")
        self.root.geometry("700x500")
        self.build_input()
        self.build_result()
        self.build_table()
        self.build_log()
        self.root.after(POLL_MS, self.poll_events)

    def build_input(self) -> None:
        self.url_var = tk.StringVar()
        frame = ttk.Frame(self.root, padding=8)
        frame.pack(fill="x")
        ttk.Entry(frame, textvariable=self.url_var).pack(fill="x", pady=(0, 6))
        self.check_btn = ttk.Button(frame, text="Проверить", command=self.start_check)
        self.check_btn.pack(anchor="w")

    def build_result(self) -> None:
        self.result_var = tk.StringVar(value="Готово к проверке")
        self.result_label = ttk.Label(
            self.root, textvariable=self.result_var, font=("TkDefaultFont", 11, "bold")
        )
        self.result_label.pack(anchor="w", padx=8, pady=4)

    def build_table(self) -> None:
        self.table = ttk.Treeview(
            self.root, columns=("status", "title", "details"), show="headings", height=10
        )
        self.table.heading("status", text="Статус")
        self.table.heading("title", text="Проверка")
        self.table.heading("details", text="Пояснение")
        self.table.pack(fill="both", expand=True, padx=8, pady=4)

    def build_log(self) -> None:
        self.log_text = tk.Text(self.root, height=8, state="disabled", wrap="word")
        self.log_text.pack(fill="both", expand=False, padx=8, pady=(0, 8))

    def append_log(self, message: str) -> None:
        self.log_text.config(state="normal")
        self.log_text.insert("end", f"{message}\n")
        self.log_text.see("end")
        self.log_text.config(state="disabled")

    def set_busy(self, busy: bool) -> None:
        self.check_btn.config(state="disabled" if busy else "normal")

    def queue_log(self, message: str) -> None:
        self.queue.put(("log", message))

    def poll_events(self) -> None:
        while True:
            try:
                kind, payload = self.queue.get_nowait()
            except queue.Empty:
                break
            if kind == "log":
                self.append_log(payload)
            elif kind == "report":
                self.show_report(payload)
            elif kind == "error":
                self.set_busy(False)
                self.result_var.set(f"Ошибка: {payload}")
                self.result_label.config(foreground=LEVEL_COLORS["danger"])
        self.root.after(POLL_MS, self.poll_events)

    def start_check(self) -> None:
        url = self.url_var.get().strip()
        if not url:
            self.append_log("Введите ссылку")
            return
        self.set_busy(True)
        self.result_var.set("Проверка...")
        self.result_label.config(foreground="gray")
        for row in self.table.get_children():
            self.table.delete(row)
        threading.Thread(target=self.run_check, args=(url,), daemon=True).start()

    def run_check(self, url: str) -> None:
        try:
            report = self.analyzer.analyze(url, log=self.queue_log)
            self.queue.put(("report", report))
        except PhishingDetectorError as exc:
            self.queue.put(("error", str(exc)))
        except Exception as exc:
            self.queue.put(("error", f"Неожиданная ошибка: {exc}"))

    def start_update(self) -> None:
        threading.Thread(target=self.run_update, daemon=True).start()

    def run_update(self) -> None:
        updater = getattr(self.analyzer, "update_blacklists", None)
        if updater is None:
            self.queue_log("Обновление списков не поддерживается")
            return
        try:
            updater()
            self.queue_log("Чёрные списки обновлены")
        except PhishingDetectorError as exc:
            self.queue.put(("error", str(exc)))

    def show_report(self, report) -> None:
        self.set_busy(False)
        self.result_var.set(f"{report.summary} — {report.probability:.0%}")
        color = LEVEL_COLORS.get(report.level, "#333333")
        self.result_label.config(foreground=color)
        for item in report.results:
            self.table.insert(
                "", "end",
                values=(status_text(item), item.title, item.details),
            )


def run_gui(analyzer) -> None:
    """Запускает графический интерфейс."""
    try:
        root = tk.Tk()
    except tk.TclError as exc:
        print(f"Окно не открылось: {exc}", file=sys.stderr)
        return
    DetectorApp(root, analyzer)
    root.mainloop()