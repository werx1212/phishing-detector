"""Графический интерфейс детектора фишинговых ссылок на Tkinter.

Модуль реализует главное окно приложения, поле ввода URL,
кнопку запуска проверки и фоновый поток для анализа ссылки.

Владелец: Участник 4. ТЗ: ТЗ/Участник 4 — gui, main, запуск.md
"""
import inspect
import queue
import sys
import threading
import tkinter as tk
from tkinter import ttk

from .exceptions import PhishingDetectorError
from .main import status_text

#: Интервал опроса очереди сообщений в миллисекундах.
POLL_MS = 100

#: Цвета для уровней риска.
LEVEL_COLORS = {
    "safe": "#0a7a2f",
    "caution": "#b26a00",
    "warning": "#d97700",
    "danger": "#b00020",
    "suspicious": "#d97700",
    "dangerous": "#b00020",
}


class DetectorApp:
    """Главное окно приложения для проверки ссылок."""

    def __init__(self, root: tk.Tk, analyzer) -> None:
        """Создаёт окно и элементы интерфейса.

        Args:
            root (tk.Tk): Главное окно Tkinter.
            analyzer: Экземпляр анализатора ссылок.
        """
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
        """Создаёт поле ввода URL и кнопки управления."""
        self.url_var = tk.StringVar()
        frame = ttk.Frame(self.root, padding=8)
        frame.pack(fill="x")
        ttk.Entry(frame, textvariable=self.url_var).pack(fill="x", pady=(0, 6))

        btn_frame = ttk.Frame(frame)
        btn_frame.pack(fill="x")
        self.check_btn = ttk.Button(btn_frame, text="Проверить", command=self.start_check)
        self.check_btn.pack(side="left")
        self.update_btn = ttk.Button(
            btn_frame, text="Обновить списки", command=self.start_update
        )
        self.update_btn.pack(side="left", padx=(8, 0))

    def build_result(self) -> None:
        """Создаёт строку для вывода итогового результата."""
        self.result_var = tk.StringVar(value="Готово к проверке")
        self.result_label = ttk.Label(
            self.root, textvariable=self.result_var, font=("TkDefaultFont", 11, "bold")
        )
        self.result_label.pack(anchor="w", padx=8, pady=4)

    def build_table(self) -> None:
        """Создаёт таблицу для отображения результатов проверок."""
        self.table = ttk.Treeview(
            self.root, columns=("status", "title", "details"), show="headings", height=10
        )
        self.table.heading("status", text="Статус")
        self.table.heading("title", text="Проверка")
        self.table.heading("details", text="Пояснение")
        self.table.pack(fill="both", expand=True, padx=8, pady=4)

    def build_log(self) -> None:
        """Создаёт текстовое поле для журнала событий."""
        self.log_text = tk.Text(self.root, height=8, state="disabled", wrap="word")
        self.log_text.pack(fill="both", expand=False, padx=8, pady=(0, 8))

    def append_log(self, message: str) -> None:
        """Добавляет строку в журнал событий.

        Args:
            message (str): Текст сообщения.
        """
        self.log_text.config(state="normal")
        self.log_text.insert("end", f"{message}\n")
        self.log_text.see("end")
        self.log_text.config(state="disabled")

    def set_busy(self, busy: bool) -> None:
        """Блокирует или разблокирует кнопку запуска.

        Args:
            busy (bool): True — заблокировать, False — разблокировать.
        """
        state = "disabled" if busy else "normal"
        self.check_btn.config(state=state)

    def queue_log(self, message: str) -> None:
        """Кладёт сообщение в очередь для главного потока.

        Args:
            message (str): Текст сообщения.
        """
        self.queue.put(("log", message))

    def poll_events(self) -> None:
        """Забирает сообщения из очереди и обновляет интерфейс."""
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
        """Запускает фоновую проверку URL из поля ввода."""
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
        """Выполняет проверку URL в фоновом потоке.

        Args:
            url (str): Проверяемая ссылка.
        """
        try:
            report = self.analyzer.analyze(url, log=self.queue_log)
            self.queue.put(("report", report))
        except PhishingDetectorError as exc:
            self.queue.put(("error", str(exc)))
        except Exception as exc:
            self.queue.put(("error", f"Неожиданная ошибка: {exc}"))

    def start_update(self) -> None:
        """Запускает обновление чёрных списков в фоновом потоке."""
        self.queue_log("Обновление чёрных списков...")
        threading.Thread(target=self.run_update, daemon=True).start()

    def _list_names(self, blacklists) -> list:
        """Пытается определить имена списков у BlacklistManager.

        Args:
            blacklists: Экземпляр BlacklistManager.

        Returns:
            list: Список имён списков или пустой список.
        """
        for attr in ("LISTS", "SOURCES", "URLS", "names", "sources", "lists"):
            val = getattr(blacklists, attr, None)
            if val:
                return list(val.keys()) if isinstance(val, dict) else list(val)
        try:
            from . import blacklist as bl_mod
            for attr in ("LISTS", "SOURCES", "URLS", "DEFAULT_LISTS"):
                val = getattr(bl_mod, attr, None)
                if val:
                    return list(val.keys()) if isinstance(val, dict) else list(val)
        except ImportError:
            pass
        return []

    def run_update(self) -> None:
        """Обновляет чёрные списки через BlacklistManager в фоне."""
        blacklists = getattr(self.analyzer, "blacklists", None)
        if blacklists is None:
            self.queue_log("Чёрные списки отключены")
            return
        try:
            updater = (
                getattr(blacklists, "update_all", None)
                or getattr(blacklists, "update", None)
                or getattr(blacklists, "refresh", None)
                or getattr(blacklists, "download_all", None)
            )
            if callable(updater):
                updater()
            elif callable(getattr(blacklists, "download", None)):
                names = self._list_names(blacklists)
                sig = inspect.signature(blacklists.download)
                required = [
                    p for p in sig.parameters.values()
                    if p.name != "self" and p.default is p.empty
                ]
                if not required:
                    blacklists.download()
                elif names:
                    for name in names:
                        blacklists.download(name)
                else:
                    blacklists.download()
            else:
                raise PhishingDetectorError("обновление чёрных списков не поддерживается")
            self.queue_log("Чёрные списки обновлены")
        except PhishingDetectorError as exc:
            self.queue.put(("error", str(exc)))
        except Exception as exc:
            self.queue.put(("error", f"Ошибка обновления списков: {exc}"))

    def show_report(self, report) -> None:
        """Отображает отчёт анализатора в интерфейсе.

        Args:
            report: Объект AnalysisReport с результатами проверки.
        """
        self.set_busy(False)
        self.result_var.set(f"{report.summary} — {report.probability:.0%}")
        color = LEVEL_COLORS.get(report.level, "#333333")
        self.result_label.config(foreground=color)
        for item in report.results:
            self.table.insert(
                "",
                "end",
                values=(status_text(item), item.title, item.details),
            )


def run_gui(analyzer) -> None:
    """Запускает графический интерфейс приложения.

    Args:
        analyzer: Экземпляр анализатора ссылок.
    """
    try:
        root = tk.Tk()
    except tk.TclError as exc:
        print(f"Окно не открылось: {exc}", file=sys.stderr)
        return
    DetectorApp(root, analyzer)
    root.mainloop()