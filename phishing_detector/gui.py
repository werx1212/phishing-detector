"""Графический интерфейс детектора фишинговых ссылок на Tkinter.

Модуль реализует главное окно приложения, поле ввода URL,
кнопку запуска проверки и фоновый поток для анализа ссылки.

Владелец: Участник 4. ТЗ: ТЗ/Участник 4 — gui, main, запуск.md
"""
import threading
import tkinter as tk
from tkinter import ttk, messagebox

from .analyzer import analyze
from .exceptions import PhishingDetectorError

#: Порог вероятности, при котором ссылка считается фишинговой.
THRESHOLD = 0.7


class App(tk.Tk):
    """Главное окно приложения для проверки ссылок.

    Наследуется от tkinter.Tk и управляет жизненным циклом интерфейса.
    """

    def __init__(self) -> None:
        """Инициализирует окно и создает все элементы интерфейса."""
        super().__init__()
        self.title("Детектор фишинга")
        self.geometry("600x400")

        self.url_var = tk.StringVar()
        self.result_var = tk.StringVar()

        self.entry = ttk.Entry(self, textvariable=self.url_var)
        self.entry.pack(fill="x", padx=10, pady=5)
        self.entry.bind("<Return>", lambda e: self.check())
        self.entry.focus_set()
        self.btn = ttk.Button(self, text="Проверить", command=self.check)
        self.btn.pack(padx=10, pady=5)
        self.clear_btn = ttk.Button(self, text="Очистить", command=self.clear)
        self.clear_btn.pack(padx=10, pady=5)
        ttk.Label(self, textvariable=self.result_var).pack(padx=10, pady=5)

        self.text = tk.Text(self, height=12)
        self.text.pack(fill="both", expand=True, padx=10, pady=5)
        self.bind("<Escape>", lambda e: self.destroy())


    def check(self) -> None:
        """Считывает URL из поля ввода и запускает проверку в фоне.

        Если поле пустое, метод завершается без действий.
        """
        url = self.url_var.get().strip()
        if not url:
            return

        self.btn.config(state="disabled")
        self.result_var.set("Проверка...")
        self.text.delete("1.0", "end")

        threading.Thread(target=self.run, args=(url,), daemon=True).start()

    def run(self, url: str) -> None:
        """Выполняет анализ ссылки в фоновом потоке.

        Args:
            url (str): Проверяемая ссылка.
        """
        try:
            report = analyze(url)
            text = f"Вероятность: {report.probability:.0%}\n"
            for c in report.checks:
                if c.skipped:
                    mark = "SKIP"
                elif c.triggered:
                    mark = "RISK"
                else:
                    mark = "OK"
                text += f"[{mark}] {c.title}: {c.details}\n"

            self.after(0, self.show, report.probability, text)
        except PhishingDetectorError as e:
            self.after(0, self.show_error, str(e))
        except Exception as e:
            self.after(0, self.show_error, f"Ошибка: {e}")

    def show(self, probability: float, text: str) -> None:
        """Отображает результаты проверки в интерфейсе.

        Args:
            probability (float): Вероятность фишинга от 0.0 до 1.0.
            text (str): Текст с результатами всех проверок.
        """
        self.btn.config(state="normal")
        if probability >= THRESHOLD:
            self.result_var.set(f"Фишинг — {probability:.0%}")
        else:
            self.result_var.set(f"Похоже на легитимную — {probability:.0%}")

        self.text.delete("1.0", "end")
        self.text.insert("1.0", text)

    def show_error(self, msg: str) -> None:
        """Показывает сообщение об ошибке в интерфейсе.

        Args:
            msg (str): Текст ошибки для вывода.
        """
        self.btn.config(state="normal")
        self.result_var.set(f"Ошибка: {msg}")
        self.text.delete("1.0", "end")
        self.text.insert("1.0", msg)
        messagebox.showerror("Ошибка", msg)

    def clear(self) -> None:
        """Очищает поле ввода, результат и детали."""
        self.url_var.set("")
        self.result_var.set("")
        self.text.delete("1.0", "end")


if __name__ == "__main__":
    App().mainloop()