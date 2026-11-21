# Детектор фишинговых ссылок

Оценивает вероятность того, что ссылка фишинговая: статические проверки текста ссылки, WHOIS, SSL-сертификат, переадресации, фактическая проверка HTTPS и открытые чёрные списки.

> Проект в разработке. Подробное описание будет дописано Участником 4.

## Установка

```
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

## Запуск тестов

```
pytest
```

## Кто за что отвечает

| Участник | Файлы |
|---|---|
| 1 | `static_checks.py`, `scoring.py` + тесты |
| 2 | репозиторий, `models.py`, `exceptions.py`, служебные файлы, `network_checks.py` + тесты |
| 3 | `blacklist.py`, `analyzer.py` + тесты |
| 4 | `gui.py`, `main.py`, `__main__.py`, корневой `main.py`, README, Sphinx + тесты |

## Правила работы

1. В `main` напрямую не пушим. У каждого своя ветка: `static`, `network`, `blacklist`, `gui`.
2. Изменения попадают в `main` только через Pull Request.
3. Перед PR у себя проходит `pytest`.
4. Поля `CheckResult` (`models.py`) и названия исключений (`exceptions.py`) — общий контракт. Не меняем без согласования в чате.
5. Перед началом работы: `git pull origin main`, затем слить `main` в свою ветку.
