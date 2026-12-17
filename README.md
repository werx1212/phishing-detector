# Детектор фишинговых ссылок

Программа оценивает вероятность того, что ссылка является фишинговой.
Выполняются статические проверки URL, WHOIS, SSL-сертификат, переадресации,
фактическая проверка HTTPS и сверка с открытыми чёрными списками.

## Установка

```bash
python -m venv .venv
source .venv/bin/activate        # Windows cmd: .venv\Scripts\activate
                                 # Windows PowerShell: .venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

## Запуск

### Графический интерфейс (GUI)

```bash
python -m phishing_detector
```

Если не передать URL, программа запускает графическое окно.

### Командная строка (CLI)

```bash
python -m phishing_detector https://example.com
```

Доступные параметры:

- `--cache-dir` — каталог кэша чёрных списков;
- `--log-file` — файл для записи логов;
- `--weights` — путь к JSON-файлу весов критериев;
- `--timeout` — таймаут сетевых запросов в секундах;
- `--cache-ttl` — время жизни кэша в секундах;
- `--offline` — отключить сетевые проверки;
- `--no-blacklist` — отключить проверку по чёрным спискам.

Коды возврата CLI:

| Код | Значение |
|-----|----------|
| 0 | ссылка чистая (safe / caution) |
| 2 | ссылка подозрительная или опасная (warning / danger) |
| 1 | ошибка (некорректный URL, ошибка конфигурации, OSError, Ctrl+C) |

## Тестирование

```bash
pytest
```

## Документация (Sphinx)

```bash
pip install sphinx sphinx-rtd-theme
sphinx-apidoc -o docs/source phishing_detector -f
sphinx-build -b html docs/source docs/build/html
```

После сборки открыть `docs/build/html/index.html`.

## Структура проекта

- `phishing_detector/gui.py` — графический интерфейс Tkinter, очередь событий и фоновый поток;
- `phishing_detector/main.py` — CLI, разбор аргументов, логирование, `status_text`;
- `phishing_detector/__main__.py` — запуск через `python -m phishing_detector`;
- `phishing_detector/analyzer.py` — `Analyzer`, `AnalysisReport` и запуск всех проверок;
- `phishing_detector/static_checks.py` — статические проверки URL;
- `phishing_detector/network_checks.py` — WHOIS, SSL, переадресации, HTTPS;
- `phishing_detector/blacklist.py` — работа с чёрными списками;
- `phishing_detector/scoring.py` — веса критериев, расчёт вероятности и вердикт;
- `phishing_detector/models.py` — структура `CheckResult`;
- `phishing_detector/exceptions.py` — исключения проекта;
- `main.py` — корневая точка входа;
- `tests/` — тесты;
- `docs/` — документация Sphinx.

## Роли участников

- Участник 1 — статические проверки и скоринг;
- Участник 2 — модели данных, исключения, сетевые проверки;
- Участник 3 — чёрные списки и анализатор;
- Участник 4 — GUI, CLI, точки входа, README, Sphinx и тесты.