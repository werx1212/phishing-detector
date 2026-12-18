"""Тесты модуля blacklist.

Владелец: Участник 3.
"""
from types import SimpleNamespace

from pytest import raises

from phishing_detector.blacklist import (FEEDS, BlacklistManager,
                                         canonical_url, parse_feed)
from phishing_detector.exceptions import BlacklistError


def test_canonical_url_lower():
    """Проверяет перевод в нижний регистр и удаление '/' в конце."""
    result = canonical_url("HTTPS://Evil.COM/Login/")
    assert result == "https://evil.com/Login"


def test_canonical_url_default_port():
    """Проверяет, что стандартный порт для схемы убирается."""
    result = canonical_url("https://evil.com:443/Login/")
    assert result == "https://evil.com/Login"
    result = canonical_url("http://evil.com:80/Login/")
    assert result == "http://evil.com/Login"


def test_canonical_url_custom_port():
    """Проверяет, что нестандартный порт остаётся в ссылке."""
    result = canonical_url("ftp://evil.com:8080/Login/")
    assert result == "ftp://evil.com:8080/Login"


def test_canonical_url_bad_port():
    """Проверяет, что при некорректном порте выбрасывается ошибка."""
    with raises(BlacklistError):
        canonical_url("https://evil.com:99999999/Login")


def test_canonical_url_fragment():
    """Проверяет, что фрагмент #frag убирается."""
    result = canonical_url("HTTPS://Evil.COM:443/Login/#frag")
    assert result == "https://evil.com/Login"


def test_canonical_url_custom_port_empty_path():
    """Проверяет, что нестандартный порт остаётся, а '/' убирается."""
    result = canonical_url("http://a.com:8080/")
    assert result == "http://a.com:8080"


def test_canonical_url_query():
    """Проверяет, что query (параметры после '?') сохраняется."""
    result = canonical_url("https://evil.com/login?id=1")
    assert result == "https://evil.com/login?id=1"


def test_canonical_url_spaces():
    """Проверяет, что пробелы по краям ссылки обрезаются."""
    result = canonical_url(" https://evil.com/login ")
    assert result == "https://evil.com/login"


def test_canonical_url_no_host():
    """Проверяет, что ссылка без адреса сайта даёт ошибку."""
    with raises(BlacklistError):
        canonical_url("http://:8080/")


def test_canonical_url_ipv6():
    """Проверяет, что у IPv6-адреса сохраняются квадратные скобки."""
    result = canonical_url("http://[::1]:8080/")
    assert result == "http://[::1]:8080"


def test_parse_feed_skip_comments():
    """Проверяет, что комментарий и пустая строка пропускаются."""
    result = parse_feed("# comment\nhttps://evil.com/login\n"
                        "\nhttp://bad-ilya-site.net/\n")
    assert result == {"https://evil.com/login", "http://bad-ilya-site.net"}


def test_parse_feed_duplicates():
    """Проверяет, что одна ссылка, записанная по-разному, даёт одну."""
    result = parse_feed("https://a.com\nhttps://A.com/\n")
    assert result == {"https://a.com"}


def test_parse_feed_bad_line():
    """Проверяет, что строки с кривым портом и без хоста пропускаются."""
    result = parse_feed("http://:8080very_bad_ssilka/\nhttp://:8080/\n"
                        "https://a.com\n")
    assert result == {"https://a.com"}


def test_parse_feed_no_links():
    """Проверяет, что без ссылок получается пустое множество."""
    result = parse_feed("# comment\n")
    assert result == set()
    result = parse_feed("")
    assert result == set()


BAD_FEEDS = {"Test": "это не адрес сайта"}


def no_error():
    """Пустая кнопка raise_for_status: сайт ответил без ошибки."""


def good_get(url, timeout):
    """Поддельный сайт, который присылает одну ссылку."""
    return SimpleNamespace(text="https://evil-ulyana.com\n",
                           raise_for_status=no_error)


def test_init(tmp_path):
    """Проверяет, что кэш по умолчанию живёт 6 часов."""
    m = BlacklistManager(tmp_path)
    result = m.ttl_seconds
    assert result == 21600


def test_init_feeds_copy(tmp_path):
    """Проверяет, что изменение m.feeds не портит FEEDS."""
    m = BlacklistManager(tmp_path)
    m.feeds["Test"] = "https://test.com/feed.txt"
    result = "Test" in FEEDS
    assert result is False


def test_cache_path(tmp_path):
    """Проверяет, что имя файла кэша пишется маленькими буквами."""
    m = BlacklistManager(tmp_path)
    result = m.cache_path("OpenPhish")
    assert result == tmp_path / "openphish.txt"


def test_is_fresh_no_file(tmp_path):
    """Проверяет, что без файла кэш не свежий."""
    m = BlacklistManager(tmp_path)
    result = m.is_fresh("OpenPhish")
    assert result is False


def test_is_fresh_new_file(tmp_path):
    """Проверяет, что только что записанный кэш свежий."""
    m = BlacklistManager(tmp_path)
    m.cache_path("OpenPhish").write_text("", encoding="utf-8")
    result = m.is_fresh("OpenPhish")
    assert result is True


def test_is_fresh_old_file(tmp_path):
    """Проверяет, что кэш старше 6 часов не свежий."""
    m = BlacklistManager(tmp_path, ttl_hours=0)
    m.cache_path("OpenPhish").write_text("", encoding="utf-8")
    result = m.is_fresh("OpenPhish")
    assert result is False


def test_download(tmp_path):
    """Проверяет, что скачанный список записывается в файл кэша."""
    m = BlacklistManager(tmp_path, session=SimpleNamespace(get=good_get))
    m.download("OpenPhish")
    result = m.cache_path("OpenPhish").read_text(encoding="utf-8")
    assert result == "https://evil-ulyana.com\n"


def test_download_no_network(tmp_path):
    """Проверяет, что при неудачном скачивании будет ошибка."""
    m = BlacklistManager(tmp_path, feeds=BAD_FEEDS)
    with raises(BlacklistError):
        m.download("Test")


def test_load(tmp_path):
    """Проверяет, что ссылки из свежего кэша попадают в _entries."""
    m = BlacklistManager(tmp_path)
    m.cache_path("OpenPhish").write_text("https://evil-ulyana.com/login\n",
                                         encoding="utf-8")
    m.load("OpenPhish")
    result = m._entries["OpenPhish"]
    assert result == {"https://evil-ulyana.com/login"}


def test_load_hosts(tmp_path):
    """Проверяет, что в _hosts попадает только сайт без пути."""
    m = BlacklistManager(tmp_path)
    m.cache_path("OpenPhish").write_text("https://evilverity.com/login\n"
                                         "https://zloi-verity.com/\n",
                                         encoding="utf-8")
    m.load("OpenPhish")
    result = m._hosts["OpenPhish"]
    assert result == {"zloi-verity.com"}


def test_load_force_old_cache(tmp_path):
    """Проверяет, что при force и ошибке скачивания берётся кэш."""
    m = BlacklistManager(tmp_path, feeds=BAD_FEEDS)
    m.cache_path("Test").write_text("https://ilya-boss.com\n",
                                    encoding="utf-8")
    m.load("Test", force=True)
    result = m._entries["Test"]
    assert result == {"https://ilya-boss.com"}


def test_load_no_cache(tmp_path):
    """Проверяет, что без скачивания и без кэша будет ошибка."""
    m = BlacklistManager(tmp_path, feeds=BAD_FEEDS)
    with raises(BlacklistError):
        m.load("Test")


def test_update_all(tmp_path):
    """Проверяет, что update_all возвращает число записей в списке."""
    m = BlacklistManager(tmp_path, feeds=BAD_FEEDS)
    m.cache_path("Test").write_text("https://ilya-boss.com\n"
                                    "https://verity.com\n",
                                    encoding="utf-8")
    result = m.update_all()
    assert result == {"Test": 2}


def test_update_all_log(tmp_path):
    """Проверяет, что ход загрузки сообщается в log."""
    m = BlacklistManager(tmp_path, feeds=BAD_FEEDS)
    m.cache_path("Test").write_text("https://ilya-boss.com\n",
                                    encoding="utf-8")
    messages = []
    m.update_all(log=messages.append)
    assert messages == ["Список Test: 1 записей"]


def test_update_all_no_cache(tmp_path):
    """Проверяет, что без скачивания и без кэша список пропускается."""
    m = BlacklistManager(tmp_path, feeds=BAD_FEEDS)
    messages = []
    result = m.update_all(log=messages.append)
    assert result == {}
    assert len(messages) == 1


def test_lookup_found(tmp_path):
    """Проверяет, что ссылка находится в списке, где она есть."""
    m = BlacklistManager(tmp_path)
    m.cache_path("OpenPhish").write_text("https://evil-ulyana.com/login\n",
                                         encoding="utf-8")
    m.load("OpenPhish")
    result = m.lookup("HTTPS://Evil-Ulyana.com/login/")
    assert result == ["OpenPhish"]


def test_lookup_whole_site(tmp_path):
    """Проверяет, что любая страница плохого сайта находится."""
    m = BlacklistManager(tmp_path)
    m.cache_path("OpenPhish").write_text("https://zloi-verity.com\n",
                                         encoding="utf-8")
    m.load("OpenPhish")
    result = m.lookup("https://zloi-verity.com/any/page")
    assert result == ["OpenPhish"]


def test_lookup_not_found(tmp_path):
    """Проверяет, что чистая ссылка нигде не находится."""
    m = BlacklistManager(tmp_path)
    m.cache_path("OpenPhish").write_text("https://evil-ulyana.com/login\n",
                                         encoding="utf-8")
    m.load("OpenPhish")
    result = m.lookup("https://evil-ulyana.com/other")
    assert result == []


def test_check_found(tmp_path):
    """Проверяет, что найденная ссылка даёт triggered=True."""
    m = BlacklistManager(tmp_path, feeds=BAD_FEEDS)
    m.cache_path("Test").write_text("https://evil-ulyana.com\n",
                                    encoding="utf-8")
    result = m.check("https://evil-ulyana.com")
    assert result.triggered is True
    assert result.details == "Ссылка найдена в списках: Test"


def test_check_not_found(tmp_path):
    """Проверяет, что чистая ссылка даёт triggered=False."""
    m = BlacklistManager(tmp_path, feeds=BAD_FEEDS)
    m.cache_path("Test").write_text("https://evil-ulyana.com\n",
                                    encoding="utf-8")
    result = m.check("https://verity.com")
    assert result.triggered is False
    assert result.details == "В списках не найдена (Test)"


def test_check_no_lists(tmp_path):
    """Проверяет, что без загруженных списков будет ошибка."""
    m = BlacklistManager(tmp_path, feeds=BAD_FEEDS)
    with raises(BlacklistError):
        m.check("https://evil-ulyana.com")


def test_download_cannot_save(tmp_path):
    """Проверяет, что при недоступной папке кэша будет BlacklistError."""
    not_a_folder = tmp_path / "file.txt"
    not_a_folder.write_text("", encoding="utf-8")
    m = BlacklistManager(not_a_folder, session=SimpleNamespace(get=good_get))
    with raises(BlacklistError):
        m.download("OpenPhish")


def test_load_broken_cache(tmp_path):
    """Проверяет, что испорченный файл кэша даёт BlacklistError."""
    m = BlacklistManager(tmp_path, feeds=BAD_FEEDS)
    m.cache_path("Test").write_bytes(b"\xff\xfe\x00")
    with raises(BlacklistError):
        m.load("Test")
