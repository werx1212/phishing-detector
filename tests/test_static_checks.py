"""Тесты модуля static_checks.

Владелец: Участник 1.
"""
from phishing_detector.static_checks import normalize_url, extract_host

from phishing_detector.exceptions import InvalidURLError

import pytest


def test_normalize_url():
    
    assert normalize_url("  example.com ") == "http://example.com"

    assert normalize_url("https://example.com") == "https://example.com"

def test_normalize_url_with_errors():
    
    with pytest.raises(InvalidURLError):
        normalize_url("   ")

    with pytest.raises(InvalidURLError):
        normalize_url("")

    with pytest.raises(InvalidURLError):
        normalize_url("exa mple.com")

    with pytest.raises(InvalidURLError):
        normalize_url(None)


def test_extract_host():

    assert extract_host("https://Example.COM:8443/x") == "example.com"

    assert extract_host("https://example.com") == "example.com"

def test_extract_host_with_errors():

    with pytest.raises(InvalidURLError):
            extract_host("ftp://example.com")
    
    with pytest.raises(InvalidURLError):
            extract_host("http://")
    
    with pytest.raises(InvalidURLError):
            extract_host("http:///a")
    
    with pytest.raises(InvalidURLError):
            extract_host("mailto:user@example.com")