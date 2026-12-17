"""Конфигурация Sphinx для документации проекта."""
import os
import sys

sys.path.insert(0, os.path.abspath("../.."))

project = "Phishing Detector"
author = "Team"
release = "0.1"

extensions = [
    "sphinx.ext.autodoc",
    "sphinx.ext.napoleon",
    "sphinx.ext.viewcode",
]

html_theme = "sphinx_rtd_theme"
language = "ru"
exclude_patterns = []