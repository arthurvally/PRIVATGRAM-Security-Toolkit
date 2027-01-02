"""Stable locale IDs; technical report data is never translated."""
import json
from pathlib import Path

LANGUAGES = (("en", "English"), ("ru", "Русский"), ("de", "Deutsch"),
             ("zh-Hans", "简体中文"), ("uz-Latn", "Oʻzbekcha"), ("fr", "Français"))
_CATALOG = json.loads(Path(__file__).with_name("locales.json").read_text(encoding="utf-8"))
VALID = {code for code, _ in LANGUAGES}


def normalized_locale(value):
    return value if isinstance(value, str) and value in VALID else "en"


def text(key, locale="en"):
    return _CATALOG[key][normalized_locale(locale)]
