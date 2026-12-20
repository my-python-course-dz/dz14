"""Настройки из файла .env (ключи API, пороги, режимы mock)."""

import os

from dotenv import load_dotenv

load_dotenv()


def _flag(name: str) -> bool:
    """Читает булеву переменную окружения; по умолчанию True."""
    return os.getenv(name, "true").lower() == "true"


VT_API_KEY = os.getenv("VT_API_KEY", "")
VT_MOCK = _flag("VT_MOCK")
VULNERS_API_KEY = os.getenv("VULNERS_API_KEY", "")
VULNERS_MOCK = _flag("VULNERS_MOCK")
TG_BOT_TOKEN = os.getenv("TG_BOT_TOKEN", "")
TG_CHAT_ID = os.getenv("TG_CHAT_ID", "")
EVENT_THRESHOLD = int(os.getenv("EVENT_THRESHOLD", "5"))
DNS_THRESHOLD = int(os.getenv("DNS_THRESHOLD", "10"))
