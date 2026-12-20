"""Проверка IP через VirusTotal (или встроенный mock)."""

import logging

import requests

from .config import VT_API_KEY, VT_MOCK

logger = logging.getLogger(__name__)

# Заранее известные результаты для IP из tools/generate_suricata_log.py
MOCK_DATA = {
    "192.168.1.100": 5,
    "10.0.0.50": 8,
    "203.0.113.66": 14,   # особо опасный
    "198.51.100.23": 11,  # особо опасный
}


class VirusTotal:
    """Возвращает число антивирусных срабатываний для IP."""

    def __init__(self, mock=VT_MOCK):
        self.mock = mock or not VT_API_KEY

    def check_ip(self, ip):
        """Возвращает количество срабатываний (malicious).

        None означает "данных нет" (ошибка сети, лимит, неверный ответ)
        """
        if self.mock:
            return MOCK_DATA.get(ip, 0)
        try:
            resp = requests.get(
                f"https://www.virustotal.com/api/v3/ip_addresses/{ip}",
                headers={"x-apikey": VT_API_KEY},
                timeout=10,
            )
            if resp.status_code == 429:
                logger.warning("VirusTotal: превышен лимит запросов (429)")
                return None
            resp.raise_for_status()
            stats = resp.json()["data"]["attributes"]["last_analysis_stats"]
            return stats.get("malicious", 0)
        except (requests.RequestException, KeyError, ValueError) as e:
            logger.warning("VirusTotal: ошибка для %s: %s", ip, e)
            return None
