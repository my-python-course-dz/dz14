"""Поиск уязвимостей (CVE) через Vulners (или встроенный mock)."""

import logging

import requests

from .config import VULNERS_API_KEY, VULNERS_MOCK

logger = logging.getLogger(__name__)

# Заранее известные CVE для сервисов из tools/generate_suricata_log.py
MOCK_DATA = {
    "OpenSSH 7.4": [{"cve_id": "CVE-2023-38408", "cvss": 9.8}],
    "nginx 1.18.0": [{"cve_id": "CVE-2021-23017", "cvss": 9.4}],
    "Samba 4.13": [{"cve_id": "CVE-2021-44142", "cvss": 9.9}],
}


class Vulners:
    """Возвращает список CVE для продукта."""

    def __init__(self, mock=VULNERS_MOCK):
        self.mock = mock or not VULNERS_API_KEY

    def search(self, product):
        """Возвращает список CVE {cve_id, cvss}.

        None означает "данных нет" (ошибка, лимит, неверный ответ).
        """
        if self.mock:
            return MOCK_DATA.get(product, [])
        try:
            resp = requests.get(
                "https://vulners.com/api/v3/search/lucene/",
                params={"query": product, "size": 10},
                headers={"X-Api-Key": VULNERS_API_KEY},
                timeout=10,
            )
            if resp.status_code == 429:
                logger.warning("Vulners: превышен лимит запросов (429)")
                return None
            resp.raise_for_status()
            hits = resp.json()["data"]["search"]
            found, seen = [], set()
            for h in hits:
                src = h.get("_source", {})
                # Только записи об уязвимостях пакетов (не сканерные отчёты)
                if src.get("bulletinFamily") != "unix":
                    continue
                score = (src.get("cvss") or {}).get("score")
                for cve in src.get("cvelist", []):
                    if cve.startswith("CVE-") and score is not None and cve not in seen:
                        seen.add(cve)
                        found.append({"cve_id": cve, "cvss": float(score)})
            return found
        except (requests.RequestException, KeyError, TypeError, ValueError) as e:
            logger.warning("Vulners: ошибка для %s: %s", product, e)
            return None
