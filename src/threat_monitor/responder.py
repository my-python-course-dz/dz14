"""Реагирование на угрозы по уровню риска (имитация блокировки и уведомления)."""

import logging
import os

import requests

from .config import TG_BOT_TOKEN, TG_CHAT_ID

logger = logging.getLogger(__name__)


def send_telegram(text):
    """Отправляет сообщение в Telegram; без токена только выводит в журнал."""
    if not (TG_BOT_TOKEN and TG_CHAT_ID):
        logger.info("Telegram (имитация): %s", text)
        return
    try:
        requests.post(
            f"https://api.telegram.org/bot{TG_BOT_TOKEN}/sendMessage",
            json={"chat_id": TG_CHAT_ID, "text": text},
            timeout=10,
        ).raise_for_status()
    except requests.RequestException as e:
        # Текст ошибки содержит URL с токеном бота — выводим только тип ошибки
        logger.warning("Telegram: ошибка отправки (%s)", type(e).__name__)


class Responder:
    """Реагирует на угрозы:

    - критический: имитация блокировки IP + уведомление;
    - высокий: только уведомление;
    - средний/низкий: запись в журнал.
    """

    def __init__(self, reports_dir="reports"):
        self.reports_dir = reports_dir
        self.iptables_rules = []

    def respond(self, threats):
        for threat in threats:
            self._handle(threat)
        if self.iptables_rules:
            self._save_rules()

    def _handle(self, threat):
        level = threat["risk_level"]
        text = f"[{level}] {threat['indicator']} (риск {threat['risk_score']})"
        if level == "критический":
            logger.warning(text)
            if threat["type"] == "suspicious_ip":
                rule = f"iptables -A INPUT -s {threat['indicator']} -j DROP"
                self.iptables_rules.append(rule)
                logger.warning("Имитация блокировки: %s", rule)
                # Для опасного IP в уведомление добавляем готовое правило
                text += f"\nПравило для блокировки:\n{rule}"
            send_telegram(text)
        elif level == "высокий":
            logger.warning(text)
            send_telegram(text)
        else:
            logger.info(text)

    def _save_rules(self):
        os.makedirs(self.reports_dir, exist_ok=True)
        path = os.path.join(self.reports_dir, "iptables_rules.sh")
        with open(path, "w", encoding="utf-8") as f:
            f.write("#!/bin/bash\n# Правила для проверки (не применяются автоматически)\n")
            f.write("\n".join(self.iptables_rules) + "\n")
        logger.info("Правила iptables сохранены: %s", path)
