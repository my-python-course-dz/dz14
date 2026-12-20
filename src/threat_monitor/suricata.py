"""Чтение и подготовка EVE JSON лога Suricata с помощью pandas."""

import json
import logging

import pandas as pd

from .config import DNS_THRESHOLD, EVENT_THRESHOLD

logger = logging.getLogger(__name__)

# Порт -> сервис, который ищется в Vulners
PORT_TO_PRODUCT = {22: "OpenSSH 7.4", 80: "nginx 1.18.0", 445: "Samba 4.13"}

LOG_SIZE = 10_000  # строк за один проход при чтении большого лога


class SuricataLog:
    """Читает лог Suricata порциями и готовит данные для анализа через pandas."""

    def __init__(self, path, LOG_SIZE=LOG_SIZE):
        self.path = path
        self.LOG_SIZE = LOG_SIZE

    def load(self):
        """Возвращает DataFrame событий. Повреждённые строки пропускаются
        с предупреждением, отсутствие или ошибка чтения файла не нарущаеют работу."""
        chunks = []
        try:
            with open(self.path, encoding="utf-8") as f:
                reader = pd.read_json(f, lines=True, chunksize=self.LOG_SIZE)
                for chunk in reader:
                    chunks.append(chunk)
        except FileNotFoundError:
            logger.warning("Файл лога не найден: %s", self.path)
            return pd.DataFrame()
        except ValueError as e:
            # Повреждённая строка: читаем построчно, пропуская плохие
            logger.warning("Лог содержит повреждённые строки (%s), читаем построчно", e)
            return self._load_skipping_bad_lines()
        except OSError as e:
            logger.warning("Ошибка чтения лога %s: %s", self.path, e)
            return pd.DataFrame()

        df = pd.concat(chunks, ignore_index=True) if chunks else pd.DataFrame()
        logger.info("Прочитано событий: %d", len(df))
        return df

    def _load_skipping_bad_lines(self):
        """Резервный путь: разбирает JSON построчно и отбрасывает повреждённые строки."""
        records = []
        with open(self.path, encoding="utf-8") as f:
            for num, line in enumerate(f, 1):
                if not line.strip():
                    continue
                try:
                    records.append(json.loads(line))
                except json.JSONDecodeError:
                    logger.warning("Повреждённая строка %d в %s", num, self.path)
        logger.info("Прочитано событий: %d", len(records))
        return pd.DataFrame(records)

    def analyze(self, df):
        """Находит подозрительные IP (по числу событий или DNS) и сервисы по портам."""
        if df.empty or "src_ip" not in df:
            return {"suspicious_ips": [], "services": {}}

        df = df.dropna(subset=["src_ip"])
        totals = df.groupby("src_ip").size().rename("event_count")
        if "event_type" in df:
            dns = df[df["event_type"] == "dns"].groupby("src_ip").size().rename("dns_count")
        else:
            dns = pd.Series(dtype=int, name="dns_count")

        stats = pd.concat([totals, dns], axis=1).fillna(0).astype(int)
        suspicious_mask = (stats["event_count"] >= EVENT_THRESHOLD) | \
                          (stats["dns_count"] >= DNS_THRESHOLD)
        suspicious = [
            {"ip": ip, "event_count": int(row.event_count), "dns_count": int(row.dns_count)}
            for ip, row in stats[suspicious_mask].iterrows()
        ]

        services = {}
        if "event_type" in df and "dest_port" in df:
            flows = df[df["event_type"] == "flow"].dropna(subset=["dest_port"])
            ports = flows["dest_port"].astype(int)
            for port in ports[ports.isin(PORT_TO_PRODUCT)].unique():
                services[int(port)] = PORT_TO_PRODUCT[int(port)]

        logger.info("Подозрительных IP: %d, сервисов: %d", len(suspicious), len(services))
        return {"suspicious_ips": suspicious, "services": services}
