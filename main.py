"""Точка входа: сбор данных -> анализ -> риск -> реагирование -> отчёт."""

import argparse
import logging
import sys

from src.threat_monitor.config import DNS_THRESHOLD, EVENT_THRESHOLD
from src.threat_monitor.report import plot_analysis, plot_risk_levels, save_report
from src.threat_monitor.responder import Responder
from src.threat_monitor.risk import build_threats
from src.threat_monitor.suricata import SuricataLog
from src.threat_monitor.virustotal import VirusTotal
from src.threat_monitor.vulners import Vulners

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s",
    handlers=[logging.StreamHandler(sys.stdout), logging.FileHandler("analysis.log", encoding="utf-8")],
)
logger = logging.getLogger("main")


def parse_args():
    parser = argparse.ArgumentParser(description="Мониторинг и реагирование на угрозы")
    parser.add_argument("--logs", required=True, help="Путь к EVE JSON логу Suricata")
    parser.add_argument("--cvss-threshold", type=float, default=7.0,
                        help="Порог CVSS для уязвимостей (по умолчанию 7.0)")
    parser.add_argument("--report-format", choices=["json", "csv"], default="json",
                        help="Формат отчёта (по умолчанию json)")
    return parser.parse_args()


def run(args):
    logger.info("Пороги: событий=%d, DNS=%d, CVSS=%.1f",
                EVENT_THRESHOLD, DNS_THRESHOLD, args.cvss_threshold)

    # 1. Suricata
    log = SuricataLog(args.logs)
    events = log.load()
    analysis = log.analyze(events)

    # 2. VirusTotal для подозрительных IP
    vt = VirusTotal()
    vt_results = {i["ip"]: vt.check_ip(i["ip"]) for i in analysis["suspicious_ips"]}
    # None = данных нет: фактор VirusTotal не участвует в оценке риска

    # 3. Vulners для обнаруженных сервисов (только CVE с CVSS >= порога)
    vulners = Vulners()
    vulners_results = {}
    for product in set(analysis["services"].values()):
        found = vulners.search(product)
        if found is None:
            continue  # данных нет, не путаем с «уязвимостей нет»
        cves = [c for c in found if c["cvss"] >= args.cvss_threshold]
        if cves:
            vulners_results[product] = cves

    # 4. Оценка риска и реагирование
    threats = build_threats(analysis, vt_results, vulners_results)
    responder = Responder()
    responder.respond(threats)

    # 5. Отчёт и графики
    save_report(threats, len(events), args.report_format)
    plot_analysis(threats)
    plot_risk_levels(threats)
    logger.info("Анализ завершён. Угроз: %d", len(threats))


def main():
    try:
        run(parse_args())
        return 0
    except Exception:
        logger.exception("Критическая ошибка")
        return 1


if __name__ == "__main__":
    sys.exit(main())
