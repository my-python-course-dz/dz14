"""Сохранение отчёта в JSON или CSV и построение графиков."""

import csv
import json
import logging
import os
from collections import Counter
from datetime import datetime

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

logger = logging.getLogger(__name__)

LEVEL_COLORS = {"низкий": "green", "средний": "gold",
                "высокий": "orange", "критический": "red"}


def save_report(threats, total_events, fmt, reports_dir="reports"):
    """Записывает отчёт report.json или report.csv и возвращает путь к нему."""
    os.makedirs(reports_dir, exist_ok=True)
    if fmt == "csv":
        path = os.path.join(reports_dir, "report.csv")
        fields = ["type", "indicator", "cvss", "vt_malicious", "event_count",
                  "risk_score", "risk_level"]
        with open(path, "w", encoding="utf-8", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
            writer.writeheader()
            writer.writerows(threats)
    else:
        path = os.path.join(reports_dir, "report.json")
        report = {
            "generated_at": datetime.now().isoformat(timespec="seconds"),
            "total_events": total_events,
            "summary": dict(Counter(t["risk_level"] for t in threats)),
            "threats": threats,
        }
        with open(path, "w", encoding="utf-8") as f:
            json.dump(report, f, ensure_ascii=False, indent=2)
    logger.info("Отчёт сохранён: %s", path)
    return path


def plot_analysis(threats, reports_dir="reports"):
    """График: топ-5 IP по событиям и распределение CVSS."""
    os.makedirs(reports_dir, exist_ok=True)
    ips = sorted((t for t in threats if t["type"] == "suspicious_ip"),
                 key=lambda t: t["event_count"], reverse=True)[:5]
    cvss = [t["cvss"] for t in threats if t["type"] == "vulnerability"]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(12, 5))
    ax1.bar([t["indicator"] for t in ips], [t["event_count"] for t in ips], color="steelblue")
    ax1.set_title("Топ-5 IP по числу событий")
    ax1.tick_params(axis="x", rotation=30)
    ax2.hist(cvss, bins=10, range=(0, 10), color="coral", edgecolor="black")
    ax2.set_title("Распределение CVSS")
    ax2.set_xlabel("CVSS балл")
    path = os.path.join(reports_dir, "analysis.png")
    fig.tight_layout()
    fig.savefig(path, dpi=120)
    plt.close(fig)
    logger.info("График сохранён: %s", path)
    return path


def plot_risk_levels(threats, reports_dir="reports"):
    """График распределения угроз по уровням риска (блок А)."""
    os.makedirs(reports_dir, exist_ok=True)
    counts = Counter(t["risk_level"] for t in threats)
    levels = list(LEVEL_COLORS)
    fig, ax = plt.subplots(figsize=(7, 5))
    ax.bar(levels, [counts.get(lv, 0) for lv in levels],
           color=[LEVEL_COLORS[lv] for lv in levels], edgecolor="black")
    ax.set_title("Угрозы по уровням риска")
    ax.set_ylabel("Количество")
    path = os.path.join(reports_dir, "risk_levels.png")
    fig.tight_layout()
    fig.savefig(path, dpi=120)
    plt.close(fig)
    logger.info("График сохранён: %s", path)
    return path
