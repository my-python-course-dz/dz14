"""Корреляция источников, оценка риска и уровень угрозы."""

LEVELS = [(75, "критический"), (50, "высокий"), (25, "средний"), (0, "низкий")]


def risk_score(cvss=None, vt_malicious=None, event_count=None):
    """Считает риск 0-100 по взвешенной сумме доступных факторов.

    CVSS (вес 0.4, /10), VirusTotal (вес 0.4, /5), частота событий (вес 0.2, /10).
    Факторы без данных (None) в сумму не входят.
    """
    factors = [
        (0.4, cvss, 10),
        (0.4, vt_malicious, 5),
        (0.2, event_count, 10),
    ]
    present = [(w, min(v / d, 1.0)) for w, v, d in factors if v is not None]
    if not present:
        return 0.0
    total_weight = sum(w for w, _ in present)
    return round(100 * sum(w * f for w, f in present) / total_weight, 2)


def risk_level(score):
    """Переводит числовой риск в уровень: низкий/средний/высокий/критический."""
    return next(level for bound, level in LEVELS if score >= bound)


def build_threats(analysis, vt_results, vulners_results):
    """Формирует список угроз: подозрительные IP (+VT) и CVE по сервисам (+Vulners).

    vt_results: {ip: число срабатываний или None (нет данных)};
    vulners_results: {продукт: [CVE]}.
    """
    threats = []
    for item in analysis["suspicious_ips"]:
        vt = vt_results.get(item["ip"])
        threats.append({
            "type": "suspicious_ip",
            "indicator": item["ip"],
            "cvss": None,
            "vt_malicious": vt,
            "event_count": item["event_count"],
            "sources": ["suricata"] + (["virustotal"] if vt else []),
        })
    for product, cves in vulners_results.items():
        for cve in cves:
            threats.append({
                "type": "vulnerability",
                "indicator": f"{product} ({cve['cve_id']})",
                "cvss": cve["cvss"],
                "vt_malicious": None,
                "event_count": None,
                "sources": ["suricata", "vulners"],
            })
    for threat in threats:
        threat["risk_score"] = risk_score(
            threat["cvss"], threat["vt_malicious"], threat["event_count"])
        threat["risk_level"] = risk_level(threat["risk_score"])
    return threats
