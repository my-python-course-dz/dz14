"""Тесты функций анализа (запускаются в локальном режиме)."""

import pandas as pd

from src.threat_monitor.risk import risk_level, risk_score
from src.threat_monitor.suricata import SuricataLog
from src.threat_monitor.virustotal import VirusTotal


def test_risk_score_and_level_for_critical_threat():
    # CVSS 9.8 и 5 срабатываний AV дают критический уровень
    score = risk_score(cvss=9.8, vt_malicious=5, event_count=20)
    assert score >= 75
    assert risk_level(score) == "критический"


def test_risk_score_without_data_is_low():
    assert risk_score() == 0.0
    assert risk_level(0.0) == "низкий"


def test_suricata_detects_suspicious_ip_by_event_count():
    events = pd.DataFrame([{"event_type": "flow", "src_ip": "192.168.1.100", "dest_port": 22}
                           for _ in range(6)])
    analysis = SuricataLog("unused.json").analyze(events)
    assert [i["ip"] for i in analysis["suspicious_ips"]] == ["192.168.1.100"]
    assert analysis["services"] == {22: "OpenSSH 7.4"}


def test_suricata_reads_log_and_skips_corrupted_line(tmp_path):
    log = tmp_path / "eve.json"
    log.write_text('{"src_ip": "1.1.1.1"}\nnot json\n{"src_ip": "2.2.2.2"}\n',
                   encoding="utf-8")
    assert len(SuricataLog(log).load()) == 2


def test_virustotal_mock_returns_known_ip_result():
    assert VirusTotal(mock=True).check_ip("192.168.1.100") == 5
    assert VirusTotal(mock=True).check_ip("1.2.3.4") == 0


def test_missing_vt_data_is_excluded_from_risk():
    # None (нет данных VT) не должен считаться нулём: score берётся по CVSS и частоте
    from src.threat_monitor.risk import risk_score as score
    assert score(cvss=None, vt_malicious=None, event_count=10) == 100.0
    assert score(cvss=None, vt_malicious=0, event_count=5) < score(cvss=None, vt_malicious=None, event_count=5) + 1
