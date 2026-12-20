"""Генератор тестового EVE JSON лога Suricata."""

import json
import argparse
import os
import random
from collections import Counter
from datetime import datetime, timedelta
from typing import Dict, Any


# Фиксированный пул IP
ATTACKER_IPS = ["192.168.1.100", "10.0.0.50"]  # 2 атакующих
# Особо опасные IP: много событий и DNS-флуд,
# высокий балл VirusTotal -> уровень «критический», правило блокировки в Telegram
DANGEROUS_IPS = ["203.0.113.66", "198.51.100.23"]
NORMAL_IPS = ["192.168.1.10", "192.168.1.20", "192.168.1.30", "192.168.1.40"]  # 4 нормальных
ALL_IPS = ATTACKER_IPS + DANGEROUS_IPS + NORMAL_IPS

# Целевые порты для корреляции с Vulners
TARGET_PORTS = [22, 80, 445]

# Домены для DNS-флуда (для атакующего 10.0.0.50)
DNS_DOMAINS = [
    f"domain-{i}.example.com" for i in range(30)
]
NORMAL_DOMAINS = [
    "google.com",
    "github.com",
    "mail.ru",
    "stackoverflow.com",
    "python.org",
    "kaspersky.ru",
    "example.com",
    "yandex.ru"
]


def generate_flow_event(timestamp: datetime, src_ip: str, dest_ip: str, dest_port: int) -> Dict[str, Any]:
    """Генерирует flow событие."""
    return {
        "timestamp": timestamp.isoformat(),
        "event_type": "flow",
        "src_ip": src_ip,
        "dest_ip": dest_ip,
        "dest_port": dest_port,
        "proto": "tcp",
    }


def generate_dns_event(timestamp: datetime, src_ip: str, dest_ip: str, domain: str) -> Dict[str, Any]:
    """Генерирует DNS событие."""
    return {
        "timestamp": timestamp.isoformat(),
        "event_type": "dns",
        "src_ip": src_ip,
        "dest_ip": dest_ip,
        "dest_port": 53,
        "proto": "udp",
        "dns": {
            "type": "query",
            "rrname": domain,
        },
    }


def generate_ssh_event(timestamp: datetime, src_ip: str, dest_ip: str) -> Dict[str, Any]:
    """Генерирует SSH событие."""
    return {
        "timestamp": timestamp.isoformat(),
        "event_type": "ssh",
        "src_ip": src_ip,
        "dest_ip": dest_ip,
        "dest_port": 22,
        "proto": "tcp",
    }


def generate_http_event(timestamp: datetime, src_ip: str, dest_ip: str) -> Dict[str, Any]:
    """Генерирует HTTP событие."""
    return {
        "timestamp": timestamp.isoformat(),
        "event_type": "http",
        "src_ip": src_ip,
        "dest_ip": dest_ip,
        "dest_port": 80,
        "proto": "tcp",
    }


def generate_log(output_path: str, num_lines: int = 300) -> None:
    """Генерирует тестовый лог Suricata.

    Args:
        output_path: Путь для сохранения лога.
        num_lines: Количество строк (250-400).
    """
    os.makedirs(os.path.dirname(output_path), exist_ok=True)

    events = []
    base_time = datetime.now() - timedelta(hours=1)

    # Генерируем больше событий чем нужно, потом обрежем до num_lines
    attacker1_count = random.randint(80, 120)
    attacker2_dns_count = random.randint(80, 120)  # DNS-флуд
    attacker2_flow_count = random.randint(40, 60)  # дополнительные flow события
    
    normal_counts = {ip: random.randint(1, 3) for ip in NORMAL_IPS}
    
    current_time = base_time
    event_id = 0
    
    # Атакующий 1: смешанные события (flow, ssh, http)
    for _ in range(attacker1_count):
        current_time += timedelta(seconds=random.randint(1, 120))
        event_type = random.choice(["flow", "ssh", "http"])
        dest_port = random.choice(TARGET_PORTS)
        dest_ip = "10.0.0.1"  # внутренний сервер
        
        if event_type == "flow":
            events.append(generate_flow_event(current_time, ATTACKER_IPS[0], dest_ip, dest_port))
        elif event_type == "ssh":
            events.append(generate_ssh_event(current_time, ATTACKER_IPS[0], dest_ip))
        else:
            events.append(generate_http_event(current_time, ATTACKER_IPS[0], dest_ip))
        event_id += 1
    
    # Атакующий 2: DNS-флуд + несколько flow
    for _ in range(attacker2_dns_count):
        current_time += timedelta(seconds=random.randint(1, 10))
        domain = random.choice(DNS_DOMAINS)
        events.append(generate_dns_event(current_time, ATTACKER_IPS[1], "10.0.0.2", domain))
        event_id += 1
    
    # Добавляем несколько flow для атакующего 2
    for _ in range(attacker2_flow_count):
        current_time += timedelta(seconds=random.randint(1, 120))
        dest_port = random.choice(TARGET_PORTS)
        events.append(generate_flow_event(current_time, ATTACKER_IPS[1], "10.0.0.1", dest_port))
        event_id += 1
    
    # Особо опасные IP: много flow/ssh и DNS-флуд, чтобы попасть в критический уровень
    for ip in DANGEROUS_IPS:
        for _ in range(random.randint(60, 80)):
            current_time += timedelta(seconds=random.randint(1, 60))
            dest_port = random.choice(TARGET_PORTS)
            events.append(generate_flow_event(current_time, ip, "10.0.0.1", dest_port))
            event_id += 1
        for _ in range(random.randint(60, 80)):
            current_time += timedelta(seconds=random.randint(1, 10))
            domain = random.choice(DNS_DOMAINS)
            events.append(generate_dns_event(current_time, ip, "10.0.0.2", domain))
            event_id += 1

    # Нормальные IP: немного событий
    for ip in NORMAL_IPS:
        count = normal_counts[ip]
        for _ in range(count):
            current_time += timedelta(seconds=random.randint(10, 300))
            event_type = random.choice(["flow", "dns", "http"])
            dest_ip = "10.0.0.1"
            
            if event_type == "flow":
                dest_port = random.choice(TARGET_PORTS)
                events.append(generate_flow_event(current_time, ip, dest_ip, dest_port))
            elif event_type == "dns":
                domain = random.choice(NORMAL_DOMAINS)
                events.append(generate_dns_event(current_time, ip, "10.0.0.2", domain))
            else:
                events.append(generate_http_event(current_time, ip, dest_ip))
            event_id += 1
    
    # Перемешиваем события для реалистичности
    random.shuffle(events)

    # Ограничиваем количество строк. Опасные события ставим первыми,
    # чтобы обрезка не отбросила их целиком.
    dangerous = [e for e in events if e.get("src_ip") in DANGEROUS_IPS]
    others = [e for e in events if e.get("src_ip") not in DANGEROUS_IPS]
    events = (dangerous + others)[:num_lines]
    random.shuffle(events)
    
    # Записываем в файл
    with open(output_path, "w", encoding="utf-8") as f:
        for event in events:
            f.write(json.dumps(event, ensure_ascii=False) + "\n")
    
    # Фактическая статистика по итоговому файлу (после shuffle и обрезки до num_lines)
    actual_counts = Counter(e.get("src_ip", "?") for e in events)
    print(f"Сгенерировано {len(events)} событий в {output_path}")
    for ip in ATTACKER_IPS:
        print(f"Атакующий {ip}: {actual_counts.get(ip, 0)} событий")
    for ip in DANGEROUS_IPS:
        print(f"Опасный {ip}: {actual_counts.get(ip, 0)} событий")
    for ip in NORMAL_IPS:
        print(f"Нормальный {ip}: {actual_counts.get(ip, 0)} событий")


def main() -> None:
    parser = argparse.ArgumentParser(description="Генератор тестового лога Suricata EVE JSON")
    parser.add_argument(
        "--output",
        default="logs/eve.json",
        help="Путь для сохранения лога (по умолчанию: logs/eve.json)",
    )
    parser.add_argument(
        "--lines",
        type=int,
        default=300,
        help="Количество строк (250-400, по умолчанию 300)",
    )
    args = parser.parse_args()
    
    generate_log(args.output, args.lines)


if __name__ == "__main__":
    main()
