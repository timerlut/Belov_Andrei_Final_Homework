"""Создает небольшие воспроизводимые учебные логи Suricata EVE."""

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path


def build_events(ip, dns_counts, severity=0):
    """Формирует DNS-запросы и при необходимости один alert."""
    events = []
    start = datetime(2026, 12, 16, 10, 0, tzinfo=timezone.utc)

    for minute, count in enumerate(dns_counts):
        for index in range(count):
            timestamp = start + timedelta(minutes=minute, seconds=index)
            events.append({
                "timestamp": timestamp.isoformat(),
                "event_type": "dns",
                "src_ip": ip,
                "dest_ip": "192.0.2.53",
                "proto": "UDP",
                "dns": {
                    "type": "request",
                    "queries": [{"rrname": f"host-{index}.example.test",
                                 "rrtype": "A"}]
                }
            })

    if severity:
        events.append({
            "timestamp": start.isoformat(),
            "event_type": "alert",
            "src_ip": ip,
            "dest_ip": "192.0.2.53",
            "proto": "TCP",
            "alert": {
                "signature": "Training alert",
                "severity": severity
            }
        })

    return events


def write_log(path, events):
    """Записывает по одному JSON-объекту на строку."""
    with path.open("w", encoding="utf-8") as file:
        for event in events:
            file.write(json.dumps(event, ensure_ascii=False) + "\n")


def main():
    data = Path(__file__).resolve().parent / "data"
    data.mkdir(exist_ok=True)
    events = []
    # Документационные IP-адреса: события полностью вымышлены.
    scenarios = [
        ("192.0.2.10", [20, 3], 1),
        ("192.0.2.20", [12, 4], 2),
        ("198.51.100.30", [10, 2], 2),
        ("198.51.100.40", [2, 1], 3),
        ("203.0.113.50", [11, 0], 0),
        ("203.0.113.60", [6, 5], 0),
    ]
    for ip, counts, severity in scenarios:
        events.extend(build_events(ip, counts, severity))
    write_log(data / "suricata.log", events)

    # Отдельный пример только для проверки подключения к API.
    # Эти публичные IP не объявляются вредоносными.
    live_events = build_events("8.8.8.8", [12], 0)
    live_events.extend(build_events("1.1.1.1", [2], 0))
    write_log(data / "live_example.log", live_events)
    print(f"Учебный журнал: {len(events)} событий.")


if __name__ == "__main__":
    main()
