"""Загрузка EVE JSON и работа с VirusTotal API v3."""

import ipaddress
import json
import logging
from pathlib import Path

import pandas as pd
import requests


LOGGER = logging.getLogger(__name__)
VT_URL = "https://www.virustotal.com/api/v3/ip_addresses/"
EVENT_COLUMNS = ["ip", "timestamp", "event_type", "severity"]


def load_suricata(path):
    """Читает DNS-запросы и alert; поврежденные строки пропускает."""
    events = []
    invalid = 0
    ignored = 0
    status = "ok"

    try:
        # Двоичный режим позволяет пропустить отдельную строку не в UTF-8.
        with Path(path).open("rb") as file:
            for number, line in enumerate(file, start=1):
                if not line.strip():
                    continue
                try:
                    record = json.loads(line.decode("utf-8"))
                    if not isinstance(record, dict):
                        raise ValueError("JSON object expected")
                    event_type = record["event_type"]
                    if event_type == "dns":
                        dns = record["dns"]
                        if dns.get("type") not in ("query", "request"):
                            ignored += 1
                            continue
                        severity = 0
                    elif event_type == "alert":
                        severity = record["alert"]["severity"]
                        if type(severity) is not int or severity not in (
                            1, 2, 3
                        ):
                            raise ValueError("Invalid severity")
                    else:
                        ignored += 1
                        continue

                    ip = str(ipaddress.ip_address(record["src_ip"]))
                    if not isinstance(record["timestamp"], str):
                        raise ValueError("Invalid timestamp")
                    timestamp = pd.Timestamp(record["timestamp"])
                    if pd.isna(timestamp) or timestamp.tzinfo is None:
                        raise ValueError("Timestamp must include timezone")
                    # Проверяем, что дата входит в диапазон pandas.
                    timestamp = pd.to_datetime(timestamp.value, utc=True)
                    events.append({
                        "ip": ip,
                        "timestamp": timestamp,
                        "event_type": event_type,
                        "severity": severity
                    })
                except (ValueError, KeyError, TypeError, AttributeError,
                        OverflowError):
                    invalid += 1
                    LOGGER.warning("Suricata: пропущена строка %d", number)
    except OSError:
        LOGGER.warning("Suricata: журнал недоступен.")
        status = "unavailable"

    if invalid and status == "ok":
        status = "partial"

    frame = pd.DataFrame(events, columns=EVENT_COLUMNS)
    info = {
        "status": status,
        "valid_events": len(events),
        "invalid_lines": invalid,
        "ignored_events": ignored
    }
    LOGGER.info("Suricata: %s", info)
    return frame, info


def parse_vt_stats(payload):
    """Извлекает два счетчика из структуры ответа API v3."""
    stats = payload["data"]["attributes"]["last_analysis_stats"]
    malicious = stats["malicious"]
    suspicious = stats["suspicious"]
    if any(type(value) is not int or value < 0
           for value in (malicious, suspicious)):
        raise ValueError("Invalid detection count")
    return malicious, suspicious


def load_demo_vt(path):
    """Читает независимый учебный набор ответов VirusTotal."""
    results = {}
    try:
        with Path(path).open(encoding="utf-8") as file:
            records = json.load(file)
        if not isinstance(records, dict):
            raise ValueError("JSON object expected")
    except (OSError, ValueError):
        LOGGER.warning("VirusTotal: учебный набор недоступен или поврежден.")
        return results, {"status": "unavailable", "checked_ips": 0}

    status = "ok"
    for ip, payload in records.items():
        try:
            ip = str(ipaddress.ip_address(ip))
            malicious, suspicious = parse_vt_stats(payload)
            results[ip] = {
                "malicious": malicious,
                "suspicious": suspicious,
                "vt_status": "demo"
            }
        except (ValueError, KeyError, TypeError):
            LOGGER.warning("VirusTotal: поврежден учебный ответ.")
            status = "partial"
    return results, {"status": status, "checked_ips": len(results)}


def fetch_vt_ip(ip, api_key, timeout):
    """Запрашивает отчет по одному IP. Не печатает ключ или ответ API."""
    try:
        response = requests.get(
            VT_URL + ip,
            headers={"x-apikey": api_key},
            timeout=timeout,
            allow_redirects=False
        )
        if response.status_code == 429:
            LOGGER.warning("VirusTotal: превышен лимит запросов (429).")
            return {"vt_status": "rate_limited"}
        response.raise_for_status()
        malicious, suspicious = parse_vt_stats(response.json())
        return {
            "malicious": malicious,
            "suspicious": suspicious,
            "vt_status": "api"
        }
    except requests.Timeout:
        LOGGER.warning("VirusTotal: превышено время ожидания.")
        return {"vt_status": "timeout"}
    except requests.RequestException:
        LOGGER.warning("VirusTotal: ошибка HTTP или соединения.")
        return {"vt_status": "http_error"}
    except (ValueError, KeyError, TypeError):
        LOGGER.warning("VirusTotal: некорректный ответ.")
        return {"vt_status": "invalid_response"}


def load_live_vt(config, observed_ips=None):
    """Проверяет IP из журнала, разрешенные в настройках."""
    results = {}
    if not config["vt_api_key"]:
        LOGGER.warning("VirusTotal: ключ не задан, API пропущен.")
        return results, {"status": "no_key", "checked_ips": 0}

    checked = 0
    observed_ips = set(observed_ips) if observed_ips is not None else set()
    for value in config["live_ips"]:
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            LOGGER.warning("VirusTotal: некорректный IP в списке.")
            continue
        if not address.is_global:
            LOGGER.warning("VirusTotal: непубличный IP пропущен.")
            continue
        ip = str(address)
        # Если лог недоступен, разрешенный список дает второй источник.
        if observed_ips and ip not in observed_ips:
            continue
        if ip in results:
            continue
        if checked >= config["max_api_checks"]:
            LOGGER.warning("VirusTotal: достигнут лимит проверок за запуск.")
            break
        result = fetch_vt_ip(
            ip, config["vt_api_key"], config["timeout"]
        )
        results[ip] = result
        checked += 1
        if result["vt_status"] == "rate_limited":
            break

    success = sum(item["vt_status"] == "api" for item in results.values())
    if not success:
        status = "unavailable" if checked else "no_candidates"
    elif success == len(results):
        status = "ok"
    else:
        status = "partial"
    return results, {"status": status, "checked_ips": success,
                     "attempted_ips": checked}
