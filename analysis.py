"""Группировка событий, корреляция по IP и расчет риска."""

import pandas as pd


RISK_LEVELS = ["low", "medium", "high", "critical"]
RUS_LEVELS = {
    "low": "Низкий",
    "medium": "Средний",
    "high": "Высокий",
    "critical": "Критический"
}
REPORT_COLUMNS = [
    "ip", "observed_in_log", "dns_count", "peak_dns_per_minute",
    "alert_count", "max_alert_severity", "vt_malicious",
    "vt_suspicious", "vt_status", "reasons", "dns_points",
    "alert_points", "vt_points", "risk_score", "risk_level",
    "action", "notification_status"
]


def summarize_events(events):
    """Возвращает счетчики по IP и максимум DNS за календарную минуту."""
    summary = {}
    if events.empty:
        return summary

    events = events.copy()
    events["minute"] = pd.to_datetime(
        events["timestamp"], utc=True
    ).dt.floor("min")

    for ip, group in events.groupby("ip"):
        dns = group[group["event_type"] == "dns"]
        alerts = group[group["event_type"] == "alert"]
        peak = int(dns.groupby("minute").size().max()) if len(dns) else 0
        # В Suricata severity=1 серьезнее, чем severity=3.
        severity = int(alerts["severity"].min()) if len(alerts) else 0
        summary[ip] = {
            "dns_count": len(dns),
            "peak_dns_per_minute": peak,
            "alert_count": len(alerts),
            "max_alert_severity": severity
        }
    return summary


def calculate_risk(peak_dns, severity, malicious, suspicious, threshold):
    """Риск от 0 до 100: активность + alert + репутация."""
    dns_points = min(30, round(30 * peak_dns / (2 * threshold)))
    alert_points = {0: 0, 1: 30, 2: 20, 3: 10}[severity]
    # None означает отсутствие сведений, а не чистый результат API.
    vt_points = min(40, 4 * (malicious or 0) + 2 * (suspicious or 0))
    score = dns_points + alert_points + vt_points
    return dns_points, alert_points, vt_points, score


def risk_level(score):
    """Преобразует численную оценку в один из четырех уровней."""
    if score >= 75:
        return "critical"
    if score >= 50:
        return "high"
    if score >= 25:
        return "medium"
    return "low"


def analyze(events, reputation, config):
    """Сопоставляет локальные события и репутацию по одному IP."""
    summary = summarize_events(events)
    threats = []
    # Объединение сохраняет данные даже при отказе одного источника.
    for ip in sorted(set(summary) | set(reputation)):
        local = summary.get(ip, {})
        vt = reputation.get(ip, {})
        peak = local.get("peak_dns_per_minute", 0)
        severity = local.get("max_alert_severity", 0)
        malicious = vt.get("malicious")
        suspicious = vt.get("suspicious")

        reasons = []
        if peak >= config["dns_threshold"]:
            reasons.append("DNS_SPIKE")
        if local.get("alert_count", 0):
            reasons.append("SURICATA_ALERT")
        if (malicious or 0) >= config["malicious_threshold"]:
            reasons.append("VT_MALICIOUS")
        if (suspicious or 0) >= config["suspicious_threshold"]:
            reasons.append("VT_SUSPICIOUS")

        # Обычный трафик без признаков угрозы не попадает в отчет.
        if not reasons:
            continue

        dns, alert, vt_score, score = calculate_risk(
            peak, severity, malicious, suspicious, config["dns_threshold"]
        )
        threats.append({
            "ip": ip,
            "observed_in_log": ip in summary,
            "dns_count": local.get("dns_count", 0),
            "peak_dns_per_minute": peak,
            "alert_count": local.get("alert_count", 0),
            "max_alert_severity": severity,
            "vt_malicious": malicious,
            "vt_suspicious": suspicious,
            "vt_status": vt.get("vt_status", "not_checked"),
            "reasons": reasons,
            "dns_points": dns,
            "alert_points": alert,
            "vt_points": vt_score,
            "risk_score": score,
            "risk_level": risk_level(score)
        })
    return sorted(threats, key=lambda row: (-row["risk_score"], row["ip"]))
