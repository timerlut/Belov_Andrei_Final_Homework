"""Безопасная имитация реакции и отправка сообщений в Telegram."""

import logging

import requests

from analysis import RUS_LEVELS


LOGGER = logging.getLogger(__name__)


def send_telegram(message, config):
    """Отправляет уведомление, если пользователь настроил бота."""
    token = config["telegram_bot_token"]
    chat_id = config["telegram_chat_id"]
    if not token or not chat_id:
        LOGGER.warning("Telegram: не заданы токен или chat_id.")
        return "not_configured"

    # URL содержит секрет, поэтому не выводим его и тексты исключений.
    try:
        result = requests.post(
            f"https://api.telegram.org/bot{token}/sendMessage",
            json={"chat_id": chat_id, "text": message},
            timeout=config["timeout"],
            allow_redirects=False
        )
        if result.status_code == 429:
            LOGGER.warning("Telegram: превышен лимит (429).")
            return "rate_limited"
        result.raise_for_status()
        if result.json().get("ok") is True:
            LOGGER.info("Telegram: уведомление отправлено.")
            return "sent"
        LOGGER.warning("Telegram: API не подтвердил отправку.")
        return "failed"
    except (requests.RequestException, ValueError, AttributeError):
        LOGGER.warning("Telegram: не удалось отправить уведомление.")
        return "failed"


def respond(threats, config, mode, telegram_enabled=False):
    """Добавляет в каждую угрозу действие и статус уведомления."""
    for threat in threats:
        level = threat["risk_level"]
        message = (
            f"[{mode.upper()}] {threat['ip']} | "
            f"{RUS_LEVELS[level]} риск: {threat['risk_score']}/100"
        )
        threat["notification_status"] = "not_required"

        if level == "critical":
            threat["action"] = "simulate_block_and_notify"
            LOGGER.warning("%s | Имитация блокировки IP", message)
        elif level == "high":
            threat["action"] = "notify"
            LOGGER.warning("%s | Уведомление", message)
        elif level == "medium":
            threat["action"] = "manual_review"
            LOGGER.info("%s | Рекомендована ручная проверка", message)
        else:
            threat["action"] = "log"
            LOGGER.info("%s | Запись в журнал", message)

        if level in ("critical", "high"):
            if telegram_enabled:
                threat["notification_status"] = send_telegram(
                    message, config
                )
            else:
                threat["notification_status"] = "simulated"
                LOGGER.info("Telegram (имитация): %s", message)
