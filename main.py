"""Точка входа: сбор, анализ, реакция, отчет и визуализация."""

import argparse
import json
import logging
from pathlib import Path

from analysis import analyze
from reporting import save_charts, save_reports
from response import respond
from sources import load_demo_vt, load_live_vt, load_suricata


BASE_DIR = Path(__file__).resolve().parent
LOGGER = logging.getLogger(__name__)


def positive_int(value):
    """Проверяет целочисленный порог из командной строки."""
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("Укажите число больше нуля.")
    return number


def parse_args():
    parser = argparse.ArgumentParser(
        description="Учебный мониторинг сетевых угроз"
    )
    parser.add_argument("--config", type=Path, help="Путь к настройкам JSON")
    parser.add_argument("--mode", choices=["demo", "live"], default="demo")
    parser.add_argument("--log", type=Path, help="Путь к журналу Suricata")
    parser.add_argument("--dns-threshold", type=positive_int,
                        help="Порог DNS-запросов за минуту")
    parser.add_argument("--format", choices=["json", "csv", "both"],
                        default="both", help="Формат отчета")
    parser.add_argument("--output", type=Path, help="Папка результатов")
    parser.add_argument("--telegram", action="store_true",
                        help="Разрешить реальную отправку уведомлений")
    return parser.parse_args()


def read_config(path=None):
    """Читает шаблон, поверх него локальный файл с настройками."""
    with (BASE_DIR / "config.example.json").open(encoding="utf-8") as file:
        config = json.load(file)

    if path is None:
        path = BASE_DIR / "config.json"
        if not path.exists():
            return config

    try:
        with path.open(encoding="utf-8") as file:
            local = json.load(file)
        if not isinstance(local, dict):
            raise ValueError("JSON object expected")
        for key in config:
            if key not in local:
                continue
            value = local[key]
            if type(value) is not type(config[key]):
                raise ValueError("Invalid configuration type")
            if type(value) is int and value < 1:
                raise ValueError("Invalid positive threshold")
            if key == "live_ips" and not all(
                isinstance(ip, str) for ip in value
            ):
                raise ValueError("Invalid IP list")
        config.update(local)
    except (OSError, ValueError):
        LOGGER.warning("Настройки недоступны: используется шаблон.")
    return config


def setup_logging(output):
    """Ведет журнал в файл и одновременно выводит его в консоль."""
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s | %(levelname)s | %(message)s",
        datefmt="%H:%M:%S",
        handlers=[
            logging.StreamHandler(),
            logging.FileHandler(output / "monitor.log", encoding="utf-8")
        ],
        force=True
    )


def main():
    args = parse_args()
    # Сначала временный обработчик, чтобы показать проблемы с config.
    logging.basicConfig(
        level=logging.INFO, format="%(levelname)s | %(message)s"
    )
    config = read_config(args.config)
    if args.dns_threshold is not None:
        config["dns_threshold"] = args.dns_threshold

    if args.mode == "live":
        output = args.output or BASE_DIR / config["live_output"]
    else:
        output = args.output or BASE_DIR / config["demo_output"]
    try:
        output.mkdir(parents=True, exist_ok=True)
        setup_logging(output)
    except OSError:
        LOGGER.error("Не удалось создать каталог результатов.")
        return 1

    log_setting = "live_log_path" if args.mode == "live" else "log_path"
    log_path = args.log or BASE_DIR / config[log_setting]
    LOGGER.info("Запуск мониторинга: %s", args.mode)
    events, log_info = load_suricata(log_path)
    if args.mode == "demo":
        reputation, vt_info = load_demo_vt(
            BASE_DIR / config["demo_vt_path"]
        )
    else:
        reputation, vt_info = load_live_vt(config, events["ip"])

    LOGGER.info("VirusTotal: %s", vt_info)
    threats = analyze(events, reputation, config)
    respond(threats, config, args.mode, args.telegram)
    stats = {
        "mode": args.mode,
        "sources": {"suricata": log_info, "virustotal": vt_info},
        "dns_threshold": config["dns_threshold"],
        "malicious_threshold": config["malicious_threshold"],
        "suspicious_threshold": config["suspicious_threshold"],
        "matched_ips": len(set(events["ip"]) & {
            ip for ip, item in reputation.items()
            if item["vt_status"] in ("demo", "api")
        }),
        "threat_count": len(threats)
    }

    try:
        save_reports(threats, stats, output, args.format)
        save_charts(threats, output, args.mode)
    except OSError:
        LOGGER.error("Не удалось сохранить результаты.")
        return 1

    LOGGER.info("Совпадений по IP: %d", stats["matched_ips"])
    LOGGER.info("Потенциальных угроз: %d", len(threats))
    LOGGER.info("Отчет и два графика сохранены.")
    if log_info["status"] != "ok" or vt_info["status"] != "ok":
        LOGGER.warning("Результаты могут быть неполными: см. статусы.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
