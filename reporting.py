"""Сохранение отчетов и двух графиков по результатам анализа."""

import json

import matplotlib.pyplot as plt
import pandas as pd
import seaborn as sns

from analysis import REPORT_COLUMNS, RISK_LEVELS, RUS_LEVELS


plt.switch_backend("Agg")


def save_reports(threats, metadata, output, report_format):
    """JSON содержит сводку источников, CSV удобен для Excel."""
    if report_format in ("json", "both"):
        report = {"summary": metadata, "threats": threats}
        with (output / "report.json").open("w", encoding="utf-8") as file:
            json.dump(report, file, ensure_ascii=False, indent=2)
            file.write("\n")

    if report_format in ("csv", "both"):
        frame = pd.DataFrame(threats, columns=REPORT_COLUMNS)
        frame["reasons"] = frame["reasons"].apply(
            lambda reasons: ", ".join(reasons)
        )
        frame.insert(0, "mode", metadata["mode"])
        frame.to_csv(
            output / "report.csv", index=False, encoding="utf-8-sig"
        )


def save_charts(threats, output, mode):
    """Строит топ-5 IP и распределение по всем четырем уровням."""
    sns.set_theme(style="whitegrid", font="DejaVu Sans")
    frame = pd.DataFrame(threats, columns=REPORT_COLUMNS)
    label = "Учебные данные" if mode == "demo" else "Онлайн-режим"

    fig, ax = plt.subplots(figsize=(8, 4.5))
    top = frame.sort_values(
        ["peak_dns_per_minute", "risk_score"], ascending=False
    ).head(5)
    if top.empty:
        ax.text(0.5, 0.5, "Угрозы не обнаружены", ha="center",
                va="center", transform=ax.transAxes)
        ax.set_yticks([])
        ax.set_xlim(0, 1)
    else:
        sns.barplot(data=top, y="ip", x="peak_dns_per_minute",
                    color="#376eaa", ax=ax)
        ax.bar_label(ax.containers[0], padding=4, fmt="%d")
        ax.set_xlim(0, max(1, top["peak_dns_per_minute"].max()) * 1.18)
    ax.set(title=f"Топ-5 подозрительных IP по DNS | {label}",
           xlabel="Максимум DNS-запросов за минуту", ylabel="IP-адрес")
    fig.tight_layout()
    fig.savefig(output / "top_dns.png", dpi=150)
    plt.close(fig)

    counts = frame["risk_level"].value_counts().reindex(
        RISK_LEVELS, fill_value=0
    )
    fig, ax = plt.subplots(figsize=(8, 4.5))
    bars = ax.bar(
        [RUS_LEVELS[level] for level in RISK_LEVELS], counts,
        color=["#47866f", "#d4a243", "#d66a36", "#ba354c"]
    )
    ax.bar_label(bars, padding=4, fmt="%d")
    ax.set_ylim(0, max(1, counts.max()) + 1)
    ax.set(title=f"Распределение угроз по риску | {label}",
           xlabel="Уровень риска", ylabel="Число IP-адресов")
    ax.yaxis.set_major_locator(plt.MaxNLocator(integer=True))
    fig.tight_layout()
    fig.savefig(output / "risk_distribution.png", dpi=150)
    plt.close(fig)
