"""Safe reporting: console actions are simulations; messaging is opt-in."""
import json
import logging
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd
import requests

from analysis import LEVELS

LOG = logging.getLogger(__name__)
CSV_COLUMNS = ("ip", "alerts", "dns_requests", "severity", "malicious", "frequency_factor",
               "reputation_factor", "risk_score", "level", "status", "action")


def telegram(text, token, chat_id, timeout, http=None):
    if not token or not chat_id:
        LOG.warning("Telegram: credentials are missing")
        return "not_configured"
    http = http or requests
    try:
        response = http.post(
            "https://api.telegram.org/bot" + token + "/sendMessage",
            json={"chat_id": chat_id, "text": text},
            timeout=timeout, allow_redirects=False,
        )
        if response.status_code != 200:
            result = "http_" + str(response.status_code)
        else:
            payload = response.json()
            result = ("sent" if payload.get("ok") is True
                      and isinstance(payload.get("result"), dict)
                      and isinstance(payload["result"].get("message_id"), int) else "invalid_response")
    except requests.Timeout:
        result = "timeout"
    except requests.RequestException:
        result = "connection_error"
    except (ValueError, AttributeError):
        result = "invalid_response"
    if result != "sent":
        LOG.warning("Telegram: %s", result)
    return result


def write(report, folder, fmt):
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    rows = report["findings"]
    label = "Demo (synthetic) - " if report["mode"] == "demo" else ""
    if fmt == "json":
        payload = json.dumps(report, ensure_ascii=False, indent=2, allow_nan=False)
        (folder / "report.json").write_text(payload + "\n", encoding="utf-8")
    else:
        pd.DataFrame(rows, columns=CSV_COLUMNS).fillna("").to_csv(
            folder / "report.csv", encoding="utf-8-sig", index=False
        )
        meta = {k: v for k, v in report.items() if k != "findings"}
        (folder / "report_metadata.json").write_text(
            json.dumps(meta, ensure_ascii=False, indent=2, allow_nan=False) + "\n", encoding="utf-8"
        )
    top = sorted((r for r in rows if r["alerts"]), key=lambda r: (-r["alerts"], r["ip"]))[:5]
    _plot(folder / "top_ips.png", label + "Top IPs by local alerts",
          [r["ip"] for r in top], [r["alerts"] for r in top], "Alerts")
    # Рисуем предварительные оценки отдельно от полных.
    full = [sum(r["level"] == x and r["status"] == "complete" for r in rows) for x in LEVELS]
    partial = [sum(r["level"] == x and r["status"] == "partial" for r in rows) for x in LEVELS]
    unknown = sum(r["level"] is None for r in rows)
    _plot(folder / "risk_levels.png", label + "Risk levels (unassessed: %s)" % unknown,
          list(LEVELS) if sum(full) + sum(partial) else [], full, "Findings", partial)


def _plot(path, title, labels, values, ylabel, partial=None):
    fig, ax = plt.subplots(figsize=(7.2, 3.8))
    try:
        ax.set_title(title)
        if labels:
            ax.bar(labels, values, color="#267f96", label="Complete")
            if partial is not None:
                ax.bar(labels, partial, bottom=values, color="#e0a544", label="Provisional")
                ax.legend()
            ax.set_ylabel(ylabel)
            ax.set_ylim(bottom=0)
        else:
            ax.text(0.5, 0.5, "No data", ha="center", va="center", transform=ax.transAxes)
            ax.set_xticks([])
            ax.set_yticks([])
        fig.tight_layout()
        fig.savefig(path, dpi=130)
    finally:
        plt.close(fig)
