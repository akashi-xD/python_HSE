"""Run one analysis of a local training log; no scanning or firewall changes."""
import argparse
from datetime import datetime, timezone
import logging
import math
import os
from pathlib import Path
import sys

from analysis import action, score, summarize
from outputs import telegram, write
from sources import load_eve, status, vt_fixture, vt_lookup

ROOT = Path(__file__).resolve().parent
LOG = logging.getLogger(__name__)


def configuration(path):
    values = {}
    if path.exists():
        for raw in path.read_text(encoding="utf-8-sig").splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            key, delimiter, value = line.partition("=")
            if not delimiter or not key.strip():
                raise ValueError("invalid settings file")
            value = value.strip()
            if len(value) >= 2 and value[0] == value[-1] and value[0] in ('"', "'"):
                value = value[1:-1]
            values[key.strip()] = value
    values.update(os.environ)
    return values


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, default=ROOT / ".env")
    parser.add_argument("--logs", type=Path)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--format", choices=("json", "csv"))
    parser.add_argument("--min-alerts", type=int)
    parser.add_argument("--dns-threshold", type=int)
    parser.add_argument("--demo", action="store_true", help="Use synthetic VirusTotal data; no network")
    parser.add_argument("--notify", action="store_true", help="Opt in to sending a Telegram summary")
    args = parser.parse_args(argv)
    if args.demo and args.notify:
        parser.error("--demo never sends notifications; remove --notify")
    try:
        conf = configuration(args.config)
        min_alerts = args.min_alerts if args.min_alerts is not None else int(conf.get("MIN_ALERTS", "2"))
        dns_threshold = args.dns_threshold if args.dns_threshold is not None else int(conf.get("DNS_THRESHOLD", "5"))
        timeout = float(conf.get("HTTP_TIMEOUT", "8"))
        fmt = args.format or conf.get("REPORT_FORMAT", "json")
        if min(min_alerts, dns_threshold) < 1 or not math.isfinite(timeout) or not 0 < timeout <= 60:
            raise ValueError()
        if fmt not in ("json", "csv"):
            raise ValueError()
    except (OSError, ValueError):
        parser.error("Проверь файл настроек, пороги, формат отчёта и тайм-аут; значения не выводятся.")
    if args.demo:
        logs = args.logs or ROOT / "data/eve.json"
        folder = args.output or ROOT / "reports/demo"
    else:
        logs = args.logs or Path(conf.get("EVE_PATH", str(ROOT / "data/eve.json")))
        folder = args.output or Path(conf.get("OUTPUT_DIR", str(ROOT / "reports/live")))
    folder.mkdir(parents=True, exist_ok=True)
    formatter = logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s")
    root_logger = logging.getLogger()
    root_logger.setLevel(logging.INFO)
    handlers = [logging.StreamHandler(), logging.FileHandler(folder / "run.log", encoding="utf-8")]
    for handler in handlers:
        handler.setFormatter(formatter)
        root_logger.addHandler(handler)
    try:
        events, local = load_eve(logs)
        candidates = summarize(events, min_alerts, dns_threshold)
        LOG.info("Suricata: %s; %d events, %d candidates", local["state"], len(events), len(candidates))
        allowlist = conf.get("VT_ALLOWED_IPS", "")
        if args.demo:
            reputation, external = vt_fixture(ROOT / "data/vt_demo.json")
        else:
            lookup_ids = [r["ip"] for r in candidates]
            if local["state"] == "unavailable":
                # Если лог не открылся, проверяем только IP из разрешённого списка.
                lookup_ids = [value.strip() for value in allowlist.split(",")]
            reputation, external = vt_lookup(conf.get("VT_API_KEY"), allowlist, lookup_ids, timeout)
        LOG.info("VirusTotal: %s", external["state"])
        rows = []
        for candidate in candidates:
            row = score(candidate, reputation.get(candidate["ip"]))
            row["action"] = action(row)
            rows.append(row)
        if local["state"] == "unavailable":
            for address in reputation:
                row = score(dict(ip=address, alerts=0, dns_requests=0, severity=None), reputation[address])
                row["action"] = action(row)
                rows.append(row)
        notify_count = 0
        for row in rows:
            desc = "{}: риск {} ({}, {})".format(
                row["ip"], row["risk_score"], row["level"] or "не определён", row["status"]
            )
            LOG.info("%s: %s", row["action"], desc)
            if row["action"] != "log":
                prefix = "ИМИТАЦИЯ БЛОКИРОВКИ: " if row["action"] == "simulate_block_and_notify" else ""
                print(prefix + desc)
            if row["action"] in ("notify", "simulate_block_and_notify"):
                notify_count += 1
        if args.notify and notify_count:
            # В Telegram уходит только число находок, без IP и сырых логов.
            delivery = telegram("Учебный мониторинг: записей с высоким или критическим риском: {}".format(notify_count),
                                conf.get("TG_BOT_TOKEN"), conf.get("TG_CHAT_ID"), timeout)
        else:
            delivery = "no_findings" if args.notify else "disabled"
        report = {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "mode": "demo" if args.demo else "live",
            "sources": {"suricata": local, "virustotal": external},
            "thresholds": {"min_alerts": min_alerts, "dns_threshold": dns_threshold},
            "telegram": delivery,
            "findings": rows,
        }
        write(report, folder, fmt)
        print("Suricata: {}; VirusTotal: {}; Telegram: {}".format(local["state"], external["state"], delivery))
        print("Результаты: {}".format(folder.resolve()))
        return 0
    finally:
        for handler in handlers:
            root_logger.removeHandler(handler)
            handler.close()


if __name__ == "__main__":
    sys.exit(main())
