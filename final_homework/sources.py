"""Read local EVE data and look up explicitly approved public indicators."""
import ipaddress
import json
import logging
from pathlib import Path

import requests

LOG = logging.getLogger(__name__)
VT_URL = "https://www.virustotal.com/api/v3/ip_addresses/"
DNS_REQUESTS = {"query", "request"}


def status(state, **details):
    return dict(state=state, **details)


def ip(value):
    try:
        return str(ipaddress.ip_address(value)) if isinstance(value, str) else None
    except ValueError:
        return None


def load_eve(path):
    events, skipped = [], 0
    try:
        with Path(path).open(encoding="utf-8-sig") as file:
            for line in file:
                if not line.strip():
                    continue
                try:
                    row = json.loads(line)
                    if not isinstance(row, dict):
                        raise ValueError()
                    kind = row.get("event_type")
                    if kind not in ("alert", "dns"):
                        continue
                    origin = ip(row.get("src_ip"))
                    detail = row.get(kind)
                    if origin is None or not isinstance(detail, dict):
                        raise ValueError()
                    if kind == "dns" and detail.get("type") not in DNS_REQUESTS:
                        continue
                    severity = detail.get("severity")
                    events.append({
                        "ip": origin, "kind": kind,
                        "severity": severity if type(severity) is int and severity in (1, 2, 3) else None,
                    })
                except (ValueError, TypeError):
                    skipped += 1
    except (OSError, UnicodeError) as exc:
        LOG.warning("Suricata: cannot read input (%s)", type(exc).__name__)
        return events, status("partial" if events else "unavailable", records=len(events), skipped=skipped)
    if skipped:
        LOG.warning("Suricata: ignored %s malformed lines", skipped)
    state = "partial" if skipped and events else "unavailable" if skipped else "ok"
    return events, status(state, records=len(events), skipped=skipped)


def vt_lookup(key, allowlist, candidates, timeout, http=None):
    if not key:
        return {}, status("skipped", reason="no_api_key")
    http = http or requests
    allowed = {
        address for address in (ip(x.strip()) for x in allowlist.split(","))
        if address and ipaddress.ip_address(address).is_global
        and not ipaddress.ip_address(address).is_multicast
    }
    targets = sorted(allowed.intersection(candidates))[:4]
    if not targets:
        return {}, status("skipped", reason="no_allowlisted_public_candidates")
    results, errors, attempted = {}, {}, 0
    for address in targets:
        attempted += 1
        try:
            response = http.get(VT_URL + address, headers={"x-apikey": key},
                                timeout=timeout, allow_redirects=False)
            if response.status_code != 200:
                errors[address] = "http_" + str(response.status_code)
                if response.status_code in (401, 403, 429):
                    break
                continue
            stats = response.json()["data"]["attributes"]["last_analysis_stats"]
            count = stats["malicious"]
            if type(count) is not int or count < 0:
                raise ValueError()
            results[address] = count
        except requests.Timeout:
            errors[address] = "timeout"
        except requests.RequestException:
            errors[address] = "connection_error"
        except (KeyError, TypeError, ValueError):
            errors[address] = "invalid_response"
    for address, reason in errors.items():
        LOG.warning("VirusTotal %s: %s", address, reason)
    state = "ok" if results and not errors else "partial" if results else "unavailable"
    return results, status(state, successful=len(results), requested=attempted, errors=errors)


def vt_fixture(path):
    try:
        rows = json.loads(Path(path).read_text(encoding="utf-8"))
        if not isinstance(rows, dict) or any(
            ip(k) is None or type(v) is not int or v < 0 for k, v in rows.items()
        ):
            raise ValueError()
    except (OSError, ValueError):
        LOG.warning("VirusTotal demo: fixture could not be read")
        return {}, status("unavailable", mode="fixture")
    return rows, status("simulated", mode="fixture", records=len(rows))
