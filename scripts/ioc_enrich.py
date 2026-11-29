#!/usr/bin/env python3
"""Enrich IOCs with VirusTotal v3 and AbuseIPDB.

API keys are read only from the environment:

  VT_API_KEY
  ABUSEIPDB_API_KEY

Auto-detects IPv4, IPv6, domain, MD5, SHA-1 and SHA-256 indicators.
"""

from __future__ import annotations

import argparse
import csv
import ipaddress
import json
import os
import re
import sys
import time
from typing import Any

import requests

VT_BASE = "https://www.virustotal.com/api/v3"
ABUSE_URL = "https://api.abuseipdb.com/api/v2/check"
TIMEOUT = 30

HASH_RE = {
    "md5": re.compile(r"^[a-fA-F0-9]{32}$"),
    "sha1": re.compile(r"^[a-fA-F0-9]{40}$"),
    "sha256": re.compile(r"^[a-fA-F0-9]{64}$"),
}
DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)"
    r"(?:\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))+$"
)


class EnrichmentError(Exception):
    """Raised when an API request fails after retries."""


def classify(indicator: str) -> str:
    value = indicator.strip()
    if not value:
        raise ValueError("empty indicator")
    try:
        parsed = ipaddress.ip_address(value)
        return "ipv4" if parsed.version == 4 else "ipv6"
    except ValueError:
        pass
    for kind, pattern in HASH_RE.items():
        if pattern.fullmatch(value):
            return kind
    if DOMAIN_RE.fullmatch(value.rstrip(".")):
        return "domain"
    raise ValueError(f"unrecognised indicator: {indicator}")


def _get(url: str, headers: dict[str, str], params: dict[str, Any] | None = None) -> dict[str, Any]:
    last_error = None
    for attempt in range(3):
        try:
            response = requests.get(url, headers=headers, params=params, timeout=TIMEOUT)
            if response.status_code == 429:
                last_error = EnrichmentError(f"rate limited (HTTP 429) for {url}")
                time.sleep(2 ** attempt)
                continue
            if response.status_code == 404:
                return {"error": "not found"}
            response.raise_for_status()
            return response.json()
        except requests.RequestException as exc:
            last_error = EnrichmentError(str(exc))
    raise last_error or EnrichmentError(f"request failed for {url}")


def virustotal_lookup(indicator: str, kind: str, api_key: str) -> dict[str, Any]:
    if kind in {"ipv4", "ipv6"}:
        url = f"{VT_BASE}/ip_addresses/{indicator}"
    elif kind == "domain":
        url = f"{VT_BASE}/domains/{indicator}"
    else:
        url = f"{VT_BASE}/files/{indicator.lower()}"
    payload = _get(url, headers={"x-apikey": api_key, "Accept": "application/json"})
    if "error" in payload and "data" not in payload:
        return {"source": "virustotal", "status": payload["error"]}
    data = payload.get("data", {})
    attrs = data.get("attributes", {})
    stats = attrs.get("last_analysis_stats") or {}
    return {
        "source": "virustotal",
        "status": "ok",
        "id": data.get("id"),
        "reputation": attrs.get("reputation"),
        "malicious": stats.get("malicious"),
        "suspicious": stats.get("suspicious"),
        "harmless": stats.get("harmless"),
        "undetected": stats.get("undetected"),
        "timeout": stats.get("timeout"),
        "last_analysis_date": attrs.get("last_analysis_date"),
        "asn": attrs.get("asn"),
        "as_owner": attrs.get("as_owner"),
        "country": attrs.get("country"),
        "registrar": attrs.get("registrar"),
        "meaningful_name": attrs.get("meaningful_name"),
    }


def abuseipdb_lookup(indicator: str, api_key: str) -> dict[str, Any]:
    payload = _get(
        ABUSE_URL,
        headers={"Key": api_key, "Accept": "application/json"},
        params={"ipAddress": indicator, "maxAgeInDays": 90, "verbose": True},
    )
    if "error" in payload and "data" not in payload:
        return {"source": "abuseipdb", "status": payload["error"]}
    data = payload.get("data", {})
    return {
        "source": "abuseipdb",
        "status": "ok",
        "abuse_confidence": data.get("abuseConfidenceScore"),
        "is_whitelisted": data.get("isWhitelisted"),
        "is_tor": data.get("isTor"),
        "usage_type": data.get("usageType"),
        "isp": data.get("isp"),
        "country": data.get("countryCode"),
        "domain": data.get("domain"),
        "total_reports": data.get("totalReports"),
        "last_reported_at": data.get("lastReportedAt"),
    }


def enrich_one(indicator: str, vt_key: str | None, abuse_key: str | None) -> dict[str, Any]:
    kind = classify(indicator)
    result: dict[str, Any] = {"indicator": indicator, "type": kind, "results": []}

    if vt_key:
        try:
            result["results"].append(virustotal_lookup(indicator, kind, vt_key))
        except EnrichmentError as exc:
            result["results"].append({"source": "virustotal", "status": f"error: {exc}"})
    else:
        result["results"].append({"source": "virustotal", "status": "skipped (VT_API_KEY not set)"})

    if kind in {"ipv4", "ipv6"}:
        if abuse_key:
            try:
                result["results"].append(abuseipdb_lookup(indicator, abuse_key))
            except EnrichmentError as exc:
                result["results"].append({"source": "abuseipdb", "status": f"error: {exc}"})
        else:
            result["results"].append({"source": "abuseipdb", "status": "skipped (ABUSEIPDB_API_KEY not set)"})

    return result


def flatten(row: dict[str, Any]) -> dict[str, Any]:
    flat: dict[str, Any] = {"indicator": row["indicator"], "type": row["type"]}
    for item in row["results"]:
        source = item.get("source", "unknown")
        for key, value in item.items():
            if key == "source":
                continue
            flat[f"{source}_{key}"] = value
    return flat


def read_indicators(values: list[str], path: str | None) -> list[str]:
    indicators: list[str] = []
    if path:
        with open(path, encoding="utf-8") as handle:
            for line in handle:
                item = line.strip()
                if item and not item.startswith("#"):
                    indicators.append(item)
    indicators.extend(values)
    # Preserve order, drop duplicates.
    seen: set[str] = set()
    unique: list[str] = []
    for item in indicators:
        if item not in seen:
            seen.add(item)
            unique.append(item)
    return unique


def write_json(rows: list[dict[str, Any]], path: str | None) -> None:
    text = json.dumps(rows, indent=2, sort_keys=False)
    if path:
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(text + "\n")
    else:
        sys.stdout.write(text + "\n")


def write_csv(rows: list[dict[str, Any]], path: str | None) -> None:
    flat_rows = [flatten(row) for row in rows]
    fieldnames: list[str] = []
    for row in flat_rows:
        for key in row:
            if key not in fieldnames:
                fieldnames.append(key)
    handle = open(path, "w", encoding="utf-8", newline="") if path else sys.stdout
    close = handle is not sys.stdout
    try:
        writer = csv.DictWriter(handle, fieldnames=fieldnames or ["indicator", "type"])
        writer.writeheader()
        for row in flat_rows:
            writer.writerow(row)
    finally:
        if close:
            handle.close()


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Enrich IPs, domains and file hashes with VirusTotal v3 and AbuseIPDB. "
        "Keys are read from VT_API_KEY and ABUSEIPDB_API_KEY."
    )
    parser.add_argument("indicators", nargs="*", help="IOC values to enrich")
    parser.add_argument("-f", "--file", dest="file", help="File with one IOC per line")
    parser.add_argument(
        "-o",
        "--output",
        help="Output path. Defaults to stdout.",
    )
    parser.add_argument(
        "--format",
        choices=("json", "csv"),
        default="json",
        help="Output format (default: json)",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        indicators = read_indicators(args.indicators, args.file)
    except OSError as exc:
        sys.stderr.write(f"error: {exc}\n")
        return 1
    if not indicators:
        sys.stderr.write("error: no indicators provided\n")
        return 1

    vt_key = os.environ.get("VT_API_KEY") or None
    abuse_key = os.environ.get("ABUSEIPDB_API_KEY") or None
    if not vt_key and not abuse_key:
        sys.stderr.write(
            "error: set VT_API_KEY and/or ABUSEIPDB_API_KEY in the environment (see .env.example)\n"
        )
        return 1

    rows: list[dict[str, Any]] = []
    exit_code = 0
    for indicator in indicators:
        try:
            rows.append(enrich_one(indicator, vt_key, abuse_key))
        except ValueError as exc:
            sys.stderr.write(f"error: {exc}\n")
            rows.append({"indicator": indicator, "type": "unknown", "results": [{"status": str(exc)}]})
            exit_code = 2

    if args.format == "csv":
        write_csv(rows, args.output)
    else:
        write_json(rows, args.output)
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
