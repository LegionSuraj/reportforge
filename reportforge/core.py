import csv
import json
import re
from pathlib import Path

from .cvss import base_score, severity

REQUIRED = ("title", "cvss_vector", "description", "remediation")
ORDER = ("Critical", "High", "Medium", "Low", "Info")


def load(path):
    path = Path(path)
    text = path.read_text(encoding="utf-8-sig")
    if path.suffix.lower() == ".json":
        rows = json.loads(text)
    elif path.suffix.lower() == ".csv":
        rows = list(csv.DictReader(text.splitlines(keepends=True)))
    else:
        raise ValueError("Input must be a .csv or .json file")
    if not isinstance(rows, list) or not rows:
        raise ValueError("No findings found")
    return [_prepare(row, i) for i, row in enumerate(rows, 1)]


def _prepare(row, number):
    if not isinstance(row, dict):
        raise ValueError(f"Finding {number}: must be an object")
    item = {k: str(row.get(k) or "").strip() for k in (*REQUIRED, "cwe", "asset")}
    missing = [k for k in REQUIRED if not item[k]]
    if missing:
        raise ValueError(f"Finding {number}: missing {', '.join(missing)}")
    if item["cwe"] and not re.fullmatch(r"CWE-\d+", item["cwe"]):
        raise ValueError(f"Finding {number}: CWE must look like CWE-89")
    try:
        item["score"] = base_score(item["cvss_vector"])
    except ValueError as error:
        raise ValueError(f"Finding {number}: {error}") from None
    item["severity"] = severity(item["score"])
    return item


def sort_findings(findings):
    return sorted(findings, key=lambda f: (-f["score"], f["title"].lower()))


def summary(findings):
    return {level: sum(f["severity"] == level for f in findings) for level in ORDER}
