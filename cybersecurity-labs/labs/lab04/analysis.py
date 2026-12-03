"""Validation and CVSS v3.1 variant analysis for NVD CVE responses."""

from __future__ import annotations

import math
from typing import Any

VARIANT_RULES: dict[int, dict[str, Any]] = {
    1: {"threshold": 7.0, "field": "attackVector", "expected": "NETWORK"},
    2: {"threshold": 8.0, "field": "attackComplexity", "expected": "LOW"},
    3: {"threshold": 7.0, "field": "privilegesRequired", "expected": "NONE"},
    4: {"threshold": 8.0, "field": "userInteraction", "expected": "NONE"},
    5: {"threshold": 7.0, "field": "confidentialityImpact", "expected": "HIGH"},
    6: {"threshold": 7.0, "field": "integrityImpact", "expected": "HIGH"},
    7: {"threshold": 7.0, "field": "availabilityImpact", "expected": "HIGH"},
    8: {"threshold": 9.0, "field": "scope", "expected": "CHANGED"},
    9: {"threshold": 5.0, "field": "attackVector", "expected": "LOCAL"},
    10: {"threshold": 6.0, "field": "privilegesRequired", "expected": "LOW"},
    11: {"threshold": 6.0, "field": "userInteraction", "expected": "REQUIRED"},
    12: {"threshold": 6.0, "field": "confidentialityImpact", "expected": "LOW"},
    13: {"threshold": 6.0, "field": "integrityImpact", "expected": "LOW"},
    14: {"threshold": 6.0, "field": "availabilityImpact", "expected": "LOW"},
    15: {"threshold": 8.0, "field": "attackComplexity", "expected": "HIGH"},
}

ALLOWED_VALUES: dict[str, set[str]] = {
    "attackVector": {"NETWORK", "ADJACENT_NETWORK", "LOCAL", "PHYSICAL"},
    "attackComplexity": {"LOW", "HIGH"},
    "privilegesRequired": {"NONE", "LOW", "HIGH"},
    "userInteraction": {"NONE", "REQUIRED"},
    "scope": {"UNCHANGED", "CHANGED"},
    "confidentialityImpact": {"NONE", "LOW", "HIGH"},
    "integrityImpact": {"NONE", "LOW", "HIGH"},
    "availabilityImpact": {"NONE", "LOW", "HIGH"},
}


def _is_valid_score(value: Any) -> bool:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    num = float(value)
    return math.isfinite(num) and 0.0 <= num <= 10.0


def _optional_non_empty_str(
    container: dict[str, Any], key: str, label: str
) -> str | None:
    if key not in container:
        return None
    val = container[key]
    if not isinstance(val, str) or not val.strip():
        raise ValueError(f"Invalid {label}: expected non-empty string.")
    return val


def _extract_english_description(cve_obj: dict[str, Any]) -> str | None:
    if "descriptions" not in cve_obj:
        return None
    descriptions = cve_obj["descriptions"]
    if not isinstance(descriptions, list):
        raise ValueError("Invalid descriptions: expected list.")

    for item in descriptions:
        if not isinstance(item, dict):
            raise ValueError("Invalid description entry: expected object.")
        lang = item.get("lang")
        value = item.get("value")
        if not isinstance(lang, str) or not isinstance(value, str):
            raise ValueError(
                "Invalid description entry: lang and value must be strings."
            )
        if lang == "en" and value.strip():
            return value
    return None


def extract_record(payload: dict[str, Any], cve_id: str) -> dict[str, Any] | None:
    """Validate NVD payload and return normalized internal record or None if not found.

    Internal record dict keys:
    - found: bool (True when present)
    - description: str | None
    - vuln_status: str | None
    - missing_metric: bool
    - metric_data: dict[str, Any] | None (contains version, score, source, vector, cvss_data)
    """
    if not isinstance(payload, dict):
        raise ValueError("Payload must be a dictionary.")
    if "vulnerabilities" not in payload:
        raise ValueError("Missing 'vulnerabilities' in NVD response.")

    vulns = payload["vulnerabilities"]
    if not isinstance(vulns, list):
        raise ValueError("'vulnerabilities' must be a list.")

    if len(vulns) == 0:
        return None
    if len(vulns) != 1:
        raise ValueError("Expected at most one vulnerability entry for exact CVE ID.")

    entry = vulns[0]
    if not isinstance(entry, dict) or "cve" not in entry:
        raise ValueError("Invalid vulnerability entry structure.")

    cve_obj = entry["cve"]
    if not isinstance(cve_obj, dict):
        raise ValueError("'cve' field must be an object.")

    actual_id = cve_obj.get("id")
    if actual_id != cve_id:
        raise ValueError(f"CVE ID mismatch: expected {cve_id}, got {actual_id}.")

    description = _extract_english_description(cve_obj)

    if "vulnStatus" not in cve_obj:
        vuln_status: str | None = None
    else:
        raw_status = cve_obj["vulnStatus"]
        if not isinstance(raw_status, str) or not raw_status.strip():
            raise ValueError("Invalid 'vulnStatus': expected non-empty string.")
        vuln_status = raw_status

    if vuln_status == "Rejected" or vuln_status is None:
        return {
            "found": True,
            "description": description,
            "vuln_status": vuln_status,
            "missing_metric": False,
            "metric_data": None,
        }

    if "metrics" not in cve_obj:
        return {
            "found": True,
            "description": description,
            "vuln_status": vuln_status,
            "missing_metric": True,
            "metric_data": None,
        }

    metrics = cve_obj["metrics"]
    if not isinstance(metrics, dict):
        raise ValueError("'metrics' must be an object.")

    if "cvssMetricV31" not in metrics:
        return {
            "found": True,
            "description": description,
            "vuln_status": vuln_status,
            "missing_metric": True,
            "metric_data": None,
        }

    metric_list = metrics["cvssMetricV31"]
    if not isinstance(metric_list, list):
        raise ValueError("'cvssMetricV31' must be a list.")

    if len(metric_list) == 0:
        return {
            "found": True,
            "description": description,
            "vuln_status": vuln_status,
            "missing_metric": True,
            "metric_data": None,
        }

    for item in metric_list:
        if not isinstance(item, dict):
            raise ValueError("Each item in 'cvssMetricV31' must be an object.")

    selected = next(
        (item for item in metric_list if item.get("type") == "Primary"),
        metric_list[0],
    )

    score_source = _optional_non_empty_str(selected, "source", "metric source")

    cvss_data = selected.get("cvssData")
    if not isinstance(cvss_data, dict):
        raise ValueError("'cvssData' must be an object.")

    cvss_version = _optional_non_empty_str(cvss_data, "version", "cvssData.version")
    if cvss_version is not None and cvss_version != "3.1":
        raise ValueError(f"Unsupported CVSS version: {cvss_version}.")

    vector = _optional_non_empty_str(cvss_data, "vectorString", "cvssData.vectorString")

    if "baseScore" not in cvss_data or not _is_valid_score(cvss_data["baseScore"]):
        raise ValueError("Invalid or missing 'baseScore' in cvssData.")
    score = float(cvss_data["baseScore"])

    return {
        "found": True,
        "description": description,
        "vuln_status": vuln_status,
        "missing_metric": False,
        "metric_data": {
            "cvss_version": cvss_version,
            "score": score,
            "score_source": score_source,
            "vector": vector,
            "cvss_data": cvss_data,
        },
    }


def build_report(
    record: dict[str, Any] | None, cve_id: str, variant: int
) -> dict[str, Any]:
    """Apply variant rule to internal record and build report dictionary."""
    if (
        isinstance(variant, bool)
        or not isinstance(variant, int)
        or variant not in VARIANT_RULES
    ):
        raise ValueError("Variant must be an integer between 1 and 15.")

    rule_cfg = VARIANT_RULES[variant]
    rule_obj = {
        "threshold": rule_cfg["threshold"],
        "field": rule_cfg["field"],
        "expected": rule_cfg["expected"],
    }

    if record is None:
        return {
            "cve_id": cve_id,
            "variant": variant,
            "description": None,
            "vuln_status": None,
            "cvss_version": None,
            "score": None,
            "score_source": None,
            "vector": None,
            "rule": rule_obj,
            "observed": None,
            "decision": "not_found",
        }

    description = record.get("description")
    vuln_status = record.get("vuln_status")

    if vuln_status == "Rejected":
        return {
            "cve_id": cve_id,
            "variant": variant,
            "description": description,
            "vuln_status": vuln_status,
            "cvss_version": None,
            "score": None,
            "score_source": None,
            "vector": None,
            "rule": rule_obj,
            "observed": None,
            "decision": "rejected",
        }

    if vuln_status is None:
        return {
            "cve_id": cve_id,
            "variant": variant,
            "description": description,
            "vuln_status": None,
            "cvss_version": None,
            "score": None,
            "score_source": None,
            "vector": None,
            "rule": rule_obj,
            "observed": None,
            "decision": "insufficient_data",
        }

    if record.get("missing_metric"):
        return {
            "cve_id": cve_id,
            "variant": variant,
            "description": description,
            "vuln_status": vuln_status,
            "cvss_version": None,
            "score": None,
            "score_source": None,
            "vector": None,
            "rule": rule_obj,
            "observed": None,
            "decision": "insufficient_data",
        }

    metric_data = record.get("metric_data")
    if not isinstance(metric_data, dict):
        raise ValueError("Invalid internal record: missing metric_data.")

    cvss_data = metric_data.get("cvss_data")
    if not isinstance(cvss_data, dict):
        raise ValueError("Invalid internal record: missing cvss_data.")

    field_name: str = rule_cfg["field"]
    threshold: float = rule_cfg["threshold"]
    expected: str = rule_cfg["expected"]

    if field_name not in cvss_data:
        return {
            "cve_id": cve_id,
            "variant": variant,
            "description": description,
            "vuln_status": vuln_status,
            "cvss_version": metric_data.get("cvss_version"),
            "score": metric_data.get("score"),
            "score_source": metric_data.get("score_source"),
            "vector": metric_data.get("vector"),
            "rule": rule_obj,
            "observed": None,
            "decision": "insufficient_data",
        }

    observed_val = cvss_data[field_name]
    allowed = ALLOWED_VALUES[field_name]
    if (
        observed_val is None
        or not isinstance(observed_val, str)
        or observed_val not in allowed
    ):
        raise ValueError(f"Invalid value for '{field_name}': {observed_val!r}.")

    score: float = metric_data["score"]
    decision = (
        "review" if (score >= threshold and observed_val == expected) else "other"
    )

    return {
        "cve_id": cve_id,
        "variant": variant,
        "description": description,
        "vuln_status": vuln_status,
        "cvss_version": metric_data.get("cvss_version"),
        "score": score,
        "score_source": metric_data.get("score_source"),
        "vector": metric_data.get("vector"),
        "rule": rule_obj,
        "observed": observed_val,
        "decision": decision,
    }
