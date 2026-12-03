"""HTTP client for querying the NVD CVE 2.0 API."""

from __future__ import annotations

import os
from typing import Any

import requests

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
DEFAULT_TIMEOUT: tuple[float, float] = (3.05, 10.0)


def build_headers() -> dict[str, str]:
    """Build HTTP headers for NVD API, including apiKey if set."""
    headers: dict[str, str] = {"Accept": "application/json"}
    raw_key = os.getenv("NVD_API_KEY")
    if raw_key is not None:
        cleaned = raw_key.strip()
        if cleaned:
            headers["apiKey"] = cleaned
    return headers


def fetch_response(cve_id: str) -> dict[str, Any]:
    """Fetch a single CVE record payload from NVD API."""
    params = {"cveId": cve_id}
    headers = build_headers()

    try:
        response = requests.get(
            NVD_API_URL,
            params=params,
            headers=headers,
            timeout=DEFAULT_TIMEOUT,
            allow_redirects=False,
        )
        response.raise_for_status()
    except requests.exceptions.Timeout as exc:
        raise RuntimeError("NVD API request timed out.") from exc
    except requests.exceptions.HTTPError as exc:
        status = exc.response.status_code if exc.response is not None else "unknown"
        raise RuntimeError(f"NVD API returned HTTP error: {status}.") from exc
    except requests.exceptions.RequestException as exc:
        raise RuntimeError("NVD API network error occurred.") from exc

    if response.status_code != 200:
        raise RuntimeError(f"Unexpected NVD API status code: {response.status_code}.")

    try:
        data = response.json()
    except (ValueError, requests.exceptions.JSONDecodeError) as exc:
        raise RuntimeError("Failed to decode NVD API response as JSON.") from exc

    if not isinstance(data, dict):
        raise RuntimeError("Invalid NVD API response root type; expected object.")

    return data
