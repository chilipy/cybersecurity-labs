"""Pytest fixtures for isolating network and environment in lab04 tests."""

from __future__ import annotations

import copy
from typing import Any

import pytest


@pytest.fixture(autouse=True)
def isolated_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    """Disable real network calls via Requests and remove inherited NVD_API_KEY."""
    monkeypatch.delenv("NVD_API_KEY", raising=False)
    monkeypatch.delattr("requests.sessions.Session.request", raising=False)


@pytest.fixture
def sample_payload() -> dict[str, Any]:
    """Return a fresh synthetic NVD payload for variant 6 testing."""
    return {
        "resultsPerPage": 1,
        "startIndex": 0,
        "totalResults": 1,
        "vulnerabilities": [
            {
                "cve": {
                    "id": "CVE-2099-10001",
                    "vulnStatus": "Analyzed",
                    "descriptions": [
                        {"lang": "en", "value": "Synthetic test vulnerability."}
                    ],
                    "metrics": {
                        "cvssMetricV31": [
                            {
                                "source": "nvd@nist.gov",
                                "type": "Primary",
                                "cvssData": {
                                    "version": "3.1",
                                    "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                                    "attackVector": "NETWORK",
                                    "attackComplexity": "LOW",
                                    "privilegesRequired": "NONE",
                                    "userInteraction": "NONE",
                                    "scope": "UNCHANGED",
                                    "confidentialityImpact": "HIGH",
                                    "integrityImpact": "HIGH",
                                    "availabilityImpact": "HIGH",
                                    "baseScore": 8.5,
                                },
                            }
                        ]
                    },
                }
            }
        ],
    }


@pytest.fixture
def cloned_payload(sample_payload: dict[str, Any]):
    """Helper factory returning a deep copy of sample_payload."""

    def _make() -> dict[str, Any]:
        return copy.deepcopy(sample_payload)

    return _make
