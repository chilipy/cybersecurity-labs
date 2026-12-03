from __future__ import annotations

import copy
from typing import Any

import pytest


@pytest.fixture(autouse=True)
def isolated_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("NVD_API_KEY", raising=False)
    monkeypatch.delattr("requests.sessions.Session.request", raising=False)


@pytest.fixture
def sample_payload() -> dict[str, Any]:
    return {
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
                                    "integrityImpact": "HIGH",
                                    "baseScore": 8.5,
                                },
                            }
                        ]
                    },
                }
            }
        ]
    }


@pytest.fixture
def cloned_payload(sample_payload: dict[str, Any]):
    def _make() -> dict[str, Any]:
        return copy.deepcopy(sample_payload)

    return _make
