"""Automated tests for labs.lab04 analysis, api_client, and CLI."""

from __future__ import annotations

import json
from unittest.mock import Mock

import pytest
import requests

from labs.lab04 import api_client, main as lab04_main
from labs.lab04.analysis import build_report, extract_record


@pytest.mark.parametrize(
    ("score", "integrity_impact", "expected_decision"),
    [
        (6.9, "HIGH", "other"),
        (7.0, "HIGH", "review"),
        (8.5, "HIGH", "review"),
        (9.5, "LOW", "other"),
    ],
)
def test_variant_6_thresholds_and_integrity(
    cloned_payload, score: float, integrity_impact: str, expected_decision: str
) -> None:
    payload = cloned_payload()
    cvss = payload["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"][0][
        "cvssData"
    ]
    cvss["baseScore"] = score
    cvss["integrityImpact"] = integrity_impact

    record = extract_record(payload, "CVE-2099-10001")
    report = build_report(record, "CVE-2099-10001", 6)

    assert report["decision"] == expected_decision
    assert report["rule"] == {
        "threshold": 7.0,
        "field": "integrityImpact",
        "expected": "HIGH",
    }


def test_not_found_and_rejected_and_missing_metric(cloned_payload) -> None:
    empty_payload = {"vulnerabilities": []}
    empty_report = build_report(
        extract_record(empty_payload, "CVE-2099-10002"), "CVE-2099-10002", 6
    )
    assert empty_report["decision"] == "not_found"
    assert empty_report["score"] is None

    rejected_payload = cloned_payload()
    rejected_payload["vulnerabilities"][0]["cve"]["vulnStatus"] = "Rejected"
    rejected_report = build_report(
        extract_record(rejected_payload, "CVE-2099-10001"), "CVE-2099-10001", 6
    )
    assert rejected_report["decision"] == "rejected"
    assert rejected_report["score"] is None

    missing_payload = cloned_payload()
    del missing_payload["vulnerabilities"][0]["cve"]["metrics"]
    missing_report = build_report(
        extract_record(missing_payload, "CVE-2099-10001"), "CVE-2099-10001", 6
    )
    assert missing_report["decision"] == "insufficient_data"
    assert missing_report["score"] is None


@pytest.mark.parametrize("bad_value", [None, "INVALID", 123])
def test_invalid_integrity_impact_raises_value_error(cloned_payload, bad_value) -> None:
    payload = cloned_payload()
    payload["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"][0]["cvssData"][
        "integrityImpact"
    ] = bad_value

    record = extract_record(payload, "CVE-2099-10001")
    with pytest.raises(ValueError):
        build_report(record, "CVE-2099-10001", 6)


def test_primary_metric_priority_over_secondary(cloned_payload) -> None:
    payload = cloned_payload()
    secondary_first = {
        "source": "secondary@example.org",
        "type": "Secondary",
        "cvssData": {
            "version": "3.1",
            "vectorString": "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:L/A:L",
            "integrityImpact": "LOW",
            "baseScore": 2.0,
        },
    }
    primary_second = {
        "source": "nvd@nist.gov",
        "type": "Primary",
        "cvssData": {
            "version": "3.1",
            "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "integrityImpact": "HIGH",
            "baseScore": 9.1,
        },
    }
    payload["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"] = [
        secondary_first,
        primary_second,
    ]

    record = extract_record(payload, "CVE-2099-10001")
    report = build_report(record, "CVE-2099-10001", 6)
    assert report["score"] == 9.1
    assert report["score_source"] == "nvd@nist.gov"
    assert report["decision"] == "review"


def test_fetch_response_success_and_headers(
    monkeypatch: pytest.MonkeyPatch, cloned_payload
) -> None:
    payload = cloned_payload()
    resp = Mock(spec=requests.Response)
    resp.status_code = 200
    resp.json.return_value = payload
    resp.raise_for_status.return_value = None

    fake_get = Mock(return_value=resp)
    monkeypatch.setattr(api_client.requests, "get", fake_get)

    assert api_client.fetch_response("CVE-2099-10001") == payload
    fake_get.assert_called_once_with(
        api_client.NVD_API_URL,
        params={"cveId": "CVE-2099-10001"},
        headers={"Accept": "application/json"},
        timeout=(3.05, 10.0),
        allow_redirects=False,
    )

    monkeypatch.setenv("NVD_API_KEY", "  dummy-test-key  ")
    assert api_client.build_headers() == {
        "Accept": "application/json",
        "apiKey": "dummy-test-key",
    }


def test_fetch_response_http_and_timeout_errors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    err_resp = Mock(spec=requests.Response)
    err_resp.status_code = 404
    http_err = requests.exceptions.HTTPError("404 Client Error", response=err_resp)

    bad_resp = Mock(spec=requests.Response)
    bad_resp.status_code = 404
    bad_resp.raise_for_status.side_effect = http_err

    monkeypatch.setattr(api_client.requests, "get", Mock(return_value=bad_resp))
    with pytest.raises(RuntimeError, match="404"):
        api_client.fetch_response("CVE-2099-10001")

    monkeypatch.setattr(
        api_client.requests,
        "get",
        Mock(side_effect=requests.exceptions.Timeout("timed out")),
    )
    with pytest.raises(RuntimeError, match="timed out"):
        api_client.fetch_response("CVE-2099-10001")


def test_cli_local_file_success_and_missing_file(tmp_path, capsys) -> None:
    sample_file = tmp_path / "sample.json"
    sample_file.write_text(
        json.dumps(
            {
                "vulnerabilities": [
                    {
                        "cve": {
                            "id": "CVE-2099-10001",
                            "vulnStatus": "Analyzed",
                            "descriptions": [{"lang": "en", "value": "Test"}],
                            "metrics": {
                                "cvssMetricV31": [
                                    {
                                        "source": "nvd@nist.gov",
                                        "type": "Primary",
                                        "cvssData": {
                                            "version": "3.1",
                                            "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:N",
                                            "integrityImpact": "HIGH",
                                            "baseScore": 7.5,
                                        },
                                    }
                                ]
                            },
                        }
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    code = lab04_main.main(["--cve", "CVE-2099-10001", "--input", str(sample_file)])
    captured = capsys.readouterr()
    assert code == 0
    parsed = json.loads(captured.out)
    assert parsed["decision"] == "review"
    assert captured.err == ""

    missing_code = lab04_main.main(
        ["--cve", "CVE-2099-10001", "--input", str(tmp_path / "nope.json")]
    )
    err_out = capsys.readouterr()
    assert missing_code == 1
    assert err_out.err != ""
