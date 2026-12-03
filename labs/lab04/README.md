E902 The filename, directory name, or volume label syntax is incorrect. (os error 123)
--> labs\lab04@
# Lab 04 — NVD CVE API Client & Automated Testing

Variant: 6 (`threshold = 7.0`, `field = integrityImpact`, `expected = HIGH`, CVSS v3.1)

## Run
python -m labs.lab04.main --cve CVE-2099-10001 --input labs\lab04\data\nvd_sample.json
python -m labs.lab04.main --cve CVE-2021-44228

## Test & Lint
python -m pytest labs\lab04\tests -q
ruff check labs\lab04
@:1:1

Found 1 error.
