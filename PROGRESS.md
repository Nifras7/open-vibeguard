# PROGRESS.md

## Status: COMPLETE

## Done
- Checkpoint A: Scaffolded `pyproject.toml`, `scanner/models.py`, `scanner/walker.py`, `scanner/report.py`, `scanner/cli.py`, `scanner/detectors/security.py`, and tests (`test_security.py`, `test_report.py`, `test_cli.py`).
- Checkpoint B: Implemented `scanner/detectors/api_calls.py` (API001-API006) and `scanner/detectors/auth.py` (AUTH001-AUTH005) with tests (`test_api_calls.py`, `test_auth.py`).
- Checkpoint C: Implemented `scanner/detectors/testing.py` (TEST001-TEST003) and `scanner/detectors/design.py` (DES001-DES003) with tests (`test_testing.py`, `test_design.py`).
- Checkpoint D: Created `samples/bad-app`, `samples/clean-app`, `samples/bad-app/EXPECTED.md`, and `tests/test_samples_recall.py` (23/23 rules recalled on `bad-app`; 0 findings on `clean-app`).
- Checkpoint E: Wrote `README.md`, verified `vibe-guard` CLI on both sample apps, and passed full `pytest` suite.

## Next
- None.

## Known Issues
- Regex and line-based heuristics (no AST) mean heavily wrapped API/DB helpers or multi-line block comments can cause occasional false negatives or false positives (documented in `README.md`).
