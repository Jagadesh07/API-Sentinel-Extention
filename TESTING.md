# Testing

| ID | Input | Expected result | Actual result | Status |
|---|---|---|---|---|
| T-01 | Demo OpenAPI v1/v2 | Detect removed endpoint and type change | Automated test passed | Pass |
| T-02 | Missing OpenAPI security | Detect configuration finding | Automated test passed | Pass |
| T-03 | Demo consumer | Find API call and `email` field use | Automated test passed | Pass |
| T-04 | Scan API request | Persist and return assessment | Automated orchestration test | Pass |

Run `python -m pytest backend/tests -q`. Results should be recorded by replacing “Pending run” after each project evaluation.
