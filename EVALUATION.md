# Evaluation

Evaluate using the supplied controlled demo, whose known changes are the ground truth. Baseline A is a basic endpoint-only OpenAPI diff. Baseline B is an OpenAPI diff with no source analysis. API-Sentinel adds selected schema changes, security configuration checks, consumer references, and optional runtime evidence.

Measure contract detection precision/recall, security-check precision, consumer-identification precision/recall, runtime shape-comparison correctness, scan execution time, and false positives/negatives. Record each known injected change, whether each approach found it, and elapsed time. This supports a modest, reproducible claim: combined evidence makes selected API changes easier to triage; it does not prove universal vulnerability or semantic-break detection.

