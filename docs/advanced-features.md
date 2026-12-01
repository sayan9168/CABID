# CABID advanced research utilities

Install with `pip install -e '.[test]'`. The optional `cabid-research` command
adds offline-first utilities without changing the core detector's event schema.

## Commands

- `cabid-research fim-snapshot ROOT -o manifest.json`: SHA-256 inventory.
- `cabid-research fim-verify ROOT manifest.json`: report changed, missing and added paths.
- `cabid-research health events.jsonl --expected-interval 2`: timestamp-gap and
  malformed-row health hints.
- `cabid-research correlate events.jsonl --window 60`: conservative per-PID event
  co-occurrence rules.
- `cabid-research intel-match events.jsonl indicators.json`: exact matching against
  local user-supplied IP/domain/SHA-256 indicators.
- `cabid-research explain report.json`: evidence-oriented explanation summary.
- `cabid-research benchmark-dashboard results.json -o dashboard.html`: static HTML
  view of an existing benchmark JSON.
- `cabid-research reproduce events.jsonl -o manifest.json`: input hashes plus Git
  revision/dirty state, installed packages and dependency-file hashes, kernel config
  hashes when readable, and static hardware identity. Add `--project-root PATH` when
  running outside the source tree.
- `cabid-research network-attribution events.jsonl`: map supplied socket metadata to
  process IDs.
- `cabid-research robustness-audit events.jsonl`: check malformed, oversized and
  unsafe input records.
- `cabid-research performance-probe events.jsonl`: measure JSONL parsing throughput,
  Python traced memory, and Linux OS resource-counter deltas.

IOC file schema: `{"ips":[],"domains":[],"sha256":[]}`.

## Important limits

FIM is a point-in-time inventory; it is not a real-time kernel watcher and does
not protect its manifest. Store signed manifests separately. Timestamp gaps are
not exact event-drop counters. Correlation reports co-occurrence, not causation.
Threat-intelligence matching is exact and local; no reputation is inferred.
The dashboard renders supplied metrics and does not run experiments. A
reproducibility manifest records source and environment state, but is not a
hermetic rebuild: if `git.tracked_files_modified` is true, preserve a patch beside
the manifest. Missing Git/kernel metadata is reported explicitly rather than
invented. `performance-probe` records Linux `getrusage` deltas (CPU, faults,
block I/O and context switches) around parsing; these are OS process counters,
not hardware PMU cycle/cache measurements, and no kernel-sensor overhead is
included. No feature blocks or quarantines activity.
