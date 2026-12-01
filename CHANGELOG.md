# Changelog

All notable changes to CABID are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

> **Status:** alpha research prototype. Minor versions may change scoring
> behaviour; every report carries a `config_digest` so results remain traceable.

## [0.10.0] — 2026-12-01

Completion pass over the explicitly marked software gaps. The changes make several
previous placeholders operational, while keeping health counters, model drift, and
attack verdicts as distinct concepts.

### Added

- **Repeated sequence steps** (`rules.min_events`). A non-initial sequence step can
  now require N matching events, with `same_process` and an inclusive `within`
  bound applied to every repetition. Findings add `matched_event_count` and
  `step_event_counts`; all repeated events are retained as evidence up to the
  existing evidence cap. Sequence-only controls in a count filter are now rejected
  rather than accepted and ignored.
- **Reference-window drift** (`cabid drift-report --reference`). Compare the recent
  window with both the fixed baseline and at least three sessions from a preceding
  labelled window. Every feature names its comparison, and the temporary reference
  report is exposed separately. Neither profile is modified automatically.
- **Fuller reproducibility manifests** (`cabid-research reproduce`). Records Git
  commit/branch/tracked-dirty state, installed distributions, hashes of dependency
  manifests and lockfiles, readable kernel-config hashes, perf access, and static
  hardware identity. `--project-root` selects the source tree; unavailable metadata
  is explicit. `performance-probe` now reports Linux `getrusage` deltas for CPU,
  faults, block I/O, context switches, and peak RSS around parsing.
- **Dashboard event-type filtering**. `/api/graph` returns per-type counts for each
  bin and process. The timeline supports accessible multi-type filters, selected /
  total counts, and an explicit zero-match message without another API request.
- **Concurrent alert-state transactions**. Real sends using `--state` hold a
  sidecar `flock` across load → delivery → save, and state replacement is atomic
  with mode `0600`. The whole report batch shares one dedup/budget state, including
  dry runs, so each file cannot spend a fresh run budget.
- **BPF-map health aggregation** (`cabid ebpf script --aggregate` and
  `cabid ebpf aggregate-parse`). An opt-in program aggregates six probe families in
  kernel maps and emits interval counters plus a final partial interval. The parser
  reports counts and intervals without fabricating pids, paths, or CABID events.

### Fixed

- Dry-run alert previews now consume the same run budget as real previews/sends.
- The dashboard no longer overwrites a filtered report's kept/total event receipt
  with its config digest.
- Sensor parsers reject NaN and infinite timestamps rather than allowing values
  that cannot be ordered or serialized safely.
- Documentation no longer claims there is no host-benchmark framework; it now
  distinguishes the available framework from the still-missing published modern
  enterprise result.

### Verified / not verified

- Verified locally: **869 passing tests**, pyflakes, mypy, **91% branch coverage**
  (existing 90% floor), dashboard JavaScript syntax, wheel/sdist build, isolated
  wheel execution, and end-to-end CLI smoke tests.
- **Not verified:** neither the detailed nor aggregate bpftrace program was compiled
  or attached to a live kernel. The aggregate mode's throughput and loss behaviour
  therefore remain unmeasured. Dashboard layout was not browser-automated.
- Reference-window thresholds remain operator-selected effect sizes, not p-values
  or proof of compromise. OS resource counters are not hardware PMU measurements,
  and a reproducibility manifest is not a hermetic rebuild.

## [0.9.0] — 2026-11-20

Five features, all in service of one question: *what does this deployment
actually know?* Each one can produce an unflattering answer, and the answers are
printed rather than smoothed over.

### Added

- **Query language** (`cabid/hunt.py`, `cabid hunt`). A parsed filter language for
  normalized events: `and`/`or`/`not` with real precedence, parentheses, `=`,
  `!=`, `>`, `>=`, `<`, `<=`, glob `~`/`!~`, `contains`, `in [...]`, field aliases,
  and `--group-by` rollups. Malformed queries exit `2` naming the column and token;
  `--fail-if-match` exits `1` so a hunt can gate CI.
  - Deliberate design point: **a field absent from every event is reported**, not
    quietly treated as "no matches". A typo'd field and a quiet host look
    identical in output, so the receipt carries `field_presence` plus a note.
  - Numeric fields compare numerically; text fields compare as text, so
    `target = 443` is a literal string match and not a hidden port-suffix match.
- **Report diffing** (`cabid/reportdiff.py`, `cabid diff`). Compares two report
  files — session or stream — across status, score, per-component deltas, reason
  codes, rule matches, policy findings, process sets, and missing event classes.
  Text, Markdown, and JSON output; `--fail-on-regression` and `--fail-on-change`
  for CI.
  - **A changed score is never called a regression across a different
    `config_digest`.** Instead the diff is `not-comparable` with
    `score_delta: null` and a warning, because a config edit moves every score.
  - `INSUFFICIENT_EVIDENCE` gets its own verdicts: `evidence-lost` (counts as a
    regression for the exit code, never as an improvement) and `evidence-gained`.
  - Session and stream reports are not compared against each other; the "score"
    fields are different quantities.
- **Coverage audit** (`cabid/coverage.py`, `cabid coverage`). Derives the
  rule × event-class × ATT&CK matrix from the *loaded* pack, the completeness
  config, the policy, and an optional baseline, and reports
  `classes_without_rules`, `optional_classes_not_gated`,
  `rules_unreachable_from_observed`, `rules_without_mitre_hint`, and
  `observed_classes_missing_but_required`. `--fail-on-gap` for pipelines.
  - `heartbeat` is excluded from "uncovered behavioural class": it is liveness
    telemetry the gate requires, and a rule for it would be noise.
- **Process-graph export** (`cabid/graph.py`, `cabid graph`). DOT, Mermaid,
  GraphML 1.0, and JSON export of the observed graph, with baseline-unseen edges
  marked, truncated exports reported (`truncated`, `omitted_nodes`), and cycles
  detected by SCC analysis.
- **History stats and retention** (`cabid history --stats`, `--prune`). Run counts,
  containment count, status distribution, time span, highest score, per-rule hit
  counts, schema version, and file size; plus a pruning command that requires an
  explicit rule, **defaults to a dry run**, always retains the newest `--keep`
  runs, and can `VACUUM` on a fresh connection.

### Changed

- `cabid history` now accepts `--stats` and `--prune` in addition to `--show` and
  `--compare`.
- Run summaries recorded in the history database now include the matched rule ids
  (`summary.rule_ids`), which is what makes `--stats` per-rule counts possible.
  Existing rows keep working and simply count as zero for that field.
- `cabid/tree.py`'s ancestry helpers are now public (`observed_labels`,
  `observed_parents`, `baseline_edges`) so the graph exporter can reuse them
  instead of duplicating the resolution rules.
- `cabid/graph.py` node records carry `name`, `events`, `writes`, `event_count`,
  `event_types`, `executable`, and first/last targets; formats were rewritten to
  emit them.
- Type annotations added to `cabid/advanced.py` and `cabid/coverage.py` so the
  strict mypy gate stays green.

### Fixed

- `cabid/reportdiff.py` no longer prints an empty "components" section for
  unchanged reports.
- History prune notes no longer claim "nothing was deleted" when nothing was
  *selected*; the two cases are now distinguished.

### Verified / not verified

- Verified in this environment: `pytest` (all tests), `pyflakes cabid tests`,
  `mypy cabid`, and `coverage` total ≥ 90%. Every new module has unit tests and a
  CLI test.
- **Not verified:** none of the five features has been exercised against real
  host telemetry. `hunt`, `diff`, `coverage`, and `graph` are demonstrated on the
  synthetic fixtures only. `coverage` in particular measures whether a rule
  *references* an event class, not whether it fires correctly — a covered class
  with a mistuned rule still detects nothing, and the docs say so.
- The `--epsilon` default of 0.01 in `cabid diff` is an uncalibrated constant, and
  the docs describe it as one.

## [0.8.0] — 2026-11-13

Eight features, one theme: make CABID's claims measurable instead of asserted.
Where a feature could not be verified in this environment, the docs say so
explicitly rather than implying it was.

### Added

- **Real-world benchmark** (`cabid/corpus.py`, `cabid/adfa.py`, `cabid/realworld.py`,
  `cabid benchmark-real`). Runs on ADFA-LD: 5,951 real syscall traces, 746 attack.
  Corpora are fetched on demand and verified against a pinned SHA-256 instead of
  vendored. Reports precision/recall/FPR with Wilson 95% intervals, a threshold-free
  ROC-AUC, and a gate-disabled ablation.
  - The published result is **unfavourable and deliberate**: 93.8% FPR on ADFA-LD,
    and an anomaly-score AUC of 0.356 (below chance) once the telemetry gate is
    disabled. The ablation explains the mechanism — attack traces are
    `socketcall`-dominated, so they exhibit *fewer* event classes and the
    completeness gate reads that as worse telemetry. 18.1% of attack traces map to
    no CABID event class at all.
- **Threshold calibration** (`cabid/calibrate.py`, `cabid calibrate`). Replaces
  hand-picked constants with a percentile floor over benign sessions, plus
  median/MAD rate limits. The implied false-positive budget is stated explicitly.
  Refuses to guess below 20 scoreable sessions, on empty sessions, or when the
  reference set has no spread.
- **Baseline validation and drift** (`cabid/novelty.py`, `cabid validate-baseline`,
  `cabid drift-report`). Two-sample KS with asymptotic critical values, an exact
  binomial test for classification flips, a three-state verdict on the *baseline*,
  and drift reporting that proposes — never applies — profile updates.
- **Fleet view** (`cabid/fleet.py`, `cabid fleet`). Aggregates and compares reports
  across hosts, accepts mixed report shapes, and treats a **silent host as a
  finding**: `--expected` lists hosts that did not report and marks the fleet
  degraded above a 10% silence ratio.
- **Alerting** (`cabid/alerting.py`, `cabid alert`). Slack, Discord, email, and
  generic webhooks, standard library only. Four suppression stages (severity floor,
  dedup, per-fingerprint rate limit, run budget), all counted in the receipt.
  Dry-run is the default. Credentials are environment-only and redacted everywhere.
- **Streaming analysis** (`cabid/streaming.py`, `cabid analyze-stream`). Windowed
  scoring with bounded memory: **22.9 MB peak at 1,000,000 events**, against 1,115 MB
  for one-shot analysis, at comparable throughput.
- **Kernel sensor** (`cabid/ebpf.py`, `cabid ebpf check|script|parse`). A bpftrace
  program for process, network, and file events, with a strict parser and a
  capability check that reports every failed prerequisite. **Never executed against
  a live kernel in this environment** — see `docs/ebpf-sensor.md`.
- **Interactive dashboard** (`cabid/server.py`, `cabid/dashboard.html`). Process-graph
  tab with search, collapse, tooltips, and a pinned detail panel; event-density
  timeline; name-level filter rollup. Structure is derived server-side at `/api/graph`.

### Changed

- Rule-pack glob matching translates each pattern once instead of on every event.
  Measured 47k → 55k events/s.
- Baseline profiles now store `rate_samples`, enabling a real two-sample test.
- The dashboard's API surface grew two routes; `docs/dashboard.md` lists them.

### Fixed

- Glob caching compared a literal pattern against a truncated prefix, which silently
  stopped literal rules matching. Caught by an equivalence test against `fnmatch`.
- The KS statistic advanced one sample at a time and compared ECDF heights mid-tie,
  reporting 0.333 for identical samples.
- Rate divergence used a one-sample KS against a single median — degenerate by
  construction, since an ECDF is always ~0.5 from a step function.
- Unrounded rates against six-decimal profile rates returned KS = 1.0 for identical
  workloads.
- A MAD of `1.7e-13` is truthy, so `scale or fallback` never fired and a derived
  threshold came out at `6.8e-13`, flagging every session.
- Linear-interpolated percentiles sit below tied values, so a 99th-percentile floor
  flagged the bulk of the traffic it was fitted on.

## [Unreleased]

### Added

- **Response plans** (`cabid/response.py`, `cabid respond`): turn a report into a
  containment plan. Evidence from rules, tree, entities, and policy is mapped to
  kill-chain phases; every piece keeps its source. Phases are graded
  `single_signal` / `corroborated` / `strong`.
- **Five gates** before anything destructive: protected processes (including pid 1
  and the tree root), kill-chain corroboration (2+ phases), telemetry sufficiency,
  a per-plan budget that counts suspension, and containment-loop detection.
- **Escalation ladder**: `monitor` → `snapshot` → `suspend_process` →
  `quarantine_file` → `kill_process` → `block_address` / `isolate_host` /
  `disable_account`. The lowest permitted rung is always chosen; suspension is
  preferred over killing because it stops the activity and keeps the memory image.
- **Audited execution** (`cabid/executor.py`, `cabid respond --apply`): digest-bound
  human approval, `SIGSTOP`/`SIGKILL` only, evidence capture, quarantine copies.
  Every step is audited *before* it runs; skips are audited too. Network and account
  actions are emitted as commands, never executed.
- **Containment history**: executed actions are recorded (pid, action, time only) so
  a containment loop can be detected on the next run.
- `docs/response.md`.

### Changed

- Suspension is reported as a **reversible outage**, not as observe-only. A count
  that hides an outage behind a tidy number is the wrong count.
- The per-plan budget counts every action that takes a process down, not only the
  irreversible ones.

## [0.7.0] — 2026-11-13

Detection depth, distribution hygiene, and two integrations. No change to the
weighted score for a given configuration, except where noted under "Fixed".

### Added

- **Expanded auditd coverage**: syscall tables grew from 13 to 35 entries on
  x86_64 and 14 to 26 on aarch64, covering the setuid family, `ptrace`,
  `mount`/`umount2`/`pivot_root`, `mknod`, `chmod`/`chown`, and `accept4`. New
  event classes `privilege_change`, `kernel_state_change`, `permission_change`,
  and `network_accept`, plus `event_type_counts` and a per-reason `skipped`
  breakdown in the import result.
- **Five new built-in rules** (pack now 10): `privilege-escalation-to-exec`,
  `ptrace-then-credential-read`, `permission-relaxed-on-credential`,
  `kernel-state-then-persistence`, `bulk-accept-then-exec`.
- **Container awareness** (`cabid/containers.py`): pid scopes from event
  `container_id`/`pid_ns` metadata, per-scope summaries, and cross-scope pid
  collision reporting. A `containers` block now appears in every report.
- **Clock-skew estimation** (`cabid/skew.py`): per-source offset estimates from
  repeated cross-source events, surfaced in `sources.clock_skew` and in the
  report notes. Never applied automatically.
- **Sigma rule import** (`cabid/sigma.py`, `cabid import-sigma`): field and
  modifier mapping to CABID rules, with everything unmappable listed in
  `provenance.unsupported`. Uses an optional `cabid[sigma]` extra; core stays
  dependency-free.
- **STIX 2.1 export** (`cabid/stix.py`, `cabid export-stix`): bundle with
  identity, report, one `cabid-heuristic` indicator per rule finding, and one note
  per tree finding.
- **Baseline drift suggestions** (`cabid baseline-drift`): proposed profile
  updates from newer benign sessions, requiring multi-session support. The profile
  is never modified.
- **`--explain-score`**: prints the score as arithmetic — component values,
  normalized weights, products, the denominator, and the threshold decision.
- `python -m cabid` entry point.
- `CHANGELOG.md`, `SECURITY.md`, `CONTRIBUTING.md`, `Makefile`, `Dockerfile`,
  issue and pull-request templates, and a PyPI trusted-publishing workflow.
- `docs/scoring-explained.md`, `docs/integrations.md`, `docs/containers.md`, and a
  bundled `docs/cabid-sigma.example.yml`.
- `parent_executable` rule step, so a translated Sigma AND is not flattened to OR.

### Changed

- `completeness.expected_event_types` defaults to the six core classes only.
  Auditd-only classes are accepted but never required, because a procfs sensor
  cannot emit them.
- `temporal.type_diversity` is computed over the core set, so an optional class
  cannot push it above 1.0 or inflate a score.
- CI now gates on mypy, pyflakes, and coverage ≥90%, and builds the distribution.

### Fixed

- `completeness.expected_event_types` still listed auditd-only classes, marking
  every procfs stream `INSUFFICIENT_EVIDENCE` while an auditd stream looked
  complete. Any existing procfs report may change status as a result.
- `permission-relaxed-on-credential` had its steps reversed and could never match.
- Sigma import silently coerced an unknown `level` to `medium`; it is now an error.
- Sigma import flattened `Image` + `ParentImage` into one OR'd field, weakening
  every AND rule; `ParentImage` now has its own slot.
- The Windows-only detection hint used a doubled-escape regex that could never
  match, so the "approximate translation" warning never fired.
- STIX reports did not reference their own `note` objects.
- `cabid` with no subcommand exited 2; it now prints help and exits 0.

## [0.6.0] — 2026-11-13

### Added
- **Correlation rules** (`cabid/rules.py`): JSON rule files with `sequence` and
  `count` kinds, glob filters, `within` and `same_process` bounds. Five-rule
  built-in pack: `shell-from-service`, `download-then-exec`,
  `sensitive-write-then-egress`, `rapid-restart-loop`, `exit-then-activity`.
  Strict validation at file, rule, and step level.
- **Process tree** (`cabid/tree.py`): observed ancestry structure with resolved
  edges, BFS depth, cycle detection, and findings for interpreter spawn,
  baseline edge drift, cycles, and deep chains.
- **Timeline export** (`cabid/timeline.py`): `cabid timeline` in Markdown, plain
  text, or JSON, annotating rows where rules or policy fired.
- **Report sealing** (`cabid/signature.py`): canonical SHA-256 digest plus
  optional HMAC, `cabid seal --verify` with `0`/`1` exit codes.
- Baseline profiles now record `parent_child` name pairs for tree drift.
- Default policy covers persistence paths: `/etc/cron*`, `/etc/rc.local`,
  `/etc/ld.so.preload`, `/etc/passwd`, `/var/spool/cron/`.

### Changed
- Rule matches and tree findings stay **outside** the weighted score, so the
  headline number remains comparable with v0.5.0 for the same configuration.

### Fixed
- Rule findings were sorted worst-**last** because the severity rank was inverted.
- Count rules emitted one finding per matching event instead of one per burst.
- `--no-rules` still emitted a `rules` block, including inside `--window` reports.
- Timeline showed duplicate badges when overlapping matches shared an evidence row.
- A patch duplicated the SARIF rule block into `render_csv` and twice into
  `_sarif_results`; consolidated to a single copy.

## [0.5.0] — 2026-11-13

### Added
- **Per-process entity rollup** (`cabid/entities.py`): ranks which pid to inspect
  first from contradictions, self-parent events, sensitive hits, and novelty.
  Explicitly a triage hint, not an attribution.
- **Multi-source merge** (`cabid/aggregate.py`): per-event provenance, duplicate
  counts by fingerprint, and overlap warnings. No clock correction is attempted.
- **Time filtering** (`cabid/filters.py`): inclusive `--since`/`--until` accepting
  ISO-8601 or epoch; naive timestamps are read as UTC.
- **Run history** (`cabid/history.py`): local SQLite store, `cabid history`
  list/show/compare, `--compare-history` with score and reason deltas. Only
  summary metrics are stored — no paths, command lines, or addresses.
- Policy format `cabid-policy/2` with per-process suppression; v1 files still load.
- Dashboard: Merge all, Since/Until inputs, Processes tab.

### Fixed
- History database is now git-ignored (`*.sqlite3`).

## [0.4.0] — 2026-11-13

### Added
- Five-component explainable scoring: temporal, causal, sequence,
  telemetry_gap, and opt-in novelty, with normalised weights and per-component
  contribution shares.
- Lifecycle contradiction detection: activity after exit, duplicate start/exit.
- Versioned configuration (`cabid/config.py`) with strict validation and a
  `config_digest` embedded in every report.
- Benign baseline profiles (`cabid/baseline.py`) storing aggregate statistics only.
- Declarative policy (`cabid/policy.py`): sensitive paths/ports, allow-lists,
  reason-code suppression.
- Reports in JSON, Markdown, CSV, SARIF 2.1.0, and self-contained HTML.
- Windowed analysis (`--window`) and streaming `watch` mode.
- `cabid dashboard`: stdlib-only read-only web console with a same-origin JSON API.
- `cabid doctor`, `cabid init-config`, `cabid build-baseline`.
- CI exit codes: `--exit-code`, `--fail-on`.

### Changed
- Default weights rebalanced to accommodate the new components, so scores from
  0.3.0 are not directly comparable. `config_digest` makes this visible.

## [0.3.0]

### Added
- Limited Linux auditd raw-log importer for x86_64 and aarch64.
- Unprivileged `/proc` polling collector.
- Deterministic synthetic benchmark with a temporal-only baseline comparison.
- Documentation for methodology, limitations, telemetry policy, auditd ingestion,
  and the Linux collector.

## [0.2.0]

### Added
- Telemetry completeness gate: missing event classes produce
  `INSUFFICIENT_EVIDENCE` rather than a "safe" verdict.

## [0.1.0]

### Added
- Initial strict JSONL ingestion, temporal features, conservative ancestry
  checks, JSON reports, CLI, and test suite.

[Unreleased]: https://github.com/sayan9168/CABID/compare/v0.6.0...HEAD
[0.6.0]: https://github.com/sayan9168/CABID/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/sayan9168/CABID/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/sayan9168/CABID/compare/v0.3.0...v0.4.0
