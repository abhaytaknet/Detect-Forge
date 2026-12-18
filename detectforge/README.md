# DetectForge

**Detection-as-code with proof.** 40 original Sigma rules, each shipped with attack and benign fixtures, converted to Splunk SPL and Elastic EQL with pySigma, and executed locally on JSON logs through a custom DuckDB backend. Every commit is measured for per-rule precision, recall and false-positive rate. Pull requests fail on regressions or missing fixtures. A schema-drift check flags rules that have silently gone *blind*. Output: an ATT&CK Navigator layer and a static HTML dashboard.

> Lab / defensive use only. All attack data is either synthetic or taken from public research datasets; nothing here is an offensive tool.

## The problem

SOC teams write detection rules but cannot **prove they work**, **measure coverage**, or **notice when they silently break** after a log-schema change (an agent upgrade renames `CommandLine` to `process.command_line` and 26 rules stop firing; nobody is paged).

## Architecture

```mermaid
flowchart LR
  subgraph Authoring
    R[rules/*.yml<br/>40 Sigma rules<br/>+ ATT&CK, severity,<br/>data source, FP notes]
    S[specs + builders<br/>synthesized fixtures]
    P[(public datasets<br/>EVTX-ATTACK-SAMPLES<br/>Mordor)]
    F[fixtures/&lt;rule&gt;/<br/>positive.jsonl<br/>negative.jsonl]
    S --> F
    P -- fetch_datasets.py<br/>normalize --> N[datasets/normalized]
  end
  R --> L[lint<br/>pySigma validators<br/>+ policy + fixtures]
  R --> C[pySigma conversion]
  C --> SPL[Splunk SPL]
  C --> EQL[Elastic EQL]
  R --> LB[DuckDB backend<br/>Sigma to SQL]
  F --> LB
  N --> LB
  LB --> M[metrics<br/>precision / recall / FPR<br/>corpus FP]
  M --> G{gates and<br/>regression vs<br/>base commit}
  F --> D[schema drift<br/>missing / renamed fields<br/>blind / degraded / ok]
  K[(schemas/contract.json)] --> D
  R --> D
  M --> NAV[Navigator layer JSON]
  D --> NAV
  M --> H[history<br/>git archive per commit]
  M --> DASH[dashboard.html<br/>heatmap, scorecards,<br/>trend, drift]
  D --> DASH
  H --> DASH
  G --> CI[GitHub Actions<br/>fail PR / comment / Pages]
  L --> CI
```

## Setup (4 commands)

```bash
git clone https://github.com/<you>/detectforge.git && cd detectforge
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
make all        # lint -> convert -> evaluate (gates) -> drift -> Navigator layer -> reports/dashboard.html
```

Then `make test` (211 tests, ~40 s), open `reports/dashboard.html`, and load `reports/navigator_layer.json` into <https://mitre-attack.github.io/attack-navigator/>. Python 3.10+. No paid tools, no network needed (except the optional public-dataset download).

## What is in the box

| Requirement | Where |
|---|---|
| 40 original Sigma rules, 15+ techniques, Windows + Linux | `rules/windows` (25), `rules/linux` (15); 36 ATT&CK (sub-)techniques, 27 parents, 10 tactics |
| Metadata: technique, severity, data source, FP notes, linked fixtures | Sigma `tags`, `level`, `falsepositives`, plus custom `data_source:` and `fixtures:` keys (enforced by `detectforge lint`) |
| Conversion | `detectforge/convert.py`: pySigma to Splunk SPL + Elastic EQL (ECS mapping); `detectforge/localbackend.py`: own pySigma backend emitting DuckDB SQL |
| Fixtures | `fixtures/<rule>/{positive,negative}.jsonl` (154 attack / 972 benign events). `scripts/fetch_datasets.py` synthesizes **and** downloads EVTX-ATTACK-SAMPLES + Security-Datasets (Mordor) |
| pytest runner | `tests/` (211 tests): per-rule precision / recall / FPR gates, regression between commits, mutation check |
| CI/CD | `.github/workflows/ci.yml` |
| Schema drift | `detectforge/drift.py`, `schemas/contract.json` |
| Report | `detectforge/report.py` + `templates/dashboard.html` (single self-contained file, no CDN) |

### Repository layout

```
rules/{windows,linux}/*.yml     Sigma rules (one technique focus each)
fixtures/<rule>/                positive.jsonl + negative.jsonl (generated, committed)
schemas/contract.json           log-schema contract: fields each log source delivers
detectforge/                    engine: rules, lint, convert, localbackend, evaluate, regress,
                                history, drift, navigator, report, datasets, synth, specs/
scripts/                        fetch_datasets.py, demo.sh
tests/                          pytest suite
detectforge.yml                 quality gates + regression tolerance
.github/workflows/ci.yml        pipeline
```

### A rule, end to end

```yaml
title: Credential Dump Via Rundll32 comsvcs.dll MiniDump
id: 0b6f...                      # deterministic UUIDv5
tags: [attack.credential-access, attack.t1003.001]
logsource: {product: windows, category: process_creation}
detection: {...}
falsepositives: [Authorised red-team or crash-dump collection activity]
level: critical
data_source: Sysmon Event ID 1 (Process Creation)     # custom
fixtures: fixtures/win_proc_comsvcs_minidump          # custom -> positive.jsonl / negative.jsonl
```

## How each part works

**Local backend.** `DuckDBBackend` subclasses pySigma's `TextQueryBackend`. Events live as one JSON document per row; fields are read with `json_extract_string`, so an absent or renamed field is simply `NULL`. Strings use `ILIKE ... ESCAPE` (Sigma is case-insensitive; `%`/`_` in rule text are escaped), regexes use RE2, CIDR is pure SQL (IPv4), and every predicate is wrapped in `COALESCE(..., FALSE)` so `NOT filter` over a missing field behaves like a SIEM: the exclusion silently stops working instead of dropping the alert. Logsource (`product/category/service`) is matched against routing fields `_product/_category/_service` on each event.

**Metrics.** For each rule, its positive and negative fixtures are loaded together and the rule is run: precision = TP/(TP+FP), recall = TP/(TP+FN), FPR = FP/(FP+TN). Additionally *corpus FP* runs each rule over every **other** rule's benign events on the same log source, which catches rules that are too broad even though they pass their own negatives. Gates live in `detectforge.yml` (default: precision >= 0.90, recall >= 0.90, FPR <= 5 %, corpus FP = 0).

**Regression between commits.** `detectforge regress --base-ref origin/main` runs `git archive <ref> rules fixtures`, evaluates that snapshot with the *current* engine and compares per rule. It fails on: precision drop, recall drop, FPR increase, corpus-FP increase, and **weakened fixtures** (deleting attack events is how regressions hide). Removed rules are warnings. `detectforge history` repeats the evaluation for the last N commits to produce the dashboard trend.

**Schema drift.** The input is a log sample or `schemas/contract.json`. The expanded Sigma condition tree is walked with the missing fields treated as `NULL`:

| status | meaning |
|---|---|
| `blind` | condition can no longer be true (required field gone, or no events for the log source) |
| `degraded` | still fires, but an alternative branch (recall loss) or an exclusion field (FP risk) is gone |
| `ok` | all referenced fields present |

Each finding carries rename suggestions (alias table such as `CommandLine -> process.command_line` + fuzzy matching). The verdict is **cross-checked dynamically**: `--simulate` replays each rule's attack fixture through the same renames and reports `replay_recall`; tests assert *blind implies replay recall 0*, *ok implies unchanged recall*.

**Navigator layer.** `technique score = mean(rule F1 x drift weight) x 100`, weights ok = 1, degraded = 0.5, blind = 0. Layer v4.5, ATT&CK v15 taxonomy.

## Demo script (about 3 minutes)

```bash
bash scripts/demo.sh        # or run the steps by hand:
make all                                         # 1. everything green, dashboard written
cat build/converted/spl/win_proc_comsvcs_minidump.spl    # 2. same rule as SPL / EQL / SQL
python -m detectforge drift --simulate "CommandLine=process.command_line,OriginalFileName="
                                                 # 3. 25 rules go BLIND; replay_recall=0.0 confirms it
# 4. broaden a rule -> `python -m detectforge regress --base-ref HEAD` exits 1:
#    precision 1.000 -> 0.667, FPR 0.000 -> 0.080, corpus-FP 0 -> 1
make datasets                                    # 5. (online) run the rules on 20 public samples
```

## Real-data validation (honest account)

`scripts/fetch_datasets.py --download --evaluate` normalises 12 EVTX-ATTACK-SAMPLES files and 8 Mordor datasets onto the flat schema and runs every Windows rule. Each sample carries an *expectation written before running*. First run: **12 / 19 confirmed**. The 7 misses exposed real defects that the synthetic fixtures could not:

1. LSASS rule used `GrantedAccess|contains: 0x1010`; real Sysmon zero-pads (`0x00001010`). Now a regex.
2. System 7045 events carry `ImagePath`, not `ServiceFileName` (that is Security 4697). My synthetic fixtures had the wrong field, a schema bug of exactly the kind this project exists to catch.
3. Run-key rule missed `C:\Windows\Tasks\` payloads.
4. `mshta` launched on an HTA from the browser cache has no URL on the command line.
5. One expectation was simply wrong (sample has no bitsadmin command line) and was corrected.

After fixes: **19 / 19**. Caveat: the fixes were tuned on those same samples, so this is a regression suite, not a held-out score. Known gap kept visible: `DE_104_system_log_cleared.evtx` (System EID 104) is not detected; only Security 1102 is covered. Mordor datasets legitimately contain EID 1102 (labs clear logs first), so `win_sec_audit_log_cleared` also fires there; those are true hits unrelated to the technique under test.

## CI/CD (`.github/workflows/ci.yml`)

On every PR: Sigma lint + policy (fails when a rule lacks fixtures, metadata, ATT&CK tag or concrete FP notes) -> convert all rules to SPL/EQL/SQL -> pytest -> absolute quality gates -> drift gate -> **regression vs base branch** (PR comment with the result) -> Navigator layer + dashboard as artifacts. On `main`: the dashboard is published to GitHub Pages. Weekly + manual: public-dataset validation (non-blocking).

## Assumptions

1. Telemetry is normalised to flat Sysmon-style fields (`Image`, `CommandLine`, `ParentImage`, `TargetFilename`, `DestinationIp`, ...); Linux process/file/network telemetry (auditd, Sysmon for Linux) is normalised to the same names. Events carry `_product/_category/_service` routing fields; the dataset normaliser derives them from Channel + EventID.
2. Fixture ground truth is *authored*: positives are attack-technique variants written for each rule, negatives are near-miss benign commands plus 20 seeded noise events per rule. Rules are original work, not copies of SigmaHQ.
3. ATT&CK taxonomy is pinned to classic v15 (`detectforge/attack.py`, a curated subset: 66 parent techniques + 61 sub-techniques of observable techniques; Reconnaissance and Resource Development are omitted). pySigma 1.5 bundles ATT&CK v20 (which splits Defense Evasion), so its `attacktag` validator is disabled and tags are validated against the pinned catalogue instead.
4. Rule IDs are UUIDv5 of the file stem, so IDs are stable and reproducible.
5. The schema contract is generated from the fixtures (`detectforge schema`); in production it would be exported from your log pipeline.
6. Quality gates (0.90 / 0.90 / 5 %) and zero regression tolerance are defaults; change `detectforge.yml`.

## Limitations

- **Perfect scores are circular.** 1.00 precision/recall on author-written fixtures proves the gates and tooling work and guards against regressions; it is not a field detection rate. Use the public-dataset run and your own telemetry for that. The test suite includes a mutation check showing that a widened rule *is* caught.
- Single-event rules only: no `count`/`near`/temporal correlation (brute force, beaconing) and no Sigma correlation rules.
- Local SQL backend: only the modifiers exercised in `tests/test_local_backend.py` are guaranteed (contains / startswith / endswith / all / re (+i,m,s) / cidr (IPv4) / exists / null / gt-lt / fieldref / keywords / `1 of`); anything else relies on pySigma's own expansion and may raise at conversion time. Field names are matched literally.
- SPL/EQL are generated by pySigma but **not executed** against Splunk/Elastic here; Linux field mapping to ECS is a small hand-written map and Splunk keeps normalised names (CIM mappings differ per deployment). Windows uses the stock pySigma pipelines.
- Drift analysis sees only field *presence*, not changed value formats (for example a path style change) or sparse fields; presence is per log source, not per EventID.
- Procdump by PID (without the string `lsass`) and renamed `regsvr32` are not covered by process rules; this is documented in rule FP notes, and LSASS access is covered separately via Sysmon 10.
- The curated ATT&CK catalogue is a subset; the heatmap is therefore a coverage view of *observable* techniques, not of the full matrix.

## License

MIT for the code and rules in this repository. Downloaded datasets keep their own licences and are never committed (`datasets/` is git-ignored).
