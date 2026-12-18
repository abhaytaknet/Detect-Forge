<div align="center">
  <img src="src/assets/logo.png" alt="DetectForge Logo" width="110" />
  <h1>DetectForge</h1>
  <p><strong>Detection-as-Code with Measurable Proof of Correctness, Coverage, and Resilience to Log-Schema Drift</strong></p>

  <p>
    <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT" /></a>
    <img src="https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white" alt="Python 3.10+" />
    <img src="https://img.shields.io/badge/Frontend-React%2019%20%2B%20Vite-61DAFB?logo=react&logoColor=black" alt="React 19 + Vite" />
    <img src="https://img.shields.io/badge/Sigma%20Rules-40%20(Win%20%2B%20Linux)-6E8BFF" alt="40 Sigma Rules" />
    <img src="https://img.shields.io/badge/ATT%26CK-36%20Techniques%20%2F%2010%20Tactics-30A46C" alt="36 ATT&CK Techniques" />
    <img src="https://img.shields.io/badge/Test%20Suite-211%20pytest%20checks-22C55E" alt="211 Tests" />
  </p>

  <p>
    <a href="docs/DetectForge_Research_Paper.pdf">Research Paper (PDF)</a> ·
    <a href="docs/architecture.mmd">Architecture Diagram (.mmd)</a> ·
    <a href="detectforge/README.md">Engine Docs</a> ·
    <a href="#quick-start">Quick Start</a>
  </p>
</div>

> **Lab & Defensive Use Only.** All attack telemetry in this repository is either synthetically generated or normalized from public research datasets (`EVTX-ATTACK-SAMPLES` and `Mordor`). Nothing in this repository is an offensive tool.

---

## Why DetectForge?

Security operations centres write detection rules in large numbers, yet three critical questions are rarely answered with reproducible evidence:

1. **Correctness:** *Does this rule actually fire on the attack behaviour it claims to detect without flooding analysts with false positives?*
2. **Coverage:** *How much of the adversary technique space does the rule library cover — weighted by real quality rather than rule count?*
3. **Schema Drift:** *Has an upstream agent or log-pipeline change silently broken a rule?* (For example, renaming `CommandLine` to `process.command_line` leaves every rule syntactically valid while silently disabling it without raising an error.)

**DetectForge** applies software engineering discipline — automated linting, multi-target compilation, local SQL execution on JSON logs, statistical quality gates, commit-to-commit regression checks, and condition-tree schema-drift analysis — directly to Sigma detection rules.

---

## Research Paper & Key Findings

This repository accompanies the technical report:

- **Paper:** [`docs/DetectForge_Research_Paper.pdf`](docs/DetectForge_Research_Paper.pdf)
- **Title:** *DetectForge: Detection-as-Code with Measurable Proof of Correctness, Coverage and Resilience to Log-Schema Drift*
- **Author & Company:** Abhay Singh Taknet — **Ahamoris Labs** *(Cybersecurity, India)* · Technical Report, December 2026

| Experiment / Metric | Observed Result |
|---|---|
| **Rule Library** | **40** original Sigma rules (**25** Windows, **15** Linux) across **36** ATT&CK (sub-)techniques (**27** parents, **10** tactics) |
| **Fixture Corpus** | **154** attack (positive) events + **972** benign (negative) events |
| **Multi-SIEM Compilation** | **120** generated queries (Splunk SPL, Elastic EQL, DuckDB SQL), **0** conversion failures |
| **Execution & Pipeline Speed** | DuckDB scores all 40 rules in **~2 s**; full pipeline completes in **~6 s**; **211** pytest tests in **~40 s** |
| **Injected Regression Check** | Deliberately broadened rule drops precision `1.00 -> 0.67` and raises FPR `0% -> 8%` — blocked by CI gates |
| **Schema-Drift Simulation** | Renaming `CommandLine` renders **25 / 40 rules `blind`**, confirmed dynamically with `replay_recall = 0.0` |
| **Public Dataset Validation** | **20** normalized `EVTX-ATTACK-SAMPLES` + `Mordor` traces: **12 / 19** initial hits exposed **4** real defects -> **19 / 19** confirmed after fixes |

---

## System Architecture

Standalone diagram source: [`docs/architecture.mmd`](docs/architecture.mmd)

```mermaid
flowchart LR
    subgraph Authoring["1. Authoring and Telemetry"]
        R["rules/*.yml\n40 Sigma Rules\nWindows (25) + Linux (15)"]
        S["specs + builders\nDeterministic Fixture Synth"]
        P[("Public Datasets\nEVTX-ATTACK-SAMPLES\nMordor")]
        F["fixtures/<rule>/\npositive.jsonl (154)\nnegative.jsonl (972)"]
        N["datasets/normalized\nFlat Sysmon-style JSONL"]
        S --> F
        P -->|"fetch_datasets.py\nnormalize"| N
    end

    subgraph Validation["2. Lint and Multi-Target Conversion"]
        L["detectforge lint\npySigma Validators\nMetadata + Fixture Policy"]
        C["pySigma Conversion\n120 Queries / 0 Failures"]
        SPL["Splunk SPL"]
        EQL["Elastic EQL (ECS)"]
        LB["DuckDBBackend\nSigma to SQL\nCOALESCE(..., FALSE)"]
        R --> L
        R --> C
        C --> SPL
        C --> EQL
        R --> LB
    end

    subgraph Evaluation["3. Quality Gates, Regression and Schema Drift"]
        F --> LB
        N --> LB
        LB --> M["Metrics Engine\nPrecision / Recall / FPR\nCross-Rule Corpus FP"]
        M --> G{"Gates and Regression\nvs Base Commit\ngit archive"}
        K[("schemas/contract.json\nLog-Schema Contract")] --> D
        F --> D
        R --> D
        D["Schema Drift Analyser\nok / degraded / blind\nRename Suggestions + Replay"]
    end

    subgraph Outputs["4. Coverage Reporting and CI/CD"]
        NAV["ATT&CK Navigator v4.5\nnavigator_layer.json\nScore = mean(F1 x w) x 100"]
        H["Commit History\ngit archive Trend"]
        DASH["Static HTML Dashboard\ndashboard.html"]
        UI["React + Vite Web Viewer\nsrc/App.tsx"]
        CI["GitHub Actions CI/CD\nFail PR / Comment / Pages"]
        M --> NAV
        D --> NAV
        M --> H
        M --> DASH
        D --> DASH
        H --> DASH
        DASH --> UI
        NAV --> UI
        L --> CI
        G --> CI
        D --> CI
    end
```

---

## CI/CD Gates & Schema-Drift Decision Flow

Every pull request and commit is evaluated through automated quality, regression, and schema-drift gates defined in [`detectforge/detectforge.yml`](detectforge/detectforge.yml) and [`.github/workflows/ci.yml`](.github/workflows/ci.yml):

```mermaid
flowchart TD
    PR["Pull Request or Commit"] --> LINT["Sigma Lint + Metadata + Fixture Policy"]
    LINT -->|Missing tag, FP note, or fixtures| FAIL1["FAIL CI"]
    LINT -->|Valid| CONV["Convert to SPL, EQL, and DuckDB SQL"]
    CONV --> EVAL["Run Rules on Positive + Negative + Corpus Benign Logs"]
    EVAL --> GATE{"Precision >= 0.90\nRecall >= 0.90\nFPR <= 5%, Corpus FP = 0"}
    GATE -->|Violated| FAIL1
    GATE -->|Passed| REG{"git archive vs Base\nAny drop or weakened fixture?"}
    REG -->|Regression or deleted fixtures| FAIL1
    REG -->|Clean| DRIFT["Walk Sigma Condition Tree vs Log Schema"]
    DRIFT -->|Required field missing| BLIND["BLIND - Fail Drift Gate\nScore weight w = 0"]
    DRIFT -->|Exclusion or branch missing| DEG["DEGRADED - Warn\nScore weight w = 0.5"]
    DRIFT -->|All fields present| OK["OK - Healthy\nScore weight w = 1.0"]
    DEG --> OUT["Generate Navigator Layer + Dashboard + Publish Pages"]
    OK --> OUT
```

### Drift-Weighted ATT&CK Coverage Score

For every ATT&CK technique in the Navigator layer (`navigator.py`), coverage is weighted by both rule F1 quality and schema health:

$$
\text{score}(\text{technique}) = \text{mean}(F_1 \times w) \times 100, \quad w \in \{1.0\text{ (ok)},\; 0.5\text{ (degraded)},\; 0.0\text{ (blind)}\}
$$

This ensures that a technique whose rule has gone silently **blind** drops immediately to `0` on the coverage heatmap rather than reporting misleading green coverage.

---

## Repository Structure

```text
.
├── .github/workflows/ci.yml            # GitHub Actions CI/CD (Python gates + React build + Pages)
├── docs/
│   ├── DetectForge_Research_Paper.pdf  # Full 7-page technical report
│   └── architecture.mmd                # Standalone Mermaid architecture diagram
├── index.html                          # Dashboard web viewer entry
├── package.json                        # React 19 + TypeScript + Vite + Tailwind CSS v4 frontend
├── src/
│   ├── App.tsx                         # Report viewer UI with download & standalone launch controls
│   └── assets/                         # Logo + snapshot artifacts (dashboard.html, metrics.json, navigator_layer.json, dataset_eval.json)
├── detectforge/                        # Core Python Detection-as-Code engine
│   ├── detectforge/
│   │   ├── cli.py                      # Unified CLI (lint, convert, evaluate, regress, drift, navigator, report, all)
│   │   ├── localbackend.py             # Custom pySigma DuckDB SQL backend (COALESCE, ILIKE, RE2, CIDR)
│   │   ├── convert.py                  # pySigma -> Splunk SPL, Elastic EQL (ECS), and DuckDB SQL
│   │   ├── evaluate.py                 # Precision, recall, FPR, corpus-wide FP & quality gates
│   │   ├── regress.py                  # git archive commit-to-commit regression & fixture-tampering check
│   │   ├── drift.py                    # Condition-tree schema-drift analyser + rename suggestions + replay
│   │   ├── navigator.py                # ATT&CK Navigator v4.5 layer & tactic heatmap matrix
│   │   ├── report.py                   # Self-contained static HTML dashboard generator
│   │   ├── datasets.py                 # EVTX-ATTACK-SAMPLES & Mordor downloader / normalizer
│   │   └── specs/ & synth.py           # Deterministic fixture synthesis
│   ├── rules/                          # 40 original Sigma rules (windows/ and linux/)
│   ├── fixtures/                       # Per-rule positive.jsonl & negative.jsonl telemetry
│   ├── schemas/contract.json           # Expected log-schema contract per log source
│   ├── scripts/                        # fetch_datasets.py & demo.sh
│   ├── tests/                          # 211-test pytest suite
│   ├── detectforge.yml                 # Quality gates & regression tolerances
│   ├── Makefile
│   ├── pyproject.toml
│   └── requirements.txt
├── .gitignore
├── LICENSE                             # MIT License
└── README.md
```

---

## Quick Start

### 1. Interactive Web Dashboard (React + Vite)

```bash
npm install
npm run dev
```

To build the production bundle:

```bash
npm run build
```

### 2. Detection-as-Code Engine (`detectforge/`)

Requires **Python 3.10+**:

```bash
cd detectforge
python -m venv .venv

# Windows PowerShell:
.venv\Scripts\Activate.ps1
# Linux / macOS:
# source .venv/bin/activate

pip install -r requirements.txt

# Run the complete pipeline (lint -> convert -> evaluate --gate -> drift -> Navigator -> dashboard)
python -m detectforge all

# Run the full offline test suite (211 tests)
python -m pytest
```

### 3. Key CLI Commands

| Command | Purpose |
|---|---|
| `python -m detectforge lint` | Validate Sigma syntax, metadata, ATT&CK tags, and fixture requirements |
| `python -m detectforge convert` | Compile all 40 rules to Splunk SPL, Elastic EQL, and DuckDB SQL |
| `python -m detectforge evaluate --gate` | Score precision, recall, FPR, and corpus FPs against `detectforge.yml` |
| `python -m detectforge drift --simulate "CommandLine=process.command_line,OriginalFileName="` | Simulate upstream field renames/drops and cross-check via `replay_recall` |
| `python -m detectforge regress --base-ref HEAD` | Compare working tree or PR against base commit (`git archive`) |
| `python -m detectforge report` | Generate ATT&CK Navigator layer JSON and self-contained `dashboard.html` |
| `python scripts/fetch_datasets.py --download --evaluate` | *(Online)* Download & normalize 20 public EVTX/Mordor datasets and evaluate Windows rules |

---

## Honest Limitations

As documented in [`detectforge/README.md`](detectforge/README.md) and Section 7 of [`docs/DetectForge_Research_Paper.pdf`](docs/DetectForge_Research_Paper.pdf):

- **Fixture Circularity:** `1.00` scores on author-written fixtures prove the gates and regression checks work, not real-world field detection rates — use the public dataset runner (`19/19` regression check; known gap kept visible for System EID 104 `DE_104_system_log_cleared.evtx`) and your own telemetry for real-world validation.
- **Single-Event Rules Only:** No `count`, `near`, `timeframe`, or multi-event Sigma correlation rules.
- **SPL / EQL Verification:** Rules compile cleanly with zero conversion failures, but are executed locally via DuckDB SQL rather than against a live Splunk or Elastic cluster.
- **Field Presence vs. Semantics:** Schema-drift analysis detects missing/renamed fields and log sources, not silent changes in field *value* formats.

---

## Citation

If you reference DetectForge or its methodology in research or engineering work:

```bibtex
@misc{abhaytaknet2026detectforge,
  title        = {DetectForge: Detection-as-Code with Measurable Proof of Correctness, Coverage and Resilience to Log-Schema Drift},
  author       = {Abhay Singh Taknet},
  organization = {Ahamoris Labs},
  howpublished = {Ahamoris Labs (Cybersecurity Technical Report)},
  address      = {India},
  year         = {2026},
  month        = {December}
}
```

---

## License

Released under the [MIT License](LICENSE). Downloaded public datasets (`EVTX-ATTACK-SAMPLES` and `Mordor`) retain their respective upstream licenses and are excluded from version control via `.gitignore`.
