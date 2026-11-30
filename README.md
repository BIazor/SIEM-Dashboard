# Aegis SOC

A small security operations dashboard I built myself to learn how a SIEM and a SOC really work.

I'm early in my cybersecurity career and I noticed that the enterprise tools that are used are not
taught. School is more of a textbook definition of cybersecurity whereas I wanted to jump in and do
something hands on to learn and practice.

## What it does

- Takes in security alerts from my own Windows event logs.
- Cleans them up and labels each one with a category, a severity and a MITRE ATT&CK technique.
- Groups related alerts into a single incident. Eight failed logins against one machine is one
  brute-force attempt, not eight separate things to look at.
- Runs two small agents over an incident. One writes up what happened and cites the alert IDs it
  used; the other checks that write-up and can disagree with it.
- Puts any suggested response in front of a human. Approving something records the decision.
- Keeps an audit log of who did what.

## What it looks like

![Dashboard overview](screenshots/02-overview.png)

*The overview page.*

![Incident detail](screenshots/04-incident-detail.png)

*An incident, with the investigation, the second agent's opinion and the actions waiting for approval.*

## What it's built with

Python and FastAPI on the backend, SQLite for storage, React and TypeScript on the frontend. The
analysis is 100% rule-based which means that every decision has an explanation.

## About this project

This is a personal learning project, not a product. It has never been run against a live Wazuh
manager and it never acts on a real network. I built it to understand how tools like this are used in
the professional cybersecurity world.

---

## Security pipeline (DevSecOps)

The repository runs its own DevSecOps pipeline. Every push to a long-lived branch and every pull
request is scanned for vulnerable code and for committed secrets. Findings are published to the
GitHub **Security → Code scanning** tab, attached to the workflow run as SARIF artifacts, and
summarised in the run's job summary.

### What DevSecOps is

DevSecOps means building security checks into the same automated pipeline that builds and tests the
software. Security stops being a review that happens after the code is written (or after an incident)
and becomes a property of every change: the same commit that runs the tests also runs the scanners,
and a failing check blocks the change exactly like a failing unit test.

The practical result is a short feedback loop. A developer learns about a SQL injection or a leaked
API key in minutes, in the pull request where they can still fix it cheaply, instead of months later
from a report.

### Why put security in CI/CD

- **Speed.** A finding in a pull request costs minutes to fix. The same finding in production costs an
  incident, a rotation, and possibly a breach notification.
- **Consistency.** Every change is checked the same way, by the same rules, whether it touches Python,
  TypeScript or documentation.
- **History.** Secrets that were deleted are still in Git history. A scan that includes history catches
  what a review of the diff cannot.
- **Evidence.** SARIF reports, job summaries and the Security tab give an auditable record of what was
  checked and what was found.

### How the workflow operates

`.github/workflows/security-pipeline.yml` has four jobs:

```mermaid
flowchart TB
    trigger["push to main / develop<br/>or pull request"] --> checkout
    subgraph checkout["1. Repository checkout"]
        guard["checkout without persisted credentials<br/>verify security configuration exists"]
    end
    checkout --> semgrep
    checkout --> gitleaks
    subgraph semgrep["2. Semgrep SAST"]
        semgrepscan["registry packs + custom rules"] --> semgrepgate{"high findings?"}
    end
    subgraph gitleaks["3. Gitleaks secret scan"]
        gitleaksscan["full history, redacted output"] --> gitleaksgate{"any secret?"}
    end
    semgrepgate -->|yes| fail["pipeline fails"]
    gitleaksgate -->|yes| fail
    semgrepgate -->|no| report
    gitleaksgate -->|no| report
    fail --> report
    subgraph report["4. Security result reporting"]
        summary["job summary + SARIF artifacts<br/>+ Security tab upload"]
    end
```

- **Triggers.** Pushes to `main` and `develop`, every pull request targeting those branches, and manual
  dispatch. A feature branch is covered by its pull request, so a commit is scanned once rather than
  once per event; a concurrency group also cancels superseded runs on the same ref.
- **Least privilege.** The workflow defaults to `contents: read`. Only the two scanner jobs raise
  `security-events: write`, and only to upload SARIF. `persist-credentials: false` keeps the workflow
  token out of the Git configuration.
- **Pinned actions.** `actions/checkout`, `actions/setup-python`, `actions/upload-artifact`,
  `actions/download-artifact` and `github/codeql-action/upload-sarif` are pinned to full commit SHAs,
  with the release in a comment. Gitleaks is downloaded from its official release and verified against
  the published SHA-256 checksum.
- **No secrets in logs.** Gitleaks runs with `--redact`, so a detected value is printed as
  `REDACTED` and is not present in the SARIF report. Semgrep findings contain code locations, not
  credentials.

### What Semgrep checks

Semgrep is the static application security testing (SAST) engine. It parses the source and matches
rules against the syntax tree, which means a finding points at a real code location and not a regex
in a log file.

Two maintained registry packs are used: `p/security-audit` (a broad audit set) and `p/secrets`
(credential patterns). They are extended by rules written for this codebase in
`security/semgrep/rules/`, so the checks reflect how this application actually handles input:

| Rule | Severity | Detects |
| --- | --- | --- |
| `aegis-sql-injection-dynamic-query` | high | SQL built with an f-string, `+` or `.format()` and executed (CWE-89) |
| `aegis-command-injection-shell` | high | `shell=True`, `os.system`, `os.popen`, `subprocess.getoutput` (CWE-78) |
| `aegis-disabled-tls-verification` | high | `verify=False`, `check_hostname = False`, unverified SSL contexts (CWE-295) |
| `aegis-dynamic-code-execution` | high | `eval`, `exec`, `__import__` on a value (CWE-95) |
| `aegis-xss-dangerously-set-inner-html` | high | `dangerouslySetInnerHTML`, direct `innerHTML` writes (CWE-79) |
| `aegis-javascript-eval` | high | `eval`, `new Function`, string `setTimeout` (CWE-95) |
| `aegis-insecure-hash-algorithm` | medium | MD5 / SHA-1 used for digests (CWE-327) |
| `aegis-hardcoded-credential` | medium | credential-named variables assigned literals (CWE-798) |
| `aegis-localstorage-sensitive-data` | medium | tokens or credentials written to browser storage (CWE-522) |

Every rule maps to a CWE and an OWASP Top 10 category, so the Security tab shows why the pattern
matters. Each rule has annotated positive and negative cases in `security/semgrep/tests/`; the
workflow runs `semgrep --test` before the scan, so a rule that stops matching (or starts matching safe
code) fails the build.

### What Gitleaks checks

Gitleaks scans the full commit history for credentials: cloud access keys, API keys, access tokens,
private key blocks, generic passwords and project-specific token formats. The configuration in
`.gitleaks.toml` extends the maintained default rule set instead of copying it, so bumping the pinned
version picks up new upstream detections.

Rules that are added locally are limited to allowlists, and each one explains why the match cannot be
a live credential. Everything else stays enabled.

### How findings are reported

1. **Security → Code scanning** (public repositories). Semgrep and Gitleaks both emit SARIF, which
   `github/codeql-action/upload-sarif` attaches with a `semgrep` or `gitleaks` category. Each alert
   links to the exact file and line, and stays open across pushes until it is fixed or dismissed.
2. **Workflow artifacts.** `semgrep-reports` and `gitleaks-reports` contain the raw SARIF and a JSON
   summary, retained for 14 days. They are produced even when the gate fails, so a failed run never
   loses the evidence.
3. **Job summary.** Each job writes a table (high / medium / low counts and the affected rules) to the
   run summary, and the reporting job aggregates both scanners into one verdict.

### How the security gates work

| Check | Passes when | Fails when |
| --- | --- | --- |
| Semgrep | 0 high-severity findings | any high-severity finding (`MAX_HIGH_FINDINGS`, default `0`) |
| Gitleaks | 0 findings | any finding, regardless of severity |
| Reporting | both scanner jobs succeeded | a job failed or a report is missing |

Medium- and low-severity findings are reported but do not block a pull request, so a stylistic or
low-confidence alert does not stop all development. The threshold lives in one place: the
`MAX_HIGH_FINDINGS` environment variable in the `semgrep` job.

`scripts/security_gate.py` makes the decision and distinguishes two very different failures:

- **Findings** exit with code `1` and are listed in the summary.
- **Scanner errors** (a missing or unreadable SARIF report, a scanner that exited unexpectedly) exit
  with code `2` and are labelled `SCANNER ERROR`. A broken scanner is never reported as a pass.

Semgrep is invoked without `--error`, so its exit status describes whether the scan completed; the gate
reads the SARIF and applies the threshold. Gitleaks' own exit code (`1` on findings) is kept as a second
signal.

### Investigating and remediating a finding

**A secret was detected**

1. Open the failing job and read the rule and file/line in the summary. The value is redacted in the
   log; get it from the SARIF artifact only on a trusted machine.
2. Assume the credential is compromised and **rotate it at the provider first**. Deleting the commit
   does not help: anything pushed to a remote should be considered public.
3. Remove the value from the code and load it from the environment (`.env` is gitignored; the variable
   names are declared in `backend/app/config.py`).
4. If the value is in history, rewrite the affected history (`git filter-repo`) on a private branch,
   force-push with the team's agreement, and tell anyone who cloned it to re-clone.
5. Re-run the scan. If the detection is a genuine false positive (for example a documented test
   fixture), add `# gitleaks:allow` on that line with a comment explaining why, or record it in the
   baseline. Never suppress a real credential.

**A Semgrep finding was detected**

1. Read the rule message and the CWE/OWASP metadata, then follow the data: where does the value come
   from, and can a user influence it?
2. Fix the cause. For SQL, use `select()`/`text()` with bound parameters. For commands, pass an
   argument list instead of a shell string. For XSS, render text as children instead of raw HTML.
3. Re-run the scanner locally (commands below) until the finding disappears.
4. If it is a false positive, add `# nosemgrep: rule-id` on the line with a comment explaining why,
   and add the case to the rule's test file so the reasoning is recorded. Documented examples are in
   the next section.

### Running the scanners locally

```bash
# Semgrep (once per machine)
python -m venv .venv-security
source .venv-security/bin/activate          # Windows: .venv-security\\Scripts\\activate
pip install -r security/requirements-security.txt

# Check the rules themselves, then scan the repository
semgrep --test --config security/semgrep/rules security/semgrep/tests
semgrep scan \
  --config p/security-audit \
  --config p/secrets \
  --config security/semgrep/rules/python.yaml \
  --config security/semgrep/rules/typescript.yaml \
  --sarif --output semgrep.sarif

# Apply the same gate the workflow uses
python scripts/security_gate.py --sarif semgrep.sarif --label "Semgrep SAST" --fail-on-high 0
```

On Windows, set `PYTHONUTF8=1` before running Semgrep; otherwise Python may fail to write the SARIF
file because the console code page cannot encode a character in a registry rule message.

```bash
# Gitleaks: download the pinned release for your platform from
# https://github.com/gitleaks/gitleaks/releases and verify it with the published
# checksums file, then:
gitleaks git . --config .gitleaks.toml --redact \
  --baseline-path .gitleaks-baseline.json \
  --report-format sarif --report-path gitleaks.sarif

python scripts/security_gate.py --sarif gitleaks.sarif --label "Gitleaks secrets" \
  --fail-on-any --default-level error
```

A baseline is only for findings that are understood and accepted. To rebuild it deliberately (for
example after rotating a historical key):

```bash
gitleaks git . --config .gitleaks.toml --redact \
  --report-format json --report-path .gitleaks-baseline.json
```

The report stores the fingerprint and a redacted match, never the secret itself.

### Documented exceptions

Each of these is a decision, not a silenced scanner.

1. **`backend/app/migrations.py` — `ALTER TABLE` built with an f-string (Semgrep, would be high).**
   `text(f'ALTER TABLE "{table.name}" ...')` is required because SQLite cannot bind identifiers,
   and every interpolated value comes from the SQLAlchemy model metadata, not from request data.
   It carries an inline `# nosemgrep: aegis-sql-injection-dynamic-query` with that explanation.
2. **`.gitleaks-baseline.json` — one historical finding.** An early commit contains the test-only
   signing key used by the pytest suite. It is not a usable credential (it only signs throwaway test
   sessions), the current file marks it with `gitleaks:allow`, and the baseline records the
   fingerprint with the value redacted so the test suite does not have to be rewritten. A real key
   would be rotated and removed from history, not baselined.
3. **`backend/tools/windows_event_collector.py` — dynamic `urllib` URL (Semgrep, medium).** The API URL
   comes from the `--api` command-line flag of an operator-run collector, not from untrusted input.
   It is left visible in the Security tab as an example of a medium finding that is reported but does
   not block development.

### Limitations

- **Code scanning needs the right plan.** SARIF upload to the Security tab is free for public
  repositories. A private repository needs **GitHub Code Security** (GitHub Advanced Security) enabled.
  The two upload steps are guarded with `github.event.repository.private == false`; the SARIF artifact
  is produced either way, so nothing is lost. To use the Security tab on a private copy, enable Code
  Security and remove that condition.
- **No upload unless a run happens.** Findings only appear after the workflow has run at least once on
  the default branch. Code scanning needs a successful upload before the Security tab shows results.
- **Registry rules are fetched at scan time.** The workflow needs network access to the Semgrep
  registry; the scanner itself is pinned by version. Registry rules are broad and can produce false
  positives on their first encounter, which is why medium findings do not block.
- **Semgrep OSS is not a full data-flow engine.** It performs pattern and intra-procedural analysis;
  cross-file taint tracking is a Semgrep Pro capability. A clean scan is not proof that the code is
  safe.
- **Gitleaks does not verify liveness.** It detects formats and entropy, not whether a key still works.
  Every detected secret still needs a human to confirm and rotate it.
- **The baseline is tied to history.** Rewriting history invalidates fingerprints; regenerate the
  baseline afterwards if the accepted finding is still present.
- **Scope.** This pipeline covers source code and Git history. It does not run DAST, container image
  scanning or infrastructure-as-code scanning; those would be separate jobs with their own tools.

### Technologies and security concepts demonstrated

- GitHub Actions: job graphs, `needs`, `if: always()`, concurrency groups, least-privilege
  `permissions`, pinned actions, build matrices of scanners, artifacts, job summaries.
- SAST with Semgrep: registry packs, custom rules with CWE/OWASP metadata, rule unit tests, SARIF.
- Secret detection with Gitleaks: default rule set, allowlists, inline `gitleaks:allow`, redaction,
  baselines, full-history scans.
- SARIF as a reporting format, and GitHub code scanning as the central vulnerability register.
- Security gates: thresholds by severity, failing closed on scanner errors, separating findings from
  tooling failures.
- Secure pipeline design: least privilege, no credentials in logs, checksum-verified tool downloads,
  reproducible pinned versions.

### Validation

These checks were run against this repository with Semgrep 1.187.0 and Gitleaks 8.30.1:

| Test | Result |
| --- | --- |
| Custom rules: `semgrep --test` | 9/9 rule tests passed |
| Clean repository: Semgrep | 0 high, 1 medium (the documented `urllib` case) — gate passes |
| Clean repository: Gitleaks | 0 findings with the baseline — gate passes |
| Vulnerable sample (SQL injection, command injection, MD5, `eval`) | 4 findings (3 high) — gate fails with exit 1 |
| Fake credential sample (`sk_live_...`, never committed) | 1 finding — Gitleaks exits 1, gate fails, value redacted in logs and SARIF |
| `actionlint` on both workflows | no errors |
| GitHub Actions execution | [run 46337841377](https://github.com/BIazor/SIEM-Dashboard/actions/runs/46337841377): checkout, Semgrep, Gitleaks and reporting all succeeded, including the SARIF upload to code scanning |

`security/semgrep/tests/` contains the annotated fixtures used to prove each custom rule still fires on
vulnerable code and stays quiet on the safe equivalent.
