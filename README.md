# SecureBank — Production-grade DevSecOps Pipeline (GitHub Actions + Jenkins)

A small banking API (**SecureBank Transfer API**, Python/FastAPI) with the kind of
DevSecOps pipeline a bank or finance company runs in production. The app is kept small
on purpose: the **pipeline** is what you study.

![DevSecOps pipeline](docs/devsecops-pipeline.png)

<details><summary>Same flow as a Mermaid diagram</summary>

```mermaid
flowchart LR
  A[Developer<br/>pre-commit hooks] --> B[Pull request]
  subgraph CI["ci.yml - every PR (all gates block the merge)"]
    B --> C1[Gitleaks<br/>secrets]
    B --> C2[Semgrep + Bandit<br/>+ CodeQL  SAST]
    B --> C3[Ruff + pytest<br/>coverage ≥ 85%]
    B --> C4[pip-audit + Trivy fs<br/>SCA]
    B --> C5[Dependency review<br/>vulns + licences]
    B --> C6[Checkov<br/>IaC]
    B --> C7[Trivy image<br/>container]
    B --> C8[actionlint]
    C1 & C2 & C3 & C4 & C5 & C6 & C7 & C8 --> G{ci-gate}
  end
  G -->|merge to main| D
  subgraph CD["cd.yml - after merge"]
    D[Build → Trivy gate → push] --> E[SBOM + Cosign sign<br/>+ SLSA provenance]
    E --> F[DAST<br/>OWASP ZAP]
    F --> S[Deploy SIT]
    S --> P{Approval<br/>CAB / reviewers}
    P --> Q[Deploy PROD<br/>verify signature, auto-rollback]
    Q --> R[Audit evidence record]
  end
  Q --> K[Kyverno in cluster:<br/>only signed images run]
```

</details>

---

## 1. What is inside

| Path | What it is |
|---|---|
| `app/` | FastAPI service: API-key auth (constant-time compare), Decimal money, transfer limit, idempotency key, masked account numbers, security headers, audit log, API docs off in production |
| `tests/` | 19 unit tests (incl. security tests: injection, extra fields, masking, idempotency) |
| `Dockerfile` | Multi-stage, base pinned by **digest**, OS patches applied, **pip removed**, non-root UID 10001, healthcheck |
| `.github/workflows/ci.yml` | All security & quality gates on every PR → single required check `ci-gate` |
| `.github/workflows/cd.yml` | Build → scan → push → SBOM → sign → provenance → DAST → SIT → approval → PROD → evidence |
| `.github/workflows/codeql.yml` | CodeQL SAST + weekly re-scan |
| `.github/dependabot.yml` | Updates pip, Docker, Terraform **and action SHAs**, with a 7-day cooldown |
| `.github/CODEOWNERS` | AppSec must approve changes to scanner configs/suppressions |
| `.semgrep/bank-rules.yml` | Custom bank rules: no float for money, no MD5/SHA1, no `verify=False`, no `==` on secrets |
| `.gitleaks.toml` · `.trivyignore` · `.checkov.yaml` · `.zap/rules.tsv` | Scanner configs; every suppression needs a ticket + expiry |
| `infra/terraform/` | ECR (immutable, KMS, scan-on-push) + GitHub **OIDC** role restricted to this repo's environments |
| `k8s/deployment.yaml` | Restricted Pod Security, read-only FS, drop ALL caps, secret mounted as **file**, NetworkPolicy default-deny, PDB |
| `policies/kyverno/` | Admission policies: only **Cosign-signed** images from this workflow, digest only, non-root, limits |
| `Jenkinsfile` | The **same pipeline** for Jenkins |
| `.pre-commit-config.yaml` | Same checks on the developer laptop |
| `SECURITY.md` | Vulnerability SLAs and risk-acceptance rules |
| `docs/devsecops-pipeline.png` / `.svg` | Pipeline diagram for slides (4K PNG + editable SVG) |

---

## 2. Pipeline stages and gates

| # | Stage | Tool | Fails the pipeline when |
|---|---|---|---|
| 1 | Secret scan (full history) | Gitleaks (+ GitHub push protection) | Any secret / card number found |
| 2 | SAST | Semgrep (OWASP + custom bank rules), Bandit, CodeQL | Any ERROR / medium+ finding |
| 3 | Lint + unit tests | Ruff, pytest | Test fails or coverage < 85% |
| 4 | SCA | pip-audit, Trivy fs | Known HIGH/CRITICAL CVE with a fix |
| 5 | Dependency review (PR) | `dependency-review-action` | New vulnerable dependency or GPL/AGPL licence |
| 6 | IaC scan | Checkov (Terraform, K8s, Dockerfile, Actions) | Any failed check |
| 7 | Container scan | Trivy image (**before** push) | HIGH/CRITICAL OS or library CVE |
| 8 | Workflow lint | actionlint + shellcheck | Broken workflow syntax / unsafe shell |
| 9 | Code quality (optional) | SonarQube | Quality gate red |
| 10 | Sign + SBOM + provenance | Syft, Cosign keyless, `attest-build-provenance` | Signing fails |
| 11 | DAST | OWASP ZAP API scan, authenticated | Any FAIL rule in `.zap/rules.tsv` |
| 12 | Deploy SIT | kubectl via OIDC (optional) | Signature verify / rollout fails |
| 13 | Change approval | GitHub Environment `production` reviewers | Not approved |
| 14 | Deploy PROD | kubectl + auto-rollback | Rollout fails → `rollout undo` |
| 15 | Evidence | Release record + all reports as artifacts | — |

**Pipeline hardening** used everywhere: actions pinned to full **commit SHAs**,
`permissions: {}` by default with per-job least privilege, `persist-credentials: false`,
scanner CLIs from version-pinned images, `harden-runner` egress monitoring, OIDC instead
of stored cloud keys, concurrency control so two releases never overlap.

---

## 3. Run it locally (5 minutes)

```bash
cd Devops/github-actions/bank-devsecops-pipeline
python3.13 -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt
pytest                                   # 19 tests, coverage gate
ruff check . && bandit -r app -c pyproject.toml && pip-audit -r requirements.txt
```

Run the app:

```bash
BANK_API_KEY=localkey uvicorn app.main:app --port 8080
curl -H "X-API-Key: localkey" localhost:8080/accounts/1000000001/balance
curl -X POST localhost:8080/transfers -H "X-API-Key: localkey" -H "Idempotency-Key: demo-0001" \
     -H "Content-Type: application/json" \
     -d '{"from_account":"1000000001","to_account":"1000000002","amount":"1500.00","remarks":"rent"}'
```

Run the same scanners the pipeline runs (Docker only, nothing to install):

```bash
docker run --rm -v "$PWD:/repo" -w /repo zricethezav/gitleaks:v8.30.1 dir --config .gitleaks.toml .
docker run --rm -v "$PWD:/src" -w /src semgrep/semgrep:1.189.0 semgrep scan --error --exclude .venv --config p/owasp-top-ten --config .semgrep/bank-rules.yml
docker run --rm -v "$PWD:/src" -w /src bridgecrew/checkov:3.4.15 --config-file .checkov.yaml --compact
docker build -t securebank:ci . && docker run --rm -v /var/run/docker.sock:/var/run/docker.sock aquasec/trivy:0.77.0 image --severity HIGH,CRITICAL --ignore-unfixed --exit-code 1 securebank:ci
```

---

## 4. Set it up on GitHub

1. Create a new repository and push **the contents of this folder** as the repo root.
2. If you fork it, change `satyam88/bank-devsecops-pipeline` / `@satyam88` in `policies/kyverno/*`,
   `.github/CODEOWNERS` and `Jenkinsfile`. Leave the `ghcr.io/your_org/your_repo@sha256:000…`
   line in `k8s/deployment.yaml` as it is: it is the marker the pipeline replaces with the real digest.
3. **Settings → Rules → Rulesets** (branch `main`):
   require PR, 2 approvals, Code Owner review, dismiss stale approvals, require status check
   **`ci-gate`**, require signed commits, block force-push and deletion.
4. **Settings → Code security**: enable secret scanning + **push protection**, Dependabot
   alerts, private vulnerability reporting.
5. **Settings → Environments**:
   - `sit`: deployment branch `main`.
   - `production`: **required reviewers** (change-approver team), **prevent self-review** ON,
     deployment branch `main`, optional wait timer.
6. **Settings → Actions → General**: allow only GitHub-verified + listed actions; workflow
   permissions = *read repository contents*.
7. Optional variables: `SONAR_ENABLED=true` (+ secrets `SONAR_TOKEN`, `SONAR_HOST_URL`);
   `K8S_DEPLOY=true`, `AWS_DEPLOY_ROLE_ARN`, `AWS_REGION`, `EKS_CLUSTER_SIT`, `EKS_CLUSTER_PROD`
   to deploy for real (role comes from `infra/terraform`). Without them the deploy jobs
   render the manifest, verify the signature, and stop — no cluster needed.

> CodeQL and SARIF upload to the Security tab are free on **public** repos; private repos
> need GitHub Advanced Security. The SARIF upload steps are `continue-on-error`, so the
> gates still work without it.

---

## 5. Lab exercises — break the pipeline

Each one should turn `ci-gate` red. Do them on a branch and open a PR.

| # | Change | Gate that catches it |
|---|---|---|
| 1 | Add `AWS_SECRET_ACCESS_KEY = "..."` (a realistic fake key) to `app/config.py` | Gitleaks / push protection |
| 2 | Change `amount: Decimal` to `amount: float` in `models.py` | Semgrep `money-must-not-use-float` |
| 3 | Replace `hmac.compare_digest(...)` with `x_api_key == expected` | Semgrep custom rule / Bandit |
| 4 | Pin an old library, e.g. `urllib3==1.26.0` in `requirements.txt` | pip-audit, Trivy, dependency review |
| 5 | Delete `"X-Frame-Options"` from `SECURITY_HEADERS` | unit test, then ZAP rule 10020 |
| 6 | Set `image_tag_mutability = "MUTABLE"` in Terraform | Checkov |
| 7 | Remove `readOnlyRootFilesystem: true` from the Deployment | Checkov (and Kyverno in cluster) |
| 8 | Change the Dockerfile `FROM` to `python:3.9` | Trivy image + Checkov |
| 9 | Change `actions/checkout@<sha>` to `actions/checkout@main` | Checkov `github_actions` checks |
| 10 | Approve your own production deployment | "Prevent self-review" blocks it |

---

## 6. Jenkins version

`Jenkinsfile` runs the same gates in the same order. Differences to teach:

| Concept | GitHub Actions | Jenkins |
|---|---|---|
| Approval | Environment reviewers (+ prevent self-review) | `input` step with `submitter` group |
| Cloud auth | OIDC, no stored keys | Credentials plugin / Vault plugin (or OIDC via plugin) |
| Image signing | Cosign **keyless** (GitHub OIDC identity) | Cosign with a **key** / KMS key in credentials |
| Reuse | Reusable workflows | Shared libraries |
| Runner | Ephemeral runner | Ephemeral agent (K8s pod), never the controller |

---

## 7. Compliance mapping (why a bank needs each control)

| Control | Where | Regulation / standard |
|---|---|---|
| SAST, SCA, DAST, secure coding | ci.yml, cd.yml | PCI DSS 4.0 Req 6.2–6.4, 11.3 |
| Change approval, segregation of duties | `production` environment | SOX change management, RBI IT governance |
| Audit trail / evidence | `evidence` job, artifacts | RBI / SEBI CSCRF, ISO 27001, SOC 2 |
| Vulnerability SLAs + risk acceptance | `SECURITY.md`, `.trivyignore` | RBI CSF, DORA (EU), ISO 27001 A.8.8 |
| SBOM, signing, provenance | cd.yml, Kyverno | NIST SSDF, SLSA |
| Data masking, no secrets in env vars | app, k8s | PCI DSS Req 3, DPDP Act |
| Data residency | Terraform `ap-south-1` | RBI data localisation |

---

## 8. Verified locally (2026-12-14)

| Check | Result |
|---|---|
| pytest | 19 passed, 100% coverage |
| Ruff, Bandit, pip-audit | clean |
| Gitleaks | no leaks |
| Semgrep (OWASP + Python + secrets + custom) | 0 findings; custom rules proven on a bad-code sample |
| Checkov | Terraform 31/31, Kubernetes 92/92, Dockerfile, GitHub Actions 232/232 passed |
| Trivy image | 0 HIGH/CRITICAL (first build had 14 → fixed by OS upgrade + removing pip) |
| OWASP ZAP API scan (authenticated) | 120 rules passed, 0 warn/fail; 804 attack payloads all rejected |
| actionlint + shellcheck | clean |
| Container | starts, `/health` OK, runs as UID 10001 |

**Not run locally** (needs a GitHub repo): the workflows end-to-end, CodeQL, dependency
review, Cosign keyless signing, attestations, environment approvals, EKS deploy.
