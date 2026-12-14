# Security policy

## Reporting a vulnerability
Do **not** open a public issue. Email the AppSec team (security@your-bank.example)
or use GitHub private vulnerability reporting. We acknowledge within 1 business day.

## Vulnerability SLAs (fix or risk-accept)
| Severity | Fix within |
|---|---|
| Critical | 7 days |
| High | 30 days |
| Medium | 90 days |
| Low | Next planned release |

## Risk acceptance
A finding that cannot be fixed in time needs a ticket, an AppSec approver and an
**expiry date**. Suppressions live in `.trivyignore` / `.checkov.yaml` /
`.zap/rules.tsv`, and changes to those files need AppSec code-owner approval.
