# Expert review progress

This ledger tracks verified changes, not percentage estimates. All work remains on the review branch until exact-commit quality gates and maintainer review pass.

## Milestones

| Milestone | State |
| --- | --- |
| Core Engine & Accuracy | In progress; CI remediation |
| Attack Path Engine V2 | Not yet validated |
| Detection Engineering V2 | Not yet validated |
| Data Ingestion Engine | Not yet validated |
| AI Security Copilot | Not yet validated |
| Security Hardening | Not yet validated |
| Professional SOC Dashboard | Not yet validated |
| Performance & Reliability | Not yet validated |
| Expert Documentation | Not yet validated |
| RedPath v1.0 | Not release-ready |

## 2026-12-06 — CI remediation

- Baseline `f2f35843b3ba71fea9e408c82c4382589d594705`: PR CI run 47452690662 failed. The logs show Python 3.11 f-string parsing failures, two Ruff I001 failures, two high-severity npm findings, and Dependency Review unavailable.
- `d08a66904b686c55a1f8e43116f795d0c35163e6`: fixed Python 3.11 quoting in deterministic path and analysis IDs without changing hash inputs.
- `6630f9eb59529e041c96892106d246a0e3854a48` and `0d750499211ed412a2dde5d95d2ac56ab3dd9a1c`: normalized import grouping in legacy graph service and regression tests to match the repository's existing style. Ruff revalidation pending.
- Full local clone failed due to DNS resolution; no local test/build pass claimed. Inspect the CI run on the latest PR head rather than reusing the baseline result.

## Next tasks

1. Inspect exact-head Python 3.11/3.12, Ruff and documentation jobs; fix any remaining errors.
2. In an environment with npm registry access, resolve the reported Vite and source-map-js advisories, regenerate the lockfile using npm, and rerun clean install, audit, tests, lint and build. Do not bypass audit gates or fabricate lockfile integrity hashes.
3. Maintainer: enable Dependency Graph in repository security settings; rerun Dependency Review and downstream assurance checks.
4. Keep the PR in draft until all mandatory checks pass and input-contract compatibility is reviewed. No merge, deployment or release is authorized by this ledger.
