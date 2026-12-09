# Expert review progress

This ledger tracks verified changes, not percentage estimates. All work remains on the review branch until exact-commit quality gates and maintainer review pass.

## Milestones

| Milestone | State |
| --- | --- |
| Core Engine & Accuracy | Backend gates passed; frontend dependency and repository assurance gates pending |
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

## 2026-12-06 — deterministic graph increment

- Exact baseline `010d7e1f34d913904c9fa4f6d81090b590865c22`, PR run 47652261476: Python 3.12 reported 206 passing tests; migration/documentation job passed. Both backend quality jobs still failed on Ruff I001; frontend quality and dependency review remained failed.
- `c4b39dae89a132c3322cb299b69f49d76c23c28d`: canonical node/edge insertion order and explicit centrality tie ordering by node ID in legacy graph analysis. Equal-cost paths retain a single representative, not a claim of uniqueness.
- `6a92de428b8776bb3d3eb90a59e8f6b29772cd01`: regression tests for input permutations, unreachable reverse direction, and zero-cost identity paths.
- `cfa605c1b9a7f0311882a80ce34616ec50543cef`: import grouping aligned with existing service conventions; test import group aligned with existing test conventions. New Ruff result pending.
- Local DNS failure reproduced for GitHub and npm registry. No local repository tests or npm lockfile regeneration claimed. Security gates remain intact.

## 2026-12-09 — backend verification and dependency repair

- Exact commit `58c4105cfe30e5e8c8d0e607cefa17cdcd08dd28`, PR CI run 47694211406: Python 3.11 and 3.12 each passed 209 tests and all backend quality gates, including Ruff and Bandit. Migration/documentation and repository quality jobs passed. Node 22 reported 24 passing tests; frontend audit still failed on both Node versions. Dependency Review reported that repository Dependency Graph must be enabled. Downstream release/container jobs were skipped.
- `33ed43d60415365e6c2343b7e71ad6047f645b49`: added a review-branch-only workflow to generate a Vite update and compatible audit repair using the npm registry. The workflow uses read-only contents permissions, does not persist checkout credentials, does not force dependency updates or execute install lifecycle scripts, and exports a candidate patch only after audit, tests, lint and build succeed. This does not itself update the tracked dependency lockfile.
- Local GitHub and npm DNS lookups failed on this date. Candidate execution and current-commit results remain pending.

- Candidate run 48322806014: the explicit Vite install completed and npm reported two moderate advisories, but the subsequent audit-fix command crashed in npm (null edgesOut). No verified artifact was generated.
- `a74373356f0a17bb7338177643ac5aeca571d4dc`: removed the crashing automatic audit-fix step, retaining the explicit Vite update, clean installation, independent production and full high-severity audits, tests, lint and build. The candidate patch is exported for review only after successful validation. Tracked dependency files remain unchanged.

## Next tasks

1. Inspect the dependency repair candidate workflow. Review the generated manifest and lockfile diff before applying it on the review branch; rerun exact-head CI on both Node versions and both Python versions.
2. If the candidate fails, inspect the logs and resolve remaining advisories without force or bypassing audit gates. Do not fabricate lockfile integrity hashes.
3. Maintainer: enable Dependency Graph in repository security settings; rerun Dependency Review and downstream assurance checks.
4. Keep the PR in draft until all mandatory checks pass and input-contract compatibility is reviewed. No merge, deployment or release is authorized by this ledger.
