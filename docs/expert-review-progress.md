# Expert review progress

This ledger tracks verified changes, not percentage estimates. All work remains on the review branch until exact-commit quality gates and maintainer review pass.

## Milestones

| Milestone | State |
| --- | --- |
| Core Engine & Accuracy | Backend and frontend quality gates passed; moderate dev advisories and repository assurance pending |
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

## 2026-12-10 — verified dependency candidate integrated

- Candidate run 48322985980 (job 148370320276) passed clean install, production and full high-severity audit gates, 24 frontend tests, TypeScript and build. Production audit reported zero vulnerabilities; full audit reported two moderate findings, which remain open.
- Applied the CI-generated patch only after checking every hunk against the current Git blobs, parsing both JSON files, reviewing the changed package set and registry URLs, and checking reconstructed Git blob prefixes against the candidate diff. Committed blobs match the verified reconstructed blobs.
- `24051d022032432fddab43167ace121069d0a422`: lockfile; `b77683c05a9dc86e98cc62ad6c4ee327fc62d92a`: manifest. Vite 8.2.1 to 8.4.1 and source-map-js 1.2.1 to 1.3.0.
- Candidate was tested with Node 22; exact-head CI on both supported Node and Python versions remains required. No repository security gate disabled.

## 2026-12-10 — integrated CI verification and dev dependency follow-up

- Exact commit `2ee55b7a4da0e0029188a4da82ac864dfa8b9fd7`, PR run 48498918735: six jobs passed, one failed and three skipped. Both Python versions passed 209 tests, Ruff, Bandit and dependency audit. Both Node versions passed 24 tests, TypeScript, build and production audit (zero findings). Migration/documentation and repository quality passed.
- Dependency Review failed because repository Dependency Graph is not enabled or supported. The downstream SBOM/release/container checks have not been validated. Maintainer action is required; no bypass was introduced.
- The previous candidate audit identifies two moderate development dependency findings involving Vitest and its mocker package. Commit `822fc4ed6f0688dc9a95354e21f76485c3e52b32` updates the read-only repair candidate workflow to resolve a compatible Vitest version at or above 4.1.12 within major version 4, pin the resolved version, and require an independent full moderate-severity audit in addition to production audit, tests and build. Candidate generation/verification is pending; no tracked manifest or lockfile change yet.

- Candidate run 48520151594 failed during npm resolution with the internal null edgesOut error. No candidate patch generated. Commit `f6e5fdc1fe1f6221fcd6f143ca1c34ff6f87b7c1` adds a clean dependency installation before resolution; retry run 48520243120 is in progress at observation. Full moderate and production audit gates remain enabled.

- Retry 48520243120 also failed with the npm edgesOut resolver error after a clean install. Commit `b888dec846ea4e45e5a24216ce697e12ce258fb5` tries npm 11 for candidate resolution, retaining independent audits, tests and build. The tracked dependency manifest and lockfile are unchanged; no successful Vitest repair is claimed.

## 2026-12-11 — dependency verification and retention test reliability

- Candidate run 48520394672 passed clean install, full and production audits (zero findings), 24 frontend tests, TypeScript and build. Commit `4f094721c1694f99aaac02807b50cc51e5944028` applied the manifest and lockfile atomically; resulting Git blob prefixes match the CI diff.
- Exact-commit run 48887504052 passed both supported Python and Node quality jobs, migration/documentation, and repository quality. Dependency Review failed because repository Dependency Graph is unavailable; downstream assurance jobs were skipped.
- Earlier run 48520451161 intermittently failed the retention test after a completed record was removed before polling. Commit `5e0220723ed2fc30a06046bae001b7f89b233330` changes only the synthetic regression fixture: observe each terminal record before submitting the next, drain the single-worker executor before assertions, and check exact retained IDs for both tenants, including a pre-existing second tenant. No runtime behavior or security controls changed. Exact-commit validation remains pending.

## Next tasks

1. Verify the retention regression and all quality gates on the latest exact commit.
2. Retain the full audit evidence and inspect any new findings without bypassing gates.
3. Maintainer: enable Dependency Graph in repository security settings; rerun Dependency Review and downstream assurance checks.
4. Keep the PR in draft until all mandatory checks pass and input-contract compatibility is reviewed. No merge, deployment or release is authorized by this ledger.
