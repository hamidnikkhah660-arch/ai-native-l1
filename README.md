# QRun - QZXB Native Layer-1 & Open Ecosystem

**QRun** is the public brand of an independently developed native Layer-1 project; **QZXB** is the selected native-coin ticker and **QRun Blockchain** is the network name. The source contains a Rust-native ledger research programme, deterministic state/recovery candidates, authenticated peer-networking and release-integrity research, ML-DSA-65 and hybrid-identity work, an isolated EVM/revm smart-contract laboratory, candidate market-operation processing, wallet tooling and an AI-native ecosystem roadmap.


## Public ecosystem status (2026-12-07)

The source repository and project website remain public. QRun / QuantumZXB is presented as an experimental, zero-value technical-evaluation candidate; value-bearing native Mainnet, public circulating QZXB balances and a genuine QZXB/USDT market are not live. The latest Exchange Evaluation RC 0.1.6 archive has passed the reported package verifier and Stage-to-ZIP integrity checks. Those checks establish package integrity, not Active Seed source-to-binary provenance, independent security certification, public multi-operator network qualification or production financial readiness. See the [current technical status](status.html) and [RC 0.1.6 evaluation dossier](exchange-evaluation.html).

- **Join the ecosystem:** [operator onboarding issue #72](https://github.com/hamidnikkhah660-arch/ai-native-l1/issues/72), [independent protocol review #73](https://github.com/hamidnikkhah660-arch/ai-native-l1/issues/73), [sponsors/contributors #1](https://github.com/hamidnikkhah660-arch/ai-native-l1/issues/1), and [CONTRIBUTING.md](CONTRIBUTING.md).
- **Current identity:** [QRun/QZXB brand decision](docs/CP-0464_QRUN_QZXB_BRAND_IDENTITY_2026-10-29.md).
- **Mainnet and market release decision:** [CP-0465](docs/CP-0465_QRUN_MAINNET_PUBLIC_TRADING_NO_GO_2026-10-29.md).
- **Zero-budget liquidity routes:** [CP-0466](docs/CP-0466_QRUN_ZERO_BUDGET_REAL_LIQUIDITY_PATH_2026-10-29.md).
- **Public outreach kit:** [English-only project description and platform-specific drafts](docs/QRUN_PUBLIC_OUTREACH_KIT_2026-10-29.md).
- **Public community announcement:** [QRun contributor discussion](https://github.com/hamidnikkhah660-arch/ai-native-l1/discussions/77).
- **Independent zero-value Devnet onboarding:** [operator packet](docs/QZXB_ZERO_VALUE_DEVNET_OPERATOR_ONBOARDING_V01_2026-10-27.md).
- **AI-NATIVE L1 independent zero-value Public Testnet operator brief (2026-11-16):** [operator requirements and safety boundaries](docs/AI_NATIVE_L1_INDEPENDENT_ZERO_VALUE_SEED_OPERATOR_BRIEF_2026-11-16.md).
- **Independent operator qualification:** [staged intake, independence checks, cryptographic gates and acceptance matrix](docs/AI_NATIVE_L1_INDEPENDENT_OPERATOR_INTAKE_AND_ACCEPTANCE_MATRIX_2026-11-16.md).
- **Global project site:** https://hamidnikkhah660-arch.github.io/ai-native-l1/
- **Technology guide:** [Rust Layer-1 architecture and implementation boundaries](technology.html).
- **Cryptography guide:** [ML-DSA-65, the selected 53-case fixture, hybrid-signature limits](cryptography.html).
- **Current economics:** [CP-0651-A: final 7B allocation schedule, owner 100M/900M schedule, five conditional operational categories, separate burn reserve and release-state distinctions](economics.html).
- **Economic policy dossier (English):** [CP-0651-A v1.1 — allocation and release mechanics](docs/CP-0651A_QZXB_ALLOCATION_AND_RELEASE_POLICY_V1_2026-11-27.md).
- **Allocation and release policy:** [CP-0651-A v1.1: five operational allocations, owner Genesis schedule, separate burn reserve and release controls](docs/CP-0651A_QZXB_ALLOCATION_AND_RELEASE_POLICY_V1_2026-11-27.md).
- **Current release and network status:** [Public status and release safeguards](status.html). The owner-reported active Seed remains Gen3; Q6TR Gen4 is staging-only. The exchange-evaluation RC is a separate package and is not represented as a live public multi-peer network.
- **Exchange Evaluation RC 0.1.6 (2026-12-07):** [exact archive identity, integrity evidence, scope and material limitations](exchange-evaluation.html). Archive SHA-256: `5C36BD9709BFEB0150472DA79F511899F41B751622253F00D8846DC492C4CA02`. Source-to-binary provenance for the Active Seed remains not established.
- **Release status:** [Current technical status, active Seed protection and release gates](status.html).
- **Public licensing overview:** [Existing Apache-2.0 code license, third-party notices and project-name boundaries](LICENSING.md).
- **Contributions and sponsorship:** [How to submit a review, work plan or funding proposal](contribute.html).
- **EVM toolchain security follow-up:** [Hardhat/EDR validation, clean dependency audit and CI coverage](docs/CP-0467_QRUN_EVM_TOOLCHAIN_DEPENDENCY_HARDENING_2026-10-29.md).
- **Technical readiness and sponsorship milestones:** [M0–M6 deliverables, evidence gates, proposal format and zero-budget fallback](docs/QRUN_TECHNICAL_READINESS_AND_SPONSORSHIP_PLAN_V1_2026-10-29.md).
- **Source and contribution issues:** https://github.com/hamidnikkhah660-arch/ai-native-l1
- **Curated public source baseline:** [main branch](https://github.com/hamidnikkhah660-arch/ai-native-l1/tree/main). Experimental branches are development snapshots; branch recency does not establish review, release status or production readiness. Do not treat a work branch as the current supported release.
- **Technical review and test evidence:** [CP-0343 report](docs/CP_0343_TECHNICAL_REVIEW_AND_TEST_RESULTS.md)
- **Latest full curated source validation:** [CP-0347](docs/CP_0347_PUBLIC_CURATED_CHECKOUT_VALIDATION_2026-10-21.md) - **Latest founder/market-readiness docs:** [CP-0348](docs/CP_0348_FOUNDER_CREDENTIAL_MARKET_READINESS_2026-10-21.md)
- **Current public release and source-evidence manifest:** [v1.8 manifest](docs/PUBLIC_RELEASE_MANIFEST_V18_2026-10-22.md)
- **Gate 2 bounded checkpoint/replay reachability finding:** [CP-0379](docs/CP_0379_GATE2_PFM4_BOUNDED_CHECKPOINT_DESIGN_2026-10-22.md) — durable logical height, retained archive, retarget history, halving, and trust requirements; no production cap changes.
- **Gate 2 checkpoint schema and trust-boundary proposal:** [CP-0380](docs/CP_0380_GATE2_CHECKPOINT_SCHEMA_THREAT_MODEL_2026-10-22.md) - proposed PCP4/PFM5 record layout, logical-height retarget-history requirements, rollback/freshness assumptions and adversarial acceptance criteria; design only, no runtime implementation.
- **Gate 2 bounded target-history snapshot candidate (CP-0381):** [Snapshot/restore tests and limits](docs/CP_0381_BOUNDED_TARGET_HISTORY_SNAPSHOT_2026-10-22.md) - in-memory support only; no PCP4 codec, durable checkpoint persistence, integrated canonical fork-choice/reorg, or independent trust proof.
- **Gate 2 checked chainwork overflow candidate (CP-0382):** [Fail-closed 256-bit accumulation and atomicity tests](docs/CP_0382_GATE2_CHAINWORK_OVERFLOW_FAIL_CLOSED_2026-10-22.md) - overflow now returns an explicit error before candidate state mutation; Gate 2 remains open pending integrated checkpoint/reorg and independent validation.
- **Gate 2 canonical PCP4 record codec candidate (CP-0384):** [Byte format, independent golden vector and trust limits](docs/CP_0384_PCP4_CANONICAL_RECORD_CODEC_CANDIDATE_2026-10-22.md) - a standalone codec with context binding only; no PFM5 persistence, checkpoint authorization, anti-rollback service or node/reorg integration.
- **PFM5 checkpoint manifest codec candidate (CP-0386):** [Canonical manifest format, PCP4 metadata binding and independent vector](docs/CP_0386_PFM5_CHECKPOINT_MANIFEST_CODEC_CANDIDATE_2026-10-22.md) - a standalone serialization/binding codec; no durable checkpoint publication, authenticated ancestry or anti-rollback integration.
- **PFM5 full-archive replay-binding candidate (CP-0388):** [Genesis checkpoint and replay binding](docs/CP_0388_PFM5_FULL_ARCHIVE_REPLAY_BINDING_CANDIDATE_2026-10-23.md) ? recomputes every PMT4 envelope digest and checks the branch set and selected canonical tip against a replayed archive; rejects pruned non-Genesis checkpoints. Not wired into durable-store commit/startup or external anti-rollback.
- **PFM5 externally anchored checkpoint-restore candidate (CP-0389):** [Restore checks and trust limitations](docs/CP_0389_PFM5_CHECKPOINT_BASELINE_RESTORE_CANDIDATE_2026-10-23.md) ? restores only after an exact external manifest commitment and monotonic floors match; rejects manifests that still need post-checkpoint archive replay. Not yet wired into the live PFM4 store/runtime.
- **Publication checkpoint:** [CP-0344](docs/CP_0344_PUBLIC_DOCUMENTATION_REFRESH_2026-10-20.md)
- **Current curated source baseline:** [v0.1.1-source](https://github.com/hamidnikkhah660-arch/ai-native-l1/releases/tag/v0.1.1-source)
- **Founder profile and collaboration contact:** [Founder / AI research profile](docs/FOUNDER_PROFILE_AND_COLLABORATION.md) - email: [hamidnikkhah660@gmail.com](mailto:hamidnikkhah660@gmail.com?subject=QuantumZXB%20collaboration)
- **Fixed-scope paid engineering offer (G1):** [Rust/protocol reproducibility and AI/ML sprint, deliverables, acceptance criteria, and payment terms](docs/ENGINEERING_SERVICE_OFFER_V01.md)
- **Public launch compliance / G0 readiness (not legal advice):** [MiCAR, donation status, payout and owner-side verification checklist](docs/CP_0372_G0_PUBLIC_LAUNCH_COMPLIANCE_CHECKLIST_2026-10-22.md)
- **Mainnet architecture boundary (Gate 2 / Gate 8):** [PMT4/PFM4 runtime, loopback-only smoke limits and production prerequisites](docs/CP_0373_GATE2_PFM4_RUNTIME_PRODUCTION_BOUNDARY_2026-10-22.md)
- **PMT4/PFM4 invalid-proof-of-work regression:** [Atomic rejection without changing manifest, branch archive, or canonical tip](docs/CP_0374_GATE2_PFM4_INVALID_POW_ATOMICITY_2026-10-22.md)
- **PMT4/PFM4 invalid miner-reward regression:** [Valid-PoW block with a wrong subsidy is rejected without durable state mutation](docs/CP_0375_GATE2_PFM4_INVALID_REWARD_ATOMICITY_2026-10-22.md)
- **PMT4/PFM4 expected-target binding regression:** [PoW meeting a peer-forged easier target is rejected without durable mutation](docs/CP_0376_GATE2_PFM4_EXPECTED_TARGET_ATOMICITY_2026-10-22.md)
- **PMT4/PFM4 archive-replay target regression:** [Recovery rejects a block that only meets a peer-forged easier target](docs/CP_0377_GATE2_PFM4_ARCHIVE_REPLAY_TARGET_BINDING_2026-10-22.md)
- **Branch-derived retarget observation (Gate 2):** [Timestamp-window derivation, override rejection, and atomic replay validation](docs/CP_0378_GATE2_BRANCH_DERIVED_RETARGET_2026-10-22.md)
- **Liquidity, market-data and public launch readiness:** [Platform prerequisites, cash-flow options and launch blockers](docs/LIQUIDITY_MARKET_DATA_AND_PUBLIC_LAUNCH_READINESS_V01.md)
- **Owner's zero-budget launch and liquidity directive:** [Persistent launch gate and fresh-session handoff](docs/OWNER_DIRECTIVE_ZERO_BUDGET_LAUNCH_AND_LIQUIDITY_GATE_V01_2026-10-21.md) - [live execution issue #12](https://github.com/hamidnikkhah660-arch/ai-native-l1/issues/12)
- **Sponsorship and contributor discussion:** [Public issue #1](https://github.com/hamidnikkhah660-arch/ai-native-l1/issues/1)
- **Previous public documentation release:** [v0.2.0-docs](https://github.com/hamidnikkhah660-arch/ai-native-l1/releases/tag/v0.2.0-docs)

## Support QuantumZXB's open-source development

QuantumZXB has a project page on Giveth; check the [official campaign page](https://giveth.io/project/quantumzxb) directly for its current status and any available donation options. Wallet control, actual receipts, payout access, gas or third-party costs, and tax treatment are not certified by this repository. Donations, if available, are voluntary support for public-benefit open-source engineering, reproducible testing, technical documentation, developer tools, and independent technical review when resources are available.

**[Support QuantumZXB on Giveth](https://giveth.io/project/quantumzxb)**

Transparency note: the native QZXB mainnet and a liquid native-coin market have not launched. Donations are not a purchase of QZXB tokens or an investment; no token rewards, profits, financial returns, or guaranteed outcomes are promised. As of the initial campaign check on 2026-10-21, Giveth showed the direct project page as active with donations enabled, public directory review still pending, and GIVbacks status not eligible. These platform statuses may change; consult the live campaign page for current status. No donations are claimed here.

## Engineering highlights

### Native Layer-1

The Rust working tree includes research and candidate components for proof-of-work and difficulty adjustment, deterministic transaction/state validation, chain selection and reorganisation, state-root commitments, snapshot validation, durable storage and archive recovery. The next release milestone integrates one frozen monetary/Genesis profile through the canonical producer, validator/importer, fork-choice, persistence, replay and state-root paths.

### Post-quantum and hybrid-signature research

The project has a real Libcrux ML-DSA-65 verification adapter, selected hash-pinned external verification vectors, differential-testing artefacts and V4 hybrid identity/transaction candidates that combine Ed25519 with ML-DSA-65. The selected external fixture includes 53 cases (48 expected-valid and 5 expected-invalid). The selected hybrid profile still needs full production-path integration and independent deployment/security qualification before any end-to-end post-quantum claim.

### Smart contracts and EVM compatibility

An isolated EVM lab pins revm and explores call/create, storage, gas, rollback and cross-client execution behaviour. The separate QX ERC-20 candidate is deployed on Ethereum Sepolia and has a testnet-only wallet/deployment console. **QX is a distinct Sepolia test asset, not the proposed native QZXB coin.** The revm lab is not yet the canonical VM dependency of the native node; native EVM account/code/storage state, receipts, gas rules and RPC integration are defined in the roadmap.

### Infrastructure and resource safety

The codebase covers bounded wire parsing and ingress/worker queues, authenticated peer-session research, state-commitment candidates, fork/reorg history replay, archive paging, snapshot/store recovery models and process-crash tests. The next qualification stage adds an independently administered monotonic trust provider and tests across independently operated hosts and storage-failure conditions.

## Current native QZXB economic policy — CP-0651-A (2026-11-28)

The sole owner-confirmed economic policy is **CP-0651-A**, under the CP-0651 parent ceiling: **7,000,000,000 QZXB gross accounting ceiling**, consisting of the 1B owner Genesis allocation and six 1B accounting labels. Block subsidy is zero; producers receive canonical transaction fees only. No alternative supply, mining-emission or allocation model is presented as current.

| Allocation | Accounting ceiling | Release basis |
|---|---:|---|
| Owner Genesis allocation | 1,000,000,000 QZXB | 100M may be transferable only at authorized Mainnet launch; remaining 900M follows the 24-month linear owner lock-floor schedule, after implementation and authorization |
| Community and public distribution | 1,000,000,000 QZXB | Published eligibility, snapshot/claim window, anti-Sybil controls, award caps and separate reporting |
| Exchange, market and liquidity integration | 1,000,000,000 QZXB | Verified counterparty, written technical deliverables, accepted milestones; never a listing purchase or guaranteed liquidity |
| Marketing and growth | 1,000,000,000 QZXB | Defined campaigns, measurable deliverables, disclosure of paid promotion and staged acceptance |
| Developers, security and infrastructure | 1,000,000,000 QZXB | Written work packages, reviewable code/tests/audits/infrastructure, acceptance and milestone-based awards |
| Financial and strategic supporters | 1,000,000,000 QZXB | Verified support actually received or enforceable milestone, documented valuation, recipient and compliance checks |
| Separate protocol burn reserve | 1,000,000,000 QZXB | Only issued tokens can be burned through an authorized irreversible canonical path; cancelling an unissued ceiling is not a burn |
| **Total** | **7,000,000,000 QZXB** | **No category may borrow from another or increase the gross ceiling** |

The five operational purpose categories are community distribution, exchange/market integration, marketing/growth, developers/security/infrastructure, and financial/strategic supporters. The owner Genesis allocation and the separate burn reserve are not among those five categories.

An accounting ceiling is not an issued token, wallet balance, spendable balance, award, funded treasury, liquidity or mint authority. Every release requires a versioned policy fingerprint, category and remaining-cap check, exact amount and destination, agreement/milestone evidence, authorized signatures, monotonic replay protection, applicable legal/tax/AML review and canonical transaction confirmation. The issuance-versus-pre-issued-treasury transfer model remains a technical decision and neither release path is active until specified, authorized, implemented and tested.

The owner's 100M/900M schedule is distinct from the 1B exchange/market allocation. A local test fixture is not a live Mainnet balance or proof of transferability. No QZXB Mainnet, public circulating balance, market price, exchange listing or liquidity pool is claimed.

- **Complete English mechanics:** [CP-0651-A allocation and release dossier v1.1](docs/CP-0651A_QZXB_ALLOCATION_AND_RELEASE_POLICY_V1_2026-11-27.md).
- **Public economic overview:** [economics.html](economics.html).

This policy is not an activated value-bearing Mainnet Genesis. The separate Q6GA v2 authorization remains zero-value Public Testnet only; release gates and independent verification remain mandatory.

## Historical experimental branch test inventory and recorded validation (2026-10-29)

This is a historical test-inventory snapshot dated 2026-10-29 for an experimental source branch, not a statement about the current active branch or a production release.

- The historical inventory command enumerated 1,187 test cases across 74 Cargo test targets, including 931 in src/lib.rs. This is a dated listing from that snapshot; the command lists tests rather than executing them, and the count is not a current project-wide metric.
- The dated [CP-0465 release-gate report](docs/CP-0465_QRUN_MAINNET_PUBLIC_TRADING_NO_GO_2026-10-29.md) records a full local cargo test --all-targets --locked run with exit code 0, plus focused QRun node and wallet tests. These are local regression results, not an independent security review, third-party build attestation or multi-host production qualification.
- Follow-up EVM validation on 2026-10-29: clean npm ci, npm run compile, all three npm test suites and npm audit passed (zero reported vulnerabilities) using Hardhat 3.21.1 and patched Zod/Undici resolutions. These tests use only an ephemeral loopback EVM; QX on Sepolia remains a separate test asset, not native QZXB. See [CP-0467](docs/CP-0467_QRUN_EVM_TOOLCHAIN_DEPENDENCY_HARDENING_2026-10-29.md).

## Latest curated public checkout validation (2026-10-21)

The public curated tree at source commit c3a5474aea60d3925f45ccc5f964f1229e4565e8 was independently rebuilt and tested on Windows with Rust/Cargo 1.82.0: cargo fmt --all -- --check, cargo check --all-targets --locked --offline, and cargo test --all-targets --locked --offline all exited 0. The public checkout library suite passed 735/735 tests, and the remaining targets completed with no failures. This is separate from the larger maintainer checkout earlier 736/736 count; see [CP-0347](docs/CP_0347_PUBLIC_CURATED_CHECKOUT_VALIDATION_2026-10-21.md). Existing unused/dead-code warnings remain. These checks are regression evidence, not a security audit or throughput benchmark.

## Roadmap

1. Freeze and integrate the canonical native Genesis, monetary profile and end-to-end supply invariants.
2. Integrate the selected hybrid identity/signature profile and an independent anti-rollback trust domain.
3. Integrate EVM gas/fork/account/state/receipt semantics and RPC in the canonical native node.
4. Operate a zero-value devnet with independent nodes, native wallet, RPC and explorer.
5. Complete reproducible-release qualification and independent protocol/cryptography review.
6. Grow through sponsor-funded engineering, developer tooling, integration services and later verifiable AI/compute applications.
7. Make the production and market-launch decision against measured evidence and the intended product scope.

## Founder background and direct proposals

The founder profile summarises the founder's completed **M.Sc. in Computer Engineering – Artificial Intelligence** and **B.Sc. in Computer Software Technology Engineering**, alongside independent research in AI, quantum-machine-learning, fuzzy/evolutionary optimisation, and post-quantum blockchain systems. Doctoral studies were not completed. Sponsors, Rust/protocol engineers, cryptography reviewers, EVM developers, AI/LLM researchers, academic groups, grant programmes, infrastructure providers, exchanges and market-data platforms can send a concrete proposal to [hamidnikkhah660@gmail.com](mailto:hamidnikkhah660@gmail.com?subject=QuantumZXB%20collaboration). Exchange or data-platform contact is for technical diligence/readiness discussion only; no listing or market is represented as live. See the [liquidity and public-launch readiness plan](docs/LIQUIDITY_MARKET_DATA_AND_PUBLIC_LAUNCH_READINESS_V01.md).

## Historical mining/emission candidate (superseded for the current Genesis direction)


The active CP-0651 candidate policy has a 7,000,000,000 QZXB gross accounting ceiling with a 1,000,000,000 QZXB owner Genesis allocation and six non-circulating 1B accounting labels. The six labels do not authorize minting or represent issued balances. Block subsidy is zero and producer compensation is canonical transaction fees only. Canonical Genesis, issuance invariants, public peer operation, independent review and release authorization remain gates; no live supply, production mining payout or native TPS benchmark is claimed. See the [active candidate economics](economics.html), [current public release status](status.html) and [CP-0465 Mainnet release decision](docs/CP-0465_QRUN_MAINNET_PUBLIC_TRADING_NO_GO_2026-10-29.md).

The source tree is a curated public selection. Review specific files, reproduce commands in the relevant package, and use the [current public release manifest](docs/PUBLIC_RELEASE_MANIFEST_V18_2026-10-22.md) to identify the versioned public baseline. The public white paper and roadmap describe the engineering plan; they do not assert that future integrations are already operating on native Mainnet.
