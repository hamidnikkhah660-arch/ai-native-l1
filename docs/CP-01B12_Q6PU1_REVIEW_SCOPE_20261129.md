# CP-01B12 Q6PU1 source review scope

Date: 2026-11-29
Status: REVIEW-ONLY SOURCE PUBLICATION — NOT IMPLEMENTATION APPROVAL

## Purpose
Publish the locally developed Q6PU1 candidate source modules for independent source review while preserving the other pre-existing local changes outside this commit.

## Included source
- `qrun_v06_mainnet_peer_update_candidate.rs` — owner-authorized Mainnet peer-set transition receipt candidate (Q6PU1).
- `qrun_v06_mainnet_peer_update_journal_candidate.rs` — local durable transition journal candidate (Q6PU1).
- `qrun_v06_peer_endpoint_candidate.rs` — Mainnet DNS endpoint and issuer-signed peer identity lifecycle candidate.
- `qrun_v06_peer_set_snapshot_candidate.rs` — in-process immutable peer-set snapshot and CAS publication candidate.
- `qrun_v06_peer_session_revocation_candidate.rs` — in-process active-session revocation primitive used by the Q6PU1 journal adapter.
- Narrow Q6PU1 support changes in `identity_generation_store.rs` for preflight and Q6GA-authorized lifecycle transitions.
- Narrow Q6GA accessor additions in `qrun_v06_genesis_approval_candidate.rs` required by the Q6PU1 receipt verifier.
- Five module declarations in `lib.rs` for the above candidate modules.

## Explicit exclusions
- No changes to the node runtime launcher, listener worker, DNS/Supervisor consumer wiring, deployment configuration, AWS, IAM, KMS, or cloud resources.
- No Q6PU1 off-host monotonic Authority, durable active PeerSet bundle store, independent anti-rollback witness, or multi-host CAS is provided by this source publication.
- The snapshot store remains in-process memory. The journal's local checksum is not an off-host rollback defense.
- No changes to CP-0651-A economics, QFP6 unrelated services, wallet, TXN4, UI, or Railway deployment files are included in this Q6PU1 commit.
- No project tests or build commands were run for this publication. Embedded unit-test code is source only and is not evidence of passing tests.

## Review status and known limitations
This is the exact candidate source for review, not a claim that CP-01B12 is implementation-ready. The prior EV116/EV117/EV118 findings remain applicable: durable active PeerSet artifacts, Q6PU1-specific off-host anti-rollback Authority, runtime launcher wiring, restart reconstruction, independent infrastructure qualification, and cross-host rollback/race tests remain open. Issue #216 remains review-only / blocked before implementation.

## Branch ancestry warning
The local integration branch is not based on the current `main` tip: at publication preparation it was 142 commits ahead and 28 commits behind `origin/main`, with merge base `0ae588fff81cc6794466d3d5c9542df41b214bd3`. This branch is published for source inspection only. It is not a merge-ready PR and must not be merged without first reconstructing/reconciling branch history and reviewing the complete diff against current `main`.