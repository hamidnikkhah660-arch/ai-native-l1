# QZXB Allocation and Release Mechanics
Dossier version: 1.1 — owner-confirmed allocation mechanics, 2026-11-28

## 1. Economic baseline

This dossier uses CP-0651 together with the CP-0651-A allocation/release policy:

| Category | Accounting ceiling |
|---|---:|
| Owner Genesis allocation | 1,000,000,000 QZXB |
| Community and public distribution | 1,000,000,000 QZXB |
| Exchange, market and liquidity integration | 1,000,000,000 QZXB |
| Marketing and growth | 1,000,000,000 QZXB |
| Developers, security and infrastructure | 1,000,000,000 QZXB |
| Financial and strategic supporters | 1,000,000,000 QZXB |
| Separate protocol burn reserve | 1,000,000,000 QZXB |
| **Gross accounting ceiling** | **7,000,000,000 QZXB** |

This dossier defines the sole owner-confirmed CP-0651-A allocation policy: 1B owner Genesis plus six 1B accounting labels. Block subsidy is zero; producers receive canonical transaction fees only.

An accounting ceiling is not an issued token, wallet balance, spendable balance, funded treasury account or automatic mint authority. Until a canonical release operation and valid Mainnet authorization exist, the six non-owner labels remain non-circulating and non-spendable.

## 2. Mandatory release record

Every release must have a versioned, independently verifiable authorization record containing at least:

1. unique ID, policy version and economic-policy fingerprint;
2. allocation category, original ceiling, consumed amount and remaining ceiling;
3. exact amount in base atoms and destination account;
4. agreement, program, campaign or milestone ID;
5. release purpose and digest of supporting evidence;
6. authorized signer identities and threshold;
7. monotonic nonce/sequence, expiry and predecessor-state binding for replay/fork protection;
8. vesting, lock, refund or cancellation terms, if applicable;
9. activity-specific legal, tax, sanctions and AML/KYC checks;
10. issuance/transfer status and, after execution, transaction ID, block height and canonical confirmation.

Every node must validate the same authorization deterministically. A value supplied by an API caller or local file is not sufficient. Caps must be enforced during block production, validation, import, replay, fork choice, snapshot and recovery. Duplicate IDs, invalid signatures, wrong category/destination, zero or excessive amounts, overflow, replay and snapshot tampering must fail closed.

**Unresolved technical decision:** for each category, the protocol must explicitly choose whether tokens are transferred from an already-issued treasury balance or issued in stages from an unissued ceiling. These are materially different supply/security models. Neither is active until specified, separately authorized, consensus-implemented and tested.

## 3. Category-specific rules

### 3.1 Community and public distribution — 1B ceiling

- Publish eligibility, snapshot date, claim window and appeal process before each campaign.
- Reward verifiable participation and apply Sybil, multi-account, bot, collusion and concentration controls.
- Define per-person/account and campaign-wide caps.
- Report claimed, distributed, rejected, expired and unclaimed amounts separately.
- Disclose any lock or vesting before enrollment.
- An airdrop distributes tokens; it does not create dollars, buyers, USDT reserves or guaranteed liquidity, and potential sell pressure must be assessed.

### 3.2 Exchange, market and liquidity integration — 1B ceiling

- Verify the platform/counterparty and the authority of its representative.
- A written agreement must define the deliverable: network support, node, RPC, Explorer, Wallet, custody, API, deposits/withdrawals, monitoring or other technical service.
- Define acceptance criteria and milestones before work begins; release in tranches only after each milestone is delivered and accepted.
- Disclose token compensation and service costs in the agreement and any required public disclosures.
- This is not a guaranteed listing payment. Wash trading, fabricated volume, circular transfers and price manipulation are prohibited.
- QZXB inventory alone is not liquidity. A market/pool claim requires evidence of the real quote asset, reserve amount, venue, custody/settlement, depth, slippage and withdrawal path.

### 3.3 Marketing and growth — 1B ceiling

- Each campaign must define objective, audience, geography, budget, token amount, duration and deliverables.
- Deliverables may include content, education, events or genuine user acquisition; metrics and data sources must be defined in advance.
- Paid promotion and related-party relationships must be disclosed.
- Release later tranches only after prior outputs are accepted.
- Guaranteed-profit or price claims, fake users/volume and artificial trading incentives are prohibited.

### 3.4 Developers, security and infrastructure — 1B ceiling

- Each work package must define scope, acceptance criteria, due date, reward cap and recipient.
- Code, tests, audit reports, vulnerability remediation, tools or infrastructure must be delivered and reviewable.
- At least one designated technical reviewer must accept the deliverable; sensitive work requires a second independent review.
- Use milestone-based payments; incomplete or rejected work does not earn the full amount.
- Token compensation does not replace an auditor's independence.

### 3.5 Financial and strategic supporters — 1B ceiling

- The agreement must identify support type: cash, services, infrastructure, equipment or other resources.
- Actual receipt of funds or completion of an enforceable milestone must be evidenced; a promise is not received support.
- Non-cash support requires documented, reviewable valuation.
- Identify the recipient, destination account, related parties and conflicts of interest.
- Release in stages, proportionate to value and risk, subject to applicable legal/tax/compliance review.
- This category does not itself create equity, debt, profit, redemption rights or investment returns.

### 3.6 Separate protocol burn reserve — 1B ceiling

- The burn reserve is not an operating budget, collateral, liquidity, reward or marketing source.
- Only already-issued tokens can be burned; an unissued ceiling cannot be burned.
- A burn must execute through an authorized, irreversible canonical path, with amount, height, transaction ID and supply reduction independently verifiable.
- Cancelling an unissued ceiling is a cap reduction, not a burn.
- A burn is not a promise of price appreciation or a price floor.

## 4. Accounting states that must remain distinct

| State | Meaning |
|---|---|
| Allocated ceiling | Accounting cap assigned; not necessarily issued |
| Approved | Authorization for a specific release exists; not necessarily executed |
| Issued | Tokens entered the ledger under valid rules |
| Vested / earned | Contractual or milestone entitlement has accrued |
| Released / transferred | Canonical transfer to destination is recorded |
| Locked | Existing balance is not currently spendable under a valid rule |
| Spendable | Balance currently spendable at the canonical state |
| Circulating | Issued and unlocked balance counted as circulating under a disclosed definition |
| Burned | Issued tokens irreversibly destroyed canonically and verifiably |
| Cancelled ceiling | Unissued ceiling reduced/cancelled; not a burn |

No allocation may increase the 7B gross ceiling, borrow from another category, create hidden issuance or bypass consensus without separate authorization.

## 5. Implementation status

- CP-0651 supply candidate models the 7B ceiling, 1B owner Genesis, six 1B labels and zero subsidy.
- CP-0792 contains a test-only tranche-planning model for the market reserve. Its tests are not an on-chain release authorization or operation. CP-0792 explicitly states that the model is cfg(test)-only and not wired to consensus/ledger.
- CP-0812 locally tests the CP-0651-A owner-balance floor in candidate canonical execution; it does not create a signed production Genesis or authorize Mainnet.
- The reviewed evidence does not establish a canonical release path for the five operational allocations or the burn reserve. This document specifies policy controls; it does not claim that these tokens are currently distributable.

## 6. Owner allocation and the meaning of 100M

Under CP-0651-A, whose candidate enforcement is recorded in CP-0812, 100M of the owner's 1B allocation may be transferable at an authorized Mainnet launch; the remaining 900M is subject to a linear 24-month reduction of the locked floor. This 100M belongs to the owner's account and is **separate from the 1B exchange/market allocation**. A local test of this schedule does not mean the balance is currently issued or transferable.

A 100M release from the exchange/market ceiling requires its own authorization, destination, agreement and milestone evidence, canonical release path and confirmed transaction. Merely recording a 1B accounting ceiling does not enable a 100M transfer to an exchange.

## 7. Wallet and real-transfer status

CP-0813 records a candidate canonical account response for total, locked and spendable balances and a read-only Wallet client. In its constructed test Genesis:
- total = 1B QZXB;
- locked at Genesis = 900M;
- spendable = 100M.

These are outputs of a local test fixture, not a verified balance in the owner's personal wallet on Mainnet. The same checkpoint states:
- Wallet RPC is loopback-only and GET-only;
- the API reports proof_type=global_state_root_only and no account inclusion proof;
- Mainnet mode/authorization is not proven by the API response;
- end-to-end transfer through inclusion, receipt, confirmations and finality on two independent hosts has not been demonstrated;
- no signed production Genesis or actual release is created.

Accordingly, as of this dossier version, the owner's actual Mainnet balance and ability to send 100M to an exchange are **not proven and must not be claimed**. Proof requires an authorized signed value-bearing Genesis and Q6GA authorization, exact match between the owner's wallet address and Genesis account, canonical reads from an authorized node, secure public RPC, an inclusion proof or independent verification method, transaction signing, authenticated ingress, block inclusion, receipt, confirmations and finality on two independent nodes. The exchange must separately confirm QFP6 network and deposit/withdrawal support.

## 8. Policy change control

Any change to ceilings, policy fingerprint, Genesis, owner lock, issuance/transfer model or signer authority must be versioned, explicitly approved, consensus-tested and independently reviewed. A policy clarification or local test is not an activated production implementation or Mainnet authorization. CP-0651 and CP-0651-A remain the basis of this dossier until a formally approved superseding version exists.