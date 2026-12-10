# Foundation boundary

I distinguish eligibility simulation from authorization enforcement. The pure
Rust model binds tenant, principal, key, provider, generation and operation;
requires explicit grant, active key, exact provider assurance, supported
operation, unrevoked grant, half-open validity interval and presence when
required. Private-key export is denied even when a fixture advertises it.
No implicit assurance ordering or provider substitution. No real time,
identity, presence or device evidence exists. Repeated evaluation is possible;
this is not a single-use ledger or replay defense. Future authenticated
broker, independent grant consumption, durable state and qualified crypto
must be reviewed separately.

Vault Secure Environment draft PR 16 (2882c1204f27242da0aaeac7e98926660e05e23d)
README and gc_env_provider.py inspected. It owns confined workload delivery,
approval, single-use grants, receipts, destination checks and recovery.
The provider only accepts public synthetic tokens; no real Vault adapter
qualified. Keyring owns low-level handle metadata, hardware provider policy
and eventual cryptographic operations. No AGPL source copied or linked;
future integration is a scoped protocol after license and trust-boundary
review. Vault main is not evidence of production delivery.

Upstream discovery: TPM2-TSS d6aec0307642ad2ca6b28acb7e03515a96b6858d,
ESAPI header blob 384f6c0facee11237bfb6f2637a4dcee4a56c2f7, BSD-2-Clause
metadata; KeePassXC develop 2bc4c186808a877226d3ec5bc1ed247d0dccc70e,
src/fdosecrets tree; TPM2-PKCS11 and KeePassXC GitHub license metadata
NOASSERTION, exact license review pending. No third-party code imported.
Reference discovery is not complete vulnerability or conformance review.

## Local reservation fixture

The Unix fixture requires exact provider observation, active readiness and operation support before consuming a globally unique synthetic grant ID. A private pre-existing directory uses exclusive marker creation, file and directory synchronization; partial markers are spent, no refund/reset path. No actual operation follows reservation. Reopen and concurrent contention are tested; this does not establish power-loss, hostile same-UID, path-ancestor substitution, snapshot rollback, trusted issuer, cross-process identity, or real provider qualification. A missing or replaced ledger fails closed for the existing handle; a newly opened directory is not independent enrollment proof. No automatic directory creation, no CLI path or real secrets. Vault retains workload-delivery ledger ownership; this is a separate lower-level experimental operation reservation, not a competing production grant authority.

## Issued catalog and retained enrollment pin

The public fixture reservation entry point now resolves IDs in a bounded, immutable
issuer snapshot rather than accepting caller-selected grant bodies. Unknown IDs,
duplicate IDs, zero IDs and invalid scopes are denied. IDs must not be reassigned
across snapshots by the trusted fixture issuer; snapshot authentication and
persistent issuer state are not implemented. Reopen requires the previously
retained device/inode pin; no automatic enrollment or replacement acceptance.
Pins are not cryptographic identity or rollback protection; inode reuse,
same-UID/ancestor attacks, persistent trust and power-loss remain unqualified.
The raw reservation helper is private. No real operation or secret is accepted.

## Linux pinned-directory reservation

The filesystem fixture is now Linux-only. The ledger holds an open directory FD, validates its identity against the retained pin, named path and trusted procfs FD link, creates markers through that pinned FD path and synchronizes the held FD. Deterministic rename-after-preflight tests (ledger and parent) show no write to a replacement directory; original markers are spent and changed names deny success. Mode changes after preflight deny success without refund. This is not proof against hostile same-UID processes, arbitrary mount/procfs tampering, symlink/ancestor policy violations during initial enrollment, snapshot rollback or power loss. Independent trusted enrollment and a qualified broker remain prerequisites. No secrets or real operations.

## Test-only authenticated envelope qualification

The test module uses ring 0.17.14 AES-256-GCM, a bounded 1–4096-byte public synthetic payload, strict version/length header and authenticated tenant/principal/key/provider/generation/record/revision context. Fresh fixture keys and OS-generated 96-bit nonces; single-use writer instance, not a persistent nonce allocation scheme. No production library or CLI crypto entry point. Known-answer, tamper, wrong key, context, truncation and bounds regressions. Dependency is dev-only; no actual encrypted database, key custody, zeroization or rollback guarantee. Linux x86_64 crate archives matched Cargo.lock checksums; ring SHA256 a4689e6c2294d81e88dc6261c768b63bc4fcdb852be6d1352498b114f61383b7 matches crates.io index. Reviewed https://rustsec.org/advisories/RUSTSEC-2025-0009.html (fixed >=0.17.12), https://github.com/briansmith/ring/blob/main/RELEASES.md (0.17.14 AES-GCM correction). Manifest licenses inspected, build entry points screened, not a complete transitive advisory/source audit. No redistribution of dependency code by this change. Production admission remains blocked.

## Persistent encrypted fixture and verified restore

Linux x86_64 test-only record persistence uses a retained directory FD and externally retained expected context plus exact ciphertext SHA-256 pin. Validate encrypted bytes before staging, synchronize the stage, publish with same-directory create-only hard link, synchronize directory, remove staging link, synchronize again and authenticate readback. Bounded no-follow nonblocking reads require a regular private single-link file, stable metadata and matching pin. Backup copies original ciphertext; restore never overwrites or reencrypts. Failed or interrupted staging leaves evidence, never auto-recovers or refunds. No actual crash/power-loss test, independent persistent pin authority, hostile same-UID/mount protection or multi-record transaction. Scope/revision metadata appears in filenames; public synthetic fixtures only. No runtime crypto, storage or credential API.

## Signed collection recovery fixture

Test-only Ed25519 canonical manifest binds tenant, collection, epoch, ordered unique record IDs, complete scope/revision and exact SHA-256 ciphertext pins. Inventory bounded to 1–32 records; each envelope bounded by existing format. A separately retained checkpoint pins signer public key, exact manifest hash, collection and epoch. Reject old signed snapshots, same-epoch equivocation, wrong signer, malformed inventory, missing/extra/swapped or corrupt records. Validate whole ordered bundle before any write; restore only into an empty enrolled directory, then verify exact inventory and authenticated readback. No all-or-nothing filesystem transaction: failures after publication may leave partial evidence; no automatic resume or cleanup. Checkpoint is an in-memory trusted fixture, not a durable independently managed authority. If checkpoint and data are rolled back together no protection is established. No new dependency, actual credentials, real issuer or runtime crypto.

## Strict manifest wire and explicit recovery acceptance

The private test-only decoder validates domain, fixed-width big-endian fields, bounded count and exact length before allocation, then canonical scope/order/revision constraints and byte-for-byte re-encoding. Signature and separately retained checkpoint are verified before restoration. Acceptance reopens the pinned destination, checks bounded exact inventory before and after authenticated reads, rejects partial or extraneous records (including unresolved stage files), and returns a transient receipt tied to manifest hash, epoch, directory identity and record count. A receipt is not a reusable authorization token, durable commit marker or atomic filesystem transaction; later acceptance requires fresh validation. Actual hostile concurrent writer, persistent independent checkpoint and crash/power-loss qualification remain outstanding. No runtime input interface, real data or new dependencies.

## Independent checkpoint witness fixture

A separate synthetic Ed25519 witness signs an exact domain-separated transition binding retained previous head, tenant, collection, next consecutive epoch, manifest digest and unchanged manifest signer. No signer rotation is implicit. Fresh full recovery acceptance required before creating a distinct pinned witness-directory slot. Exclusive creation, file/directory sync, bounded authenticated readback and separately retained expected head; partial slots preserved and cannot be retried or silently repaired. External anchor/key custody, full chain discovery, multi-writer exclusion across rollback domains, malicious same-UID access, joint rollback and actual power-loss resistance remain unqualified. No production witness, key or storage interface.

## Bounded checkpoint-chain fixture

Dedicated one-collection witness directory; separately retained exact genesis and tip. Verify zero to 64 consecutive signed transition slots, bounded regular-file reads, previous hash linkage, fixed signer and scope, and exact canonical slot inventory before and after. Reject absent, partial, extra, stale and conflicting history. Chain-checked advancement verifies retained prior before exclusive slot creation and validates full new chain after readback. A local concurrent test qualifies one winner for eight contenders for the same slot, not distributed exclusion or power-loss. No automatic tip inference, compaction, signer rotation, real authority or joint rollback guarantee.

## Explicit manifest signer lifecycle fixture

A planned rotation closes a verified witness chain segment and establishes a new genesis from a domain-separated certificate signed by the old manifest signer, new manifest signer and independent witness. The exact prior tip, scope, epoch, manifest digests, signer identities and bounded retired history are bound; fresh verified recovery under the new signer is required. Retired signers cannot return, and roles cannot collide. Witness-only emergency freeze denies further operations but cannot install a replacement. No implicit unfreeze or bypass. Returned state and certificate are in-memory synthetic artifacts: the caller must independently retain the latest state and retire the previous state, and provision a new empty witness segment. The prior state remains usable if retained/rolled back; no persistent rotation transaction, real revocation distribution, authority recovery or durable custody is claimed. Existing fixed-signer verification stays unchanged.

## Durable lifecycle journal fixture

Separate pinned journal directory, witness-signed bounded canonical state events bind sequence, previous event hash, exact resulting state and decision certificate digest. Only the checked rotation/freeze path produces journal events. Exclusive per-sequence write, file/directory sync and authenticated chain readback. Exact externally retained initial root, latest pin AND state required; never reconstruct authority from disk. Unexpected, missing, partial, conflicting and stale local history fails closed. The journal stores state bytes and certificate digest, not complete certificates or independently recoverable state; external owner must retain exact current state and certificates. Same-slot local competition is not distributed exclusion, snapshot isolation or physical power-loss qualification; joint rollback of journal and external pin/state remains possible. Test-only, no production secrets or interface.

## Full lifecycle certificate journal replay

The unreleased test-only journal format is now v2. It retains complete bounded authorization certificates with each canonical resulting state. Authenticated reconstruction starts from an independently retained exact initial state/root, witness key, and expected sequence/head. Every event signature, original rotation or freeze signature, certificate scope, retired history, epoch and resulting canonical state is verified; no latest-state copy is required. Historical recovery acceptance and prior segment validation are attested at commit by the witness, not re-executed during replay. Reject v1, malformed or partial records, state substitution, stale pins, unexpected inventory, wrong genesis, post-freeze decisions and missing authorization signatures even with a valid outer event signature. No live authority, real recovery, independent durable anchor custody or physical crash qualification.

## Independent lifecycle-head custody fixture

Distinct enrolled custodian Ed25519 key and pinned local directory retain bounded signed receipts for consecutive verified lifecycle journal heads. Each receipt binds exact initial root, previous receipt hash, preceding journal head and next journal head. Current-state acceptance verifies both exact expected custody receipt chain and full journal replay; lagging, missing, partial, stale or tampered custody is denied. Reject shared journal directory and manifest/witness/custodian key-role collision at acceptance. A journal may commit before custody; until explicit successful receipt publication the custody-aware path refuses current state. No automatic repair or promotion, no global lock across journal and custody, no physical independence or durable externally retained expected receipt established; joint rollback remains possible. Synthetic test-only local files and keys; no runtime security guarantee.

## Coordinated lifecycle intent fixture

An independently custodian-signed immutable intent binds the journal root, preceding custody receipt/head and exact predicted next signed journal event hash before any journal/custody publication. A distinct pinned intent directory is required. Current-state acceptance checks exact intent inventory, full journal and custody replay, and all matching intent/receipt signatures. Unresolved intent, missing intent, tampering or bypass through earlier private helpers denies coordinated acceptance. Freeze wins over rotation within the same submitted batch; invalid freeze does not fall back to rotation. No preemption of an admitted transaction, distributed locking, automatic repair, atomic cross-directory commit, physical independence or power-loss guarantee. Only synthetic test paths; earlier private helpers remain deliberately available for negative tests.

## GoreeCloud Trust operation ticket

See [proposed ticket contract](TRUST-OPERATION-TICKET.md). Test-only signed metadata handoff, exact independently retained issuer/epoch/ticket/context pin and existing Keyring one-use reservation. Vault remains the workload delivery owner; no live integration or raw secrets.
