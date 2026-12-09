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
