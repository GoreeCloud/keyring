# GoreeCloud Trust — proposed operation-ticket contract v1

| Document control | Value |
| --- | --- |
| Internal document revision | rev.1 |
| External document version | 0.1 (draft) |
| Last edited | 2026-12-10T04:52:47+00:00 |
| Status | Synthetic qualification only |

Vault owns workload approval, policy, destination-bound delivery and its existing grant ledger. Keyring owns device key handles, provider assurance and low-level operation reservation. This proposed handoff is not the Vault Secure Environment wire format and does not modify Vault. Review reference: Vault draft PR #16, 2882c1204f27242da0aaeac7e98926660e05e23d (provider, policy and single-use grant modules); separate Vault PR #27, e93e3e05f9eeb6218d32a6eeaa05641c59dbc497, concerns synthetic database reservation, not this ticket.

Exact binary body: ASCII domain goreecloud/trust/keyring-operation-ticket/v1 plus one NUL; nine unsigned big-endian 64-bit integers (issuer epoch, globally non-reassigned grant ID, tenant, principal, key, provider, generation, valid-from, expires-at); three bytes (operation: 1 sign, 2 verify, 3 wrap, 4 unwrap; assurance: 1 software, 2 virtual, 3 platform, 4 dedicated; presence-required: 0 or 1); four 32-byte nonzero values (audience identifier, policy digest, exact request digest, destination digest). Append the 64-byte Ed25519 signature over the body. No extra bytes, unknown enum values, private-key export, secret contents, or implicit assurance ordering. Fixture lease is half-open and at most 300 time units (modeled seconds). Hash is SHA-256 of the complete signed wire. The consumer requires a separately retained exact ticket hash, issuer public key, current issuer epoch and expected context; observed context must match. The existing synthetic reservation ledger consumes the signed ID once, after policy and provider checks. No actual operation follows.

The checked-in public vector was created using the existing local Python cryptography 41.0.7 library, an ephemeral generated Ed25519 fixture key discarded after signing, and fixed synthetic values. Only public key and signed wire are retained. The Rust test verifies it using existing test-only ring. This is a cross-library format check, not a running Vault/Keyring integration, live approval, genuine peer authentication or TPM test. Fixture request identity, clock, presence, issuer pin, and provider observation remain externally supplied and unqualified. No actual issuance transport, revocation distribution, durable external pin, payload digest derivation, global ID registry, anti-rollback or exactly-once execution guarantee. Existing Vault grant consumption remains separate; no new production authority or copied Vault code. Never use real secrets or keys with the fixture.
