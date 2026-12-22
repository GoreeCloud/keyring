# Integrations

| Document control | Value |
| --- | --- |
| Internal document revision | rev.3 |
| Last edited | 2026-12-22T19:33:47+00:00 |
| External document version | Not assigned |

No integration is live. No secrets, addresses or accounts belong in this file.

## GoreeCloud platforms

| Platform | Planned boundary | State |
| --- | --- | --- |
| GoreeCloud UI | Shared components and accessibility for every screen | Not started; there is no screen |
| GoreeCloud Mesh | Narrow API and MCP access; never blanket access to secrets | Not started |
| GoreeCloud Identity | Administrator accounts; local permission stays separate | Not started |
| Open Sync | Optional sync of encrypted, portable items; never hardware-bound keys | Not started |
| Wardveil | Security events without secrets; controlled suspension | Not started |
| GoreeShield | Consent and disclosure controls | Not started |

All six must be assessed, with evidence, before Stable or Anchor.

## GoreeCloud Vault

Vault owns passwords, passkeys and personal records. Keyring owns system keys, hardware operations and the trusted counter.

| Contract | State |
| --- | --- |
| [Generation counter](GENERATION-COUNTER.md), version 2 | Both repositories run the same case file. A local check joined Vault to the counter in a simulated TPM. Nothing connects them in real use. |
| [Operation tickets](TRUST-OPERATION-TICKET.md) | Draft, tested with public synthetic examples only |

Vault is GPL-3.0 and Keyring is Apache-2.0. No source is copied between them.

## Third-party libraries

| Library | Used for | Limits |
| --- | --- | --- |
| `ring` 0.17 | Hashes, signatures and encryption in tests and in the TPM qualification | Not used by the `gc-keyring` program |
| `tss-esapi` 7.7 with the system's TPM 2 libraries | The TPM qualification | Separate package; not a dependency of Keyring |
| `rustix` 1.1 | Asking the kernel who is calling, in the counter services | Separate package; not a dependency of Keyring |
| `swtpm`, `tpm2-tools` | Simulated TPM for tests | Test tools only |

Planned: Secret Service over D-Bus, PKCS#11, and browser access that checks the site's address.

## Your own installation

Anyone who builds or runs Keyring uses their own machines, accounts and keys. The source contains no GoreeCloud server address, and access to it grants no access to GoreeCloud's services.
