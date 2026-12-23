# Changelogs

| Document control | Value |
| --- | --- |
| Internal document revision | rev.8 |
| Last edited | 2026-12-23T07:28:13+00:00 |
| External document version | Not assigned |

There is no release, package or deployment. Everything below uses synthetic data or a simulated TPM.

## 2026-12-23

- Added one short trial for a real TPM, in a package of its own. It went well once, across a real restart. The service and its installer still refuse real TPMs.

## 2026-12-22

- Added recovery from a lost counter: instructions, and a deliberate way to clear a TPM whose counter files are gone.
- Added a test installer for the counter service, with its own user and a sandbox. It is tried on throwaway machines and refuses a real TPM.
- Joined the counter service with the TPM counter, in a simulated TPM. It recovers from a failing TPM without a restart. Found that a real TPM must only be used through its resource manager.
- Added a test-only local service for the counter. It tells users apart with the kernel's help, takes requests in strict order and limits how fast changes can be made.
- Decided that a hosted server only stores sealed chamber files and never opens them, so it needs no counter.
- Added the six standard project records in `docs/`.
- Merged the TPM counter qualification ([PR #3](https://github.com/GoreeCloud/keyring/pull/3)): a counter whose state is fixed by one value in a simulated TPM, with a tally of TPM writes, an early warning and a write limit. An interrupted set-up can be repeated.
- Merged the generation counter model for Vault ([PR #2](https://github.com/GoreeCloud/keyring/pull/2)). Contract version 2 changes the counter once per save.
- Merged the policy foundation ([PR #1](https://github.com/GoreeCloud/keyring/pull/1)): the first source on `main`.

## 2026-12-09

- Created the public repository under Apache-2.0.
