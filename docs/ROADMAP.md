# Roadmap

| Document control | Value |
| --- | --- |
| Internal document revision | rev.6 |
| Last edited | 2026-12-23T04:57:15+00:00 |
| External document version | Not assigned |

No dates are promised. A stage is done only when its gate is met with evidence.

| Stage | Work | Gate | State |
| --- | --- | --- | --- |
| 1 | Security boundary, rules, synthetic tests | Threat model reviewed; exact sources and licenses recorded | In progress |
| 2 | Local daemon, encrypted store, Secret Service, command line | Callers authenticated; refusals and offline use tested | Test service for the counter; tells users apart, works with a simulated TPM, and has a test installer |
| 3 | Self-hosted service and web interface | Isolated installation, scoped enrollment, TLS and backup tested | Not started |
| 4 | TPM, PKCS#11, attestation | Tests pass on a real and a simulated TPM; update recovery tested | Counter tested in a simulated TPM |
| 5 | Linux and Android apps, then others | GoreeCloud UI, accessibility and device tests pass | Not started |
| 6 | GoreeCloud platforms, Vault, SDKs, API and MCP | Contracts tested; no secret disclosed | Counter contract with Vault only, synthetic |
| 7 | Trust graph, virtual TPMs, workload identity, recovery | Several providers behave alike; containment drills pass | Not started |
| 8 | Stable, then Anchor | Security assessment, signed packages, tested recovery, platform evidence | Not started |

## Next

1. Decide how phones and other personal devices without a TPM keep a counter, and how several devices share one chamber.
2. Decide who holds the TPM's secret, and how a lost TPM is recovered.
3. Ask the owner about one real TPM, and about the proposals in the [counter's document](GENERATION-COUNTER.md#proposals-for-the-first-real-tpm).
4. Show the counter's write warning to a person.
