# Competitive objectives

| Document control | Value |
| --- | --- |
| Internal document revision | rev.1 |
| Last edited | 2026-12-22T12:04:36+00:00 |
| External document version | Not assigned |

These are targets, not achievements. Keyring matches none of these products today. The problems listed are areas to investigate; each must be reproduced on a named version before it is claimed.

| Alternative | Area to do well | How it will be measured |
| --- | --- | --- |
| GNOME Keyring, KDE Wallet | Choosing which store answers, and separating apps | An app cannot read another app's item without a grant; switching stores loses nothing |
| KeePassXC | Working without a screen, and fewer repeated prompts | A headless policy works without a prompt; a remembered grant stays within its scope and time |
| systemd and TPM 2 tools | Surviving firmware and system updates | An update that would lock a key is reported beforehand; recovery is tested |
| TPM 2 PKCS#11 | Signing with many apps | The same signature tests pass with each provider |
| Android Keystore, Apple Keychain, Windows Credential Manager | Honest statements about protection | Unsupported operations are refused, and the protection level shown is the real one |
| OpenBao, SPIRE | Central policy that a family can run | Enrollment, revocation and replay refusal are tested on one small server |

## Verified gaps

Keyring has no credential store, daemon, prompt, Secret Service, real hardware support or app. All six alternatives above offer working software in their area.
