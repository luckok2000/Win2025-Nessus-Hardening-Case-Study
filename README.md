# Windows Server 2025 Baseline Hardening & Patch Remediation (Nessus)

A sanitized, interview-ready case study documenting a realistic **vulnerability management and patch-verification workflow** against a lab Windows Server 2025 host using **Tenable Nessus Essentials** (authenticated baseline scan and post-patch verification rescan).

> **Sanitization Notice:** Hostnames, IP addresses, and scan artifacts are sanitized. `192.0.2.20` is an RFC 5737 documentation placeholder. No credentials, raw scan exports, private RFC 1918 IPs, or personal identifiers are stored in this repository.

---

## Target Summary (Sanitized)

| Attribute | Value |
|-----------|-------|
| **Host / IP** | Isolated Host-Only Lab VM (`192.0.2.20`) |
| **Operating System** | Windows Server 2025 Standard Evaluation |
| **Scanner** | Tenable Nessus Essentials |
| **Authenticated Scan** | **Pass** (local credentialed baseline) |
| **Network Exposure** | Host-only virtual segment (not internet-facing) |

---

## Finding 1 — Splunk Universal Forwarder 9.4.3

Four separate vendor advisories affected the installed `9.4.3` forwarder. Because they share a single remediation boundary, all four collapse into **one branch upgrade**.

| Advisory | Severity | CVSS | VPR | EPSS | Fixed In |
|----------|----------|------|-----|------|----------|
| `SVD-2026-0803` | Critical | 9.8 | 6.9 | 1.05% | `9.4.14+` |
| `SVD-2026-0210` | High | 7.5 | 7.7 | 1.78% | `9.4.7+` |
| `SVD-2026-0706` | High | Unscored | — | — | `9.4.13+` |
| `SVD-2026-0404` | Medium | 5.3 | 1.2 | 0.59% | `9.4.10+` |

### Risk Context (Prioritization Beyond CVSS)
- **Compensating Control:** The VM sits on an isolated host-only network segment with no direct internet exposure.
- **Exploit Probability:** All scored advisories carry low 30-day EPSS scores (`0.59%`–`1.78%`).
- **Operational Impact:** Combined, network isolation and low EPSS justify scheduling this remediation in a **planned patch window** rather than triggering an emergency outage—while still resolving a CVSS `9.8` finding decisively.

### Remediation
- Performed an **in-place branch upgrade** from Splunk Universal Forwarder `9.4.3` to **`9.4.19`** (build `4ff4b6081b3f`, `x64` MSI) and verified the `SplunkForwarder` service status as **`RUNNING`**.
- Preserved existing `inputs.conf` and `outputs.conf` configurations while maintaining protocol compatibility with the Splunk indexer.
- Collapsed all 4 advisories (`SVD-2026-0803`, `SVD-2026-0210`, `SVD-2026-0706`, `SVD-2026-0404`) into one verified change.
- **Firewall Troubleshooting Pivot:** An initial host-only installer transfer over port `8080` timed out (`curl: (28)`) because Ubuntu `UFW` blocked inbound port `8080` on the host-only interface. Instead of opening a temporary inbound firewall exception, pivoted cleanly to pulling the installer directly from Splunk's CDN over the VM's NAT adapter—leaving zero temporary or stray firewall rules behind.

---

## Finding 2 — WinVerifyTrust Signature Validation (`CVE-2013-3900`)

| Attribute | Value |
|-----------|-------|
| **Nessus Plugin** | `166555` |
| **Severity** | High |
| **CVSS** | `8.8` |
| **VPR** | `7.6` |
| **EPSS** | **`44.65%`** (~45% 30-day exploit probability) |
| **Microsoft Mitigation** | Opt-in `EnableCertPaddingCheck` (disabled by default) |

### Why This Stands Out Next to Finding 1
Although `CVE-2013-3900` carries a lower raw CVSS (`8.8`) than `SVD-2026-0803` (`9.8`), its **EPSS is `44.65%`**—roughly 42x higher real-world exploitation probability over the next 30 days. Pairing CVSS with VPR, EPSS, and network exposure is core to risk-based vulnerability management.

### Remediation
Applied `REG_DWORD` `EnableCertPaddingCheck=1` on **both** registry views (64-bit native and 32-bit Wow6432Node), verified both return `0x1` via `reg query`, and rebooted the host once:

- `HKLM\Software\Microsoft\Cryptography\Wintrust\Config`
- `HKLM\Software\Wow6432Node\Microsoft\Cryptography\Wintrust\Config`

Reproducible scripts are included in [`scripts/`](scripts/):
- PowerShell (with existence check, verification, and rollback notes): [scripts/remediate_cve_2013_3900.ps1](scripts/remediate_cve_2013_3900.ps1)
- Native CMD (`reg add` + `reg query` matching what was run): [scripts/remediate_cve_2013_3900.cmd](scripts/remediate_cve_2013_3900.cmd)

---

## Before / After Verification

**Post-Patch Verification Scan (`Win2025-SOC-PostPatch-Dec25` — Dec 25, 2026):** Authenticated: **Pass** | Status: **Completed** | Elapsed: **14 minutes** (`10:01 PM` – `10:15 PM` local) | Overall Posture: **100% INFO-only** (solid blue donut chart).

| Check | Baseline Scan (Before) | Verification Rescan (After) |
|-------|------------------------|-----------------------------|
| **Splunk UF `9.4.3` Advisories (4)** | Open (`SVD-2026-0803`, `0210`, `0706`, `0404`) | **Closed** — upgraded in place to `9.4.19` (build `4ff4b6081b3f`); `SplunkForwarder` `RUNNING` |
| **`CVE-2013-3900` (Plugin `166555`)** | Open (registry mitigation absent) | **Closed** — `EnableCertPaddingCheck=1` (`REG_DWORD`) verified `0x1` on 64-bit & `Wow6432Node`; single reboot completed |
| **Critical** | `1` (`SVD-2026-0803`) | **`0`** (`1 -> 0`) |
| **High** | `3` (`SVD-2026-0210`, `SVD-2026-0706`, `CVE-2013-3900`) | **`0`** (`3 -> 0`) |
| **Medium** | `1` (`SVD-2026-0404`) | **`0`** (`1 -> 0`) |
| **Low** | `0` | **`0`** (`0 -> 0`) |
| **Overall Posture** | 5 actionable findings (`1C / 3H / 1M / 0L`) | **100% INFO-only** (solid blue donut chart) |

---

## Future Hardening Notes (from Nessus `INFO` Findings)

Informational findings from the baseline scan surfaced standard Windows attack-surface reduction opportunities for the next hardening pass:

- **LLMNR (Link-Local Multicast Name Resolution):** Disable via Group Policy to reduce local multicast name-resolution poisoning risk.
- **NetBIOS Enumeration:** Disable NetBIOS over TCP/IP on adapters where legacy name resolution is unnecessary.
- **LDAP / Kerberos Information Disclosure:** Review directory query exposure, enforce LDAP signing / channel binding where supported, and minimize unnecessary metadata leakage.

---

## Contact

LinkedIn: [https://www.linkedin.com/in/kodyluckow](https://www.linkedin.com/in/kodyluckow)
