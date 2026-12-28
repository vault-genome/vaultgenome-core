# The SEV-SNP TCB floors the verifier holds a chip to

Read from AMD's live security bulletins on 2026-12-25 (the day `sevBulletinsReadOn`
in `internal/shared/tee/sev_snp_bulletins.go` names), but for AMD-SB-7039, whose value
is from the Internet Archive's copy of 2026-07-10. The project library holds what was
read, value by value (`_LIBRARY/sources/attacks/bulletins/amd/live-20261225/`,
`SHA256SUMS.txt`). `TestSEVSNPFloorsMatchTheDocument` holds both tables below and the
code's equal, row for row, and the date with them.

## What each chip is held to

A bulletin prints, for the product lines it names, what a guest can read in its own
attestation report once the fix is in: the security versions of the firmware, bits of
the mitigation vector, a bit of PLATFORM_INFO, and the microcode of each chip. The
verifier keeps them bulletin by bulletin and holds a chip to all of them: the largest
version of each component, and every bit.

A chip is identified by the CPUID family, model and stepping its report carries (a
version-3 report or later; ADR 0033), which are what AMD's CPUID signature spells. A
report of an earlier version does not say which chip it is of, and is refused whatever
the policy says.

| Chip | Signature | Family/model/stepping | KDS product | Boot loader ≥ | SNP ≥ | Microcode ≥ | Mitigation vector bits | PLATFORM_INFO |
|---|---|---|---|---|---|---|---|---|
| Milan | 00A00F11 | 0x19/0x01/0x01 | Milan | 0x03 | 0x1f | 0xe1 | 0xfea (1, 3, 5, 6, 7, 8, 9, 10, 11) | alias check, ECC |
| Milan-X | 00A00F12 | 0x19/0x01/0x02 | Milan | 0x03 | 0x1f | 0x4e | 0xfea (1, 3, 5, 6, 7, 8, 9, 10, 11) | alias check, ECC |
| Genoa | 00A10F11 | 0x19/0x11/0x01 | Genoa | — | 0x1e | 0x5b | 0x3fb (0, 1, 3, 4, 5, 6, 7, 8, 9) | alias check, ECC |
| Genoa-X | 00A10F12 | 0x19/0x11/0x02 | Genoa | — | 0x1e | 0x5b | 0x3fb (0, 1, 3, 4, 5, 6, 7, 8, 9) | alias check, ECC |
| Bergamo/Siena | 00AA0F02 | 0x19/0xa0/0x02 | Genoa | — | 0x1e | 0x1f | 0x3fb (0, 1, 3, 4, 5, 6, 7, 8, 9) | alias check, ECC |
| Turin | 00B00F21 | 0x1a/0x02/0x01 | Turin | — | 0x08 | 0x76 | 0x7fff (0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14) | ECC |
| Turin Dense | 00B10F10 | 0x1a/0x11/0x00 | Turin | — | 0x08 | 0x67 | 0x7fff (0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14) | ECC |

The three versions are the `bootloader`, `snp` and `microcode` components of
TCB_VERSION; AMD also prints the second as "SPL". Each of the report's four TCBs
(current, reported, committed, launch) is held to them. The bits have to stand in both
vectors, CURRENT_MIT_VECTOR and LAUNCH_MIT_VECTOR: a guest launched before its platform
had a fix ran without it. "Alias check" is ALIAS_CHECK_COMPLETE, "ECC" is ECC_EN. A
report of a chip that is not in this table is refused, unless the operator's own
`tee.peer.sev_snp.tcb_floor` names both its SNP firmware and its microcode. That floor
is then all its firmware is held to, and its record has no `bulletins`.

## What each bulletin prints

| Bulletin | Revised | Milan | Genoa, Bergamo, Siena | Turin | Microcode | What it closes |
|---|---|---|---|---|---|---|
| AMD-SB-3002 | 2023-11-14 | boot loader 0x03, SNP 0x0b | SNP 0x0c | — | 0A0011A9 0A00122F 0A101108 | Among others, a guest context page used after it is freed, by which a hypervisor passes for the guest's migration agent (CVE-2023-20519), and addresses the secure processor does not check (CVE-2023-20566) |
| AMD-SB-3003 | 2024-08-13 | SNP 0x15 | SNP 0x13 | — | — | An incomplete clean-up of memory, by which a privileged attacker corrupts a guest's private memory (CVE-2023-31356) |
| AMD-SB-3005 | 2023-11-14 | SNP 0x14 | — | — | 0A0011D1 0A001234 | INVD in the hands of a hypervisor: a guest's writes that never reach its memory (CacheWarp, CVE-2023-20592) |
| AMD-SB-3007 | 2024-02-13 | SNP 0x14 | SNP 0x12 | — | — | Memory the firmware does not initialize, with another guest's data still in it (CVE-2023-31346); a wrong time from Secure TSC (CVE-2023-31347) |
| AMD-SB-3009 | 2025-02-11 | — | SNP 0x15 | — | — | Guest data read unencrypted (CVE-2023-31352); the RMP's checks passed by through the IOMMU (CVE-2023-20582, CVE-2023-20581) |
| AMD-SB-3011 | 2024-11-07 | SNP 0x17 | SNP 0x16 | — | — | Three ways for a hypervisor to read or overwrite a guest's memory (CVE-2024-21978, CVE-2024-21980, CVE-2023-31355) |
| AMD-SB-3014 | 2026-02-27 | — | SNP 0x18 | — | — | Guest memory overwritten through the coherency of the caches (CVE-2024-36331) |
| AMD-SB-3015 | 2024-12-10 | SNP 0x17, alias check | SNP 0x16, alias check | — | — | Memory modules that misstate their size, so that two addresses reach one cell (BadRAM, CVE-2024-21944) |
| AMD-SB-3016 | 2026-04-14 | SNP 0x1b, bits 2 | SNP 0x1b, bits 2 | — | — | The IOMMU's writes to a host buffer, made past its end without the RMP's check (CVE-2023-20585); the fix is the firmware's and the host operating system's together |
| AMD-SB-3019 | 2025-06-10 | SNP 0x18 | SNP 0x17 | — | 0A0011DB 0A001244 0A101154 0A10124F 0AA00219 0B002147 0B101047 | Microcode AMD did not sign, loaded by the host's administrator (EntrySign, CVE-2024-56161) |
| AMD-SB-3020 | 2026-02-23 | SNP 0x1b, bits 1 | SNP 0x1b, bits 1 | SNP 0x04, bits 0 | 0A0011DE 0A001245 0A101156 0A101251 0AA0021B 0B002150 0B10104D | The RMP written to while SNP is being initialized (RMPocalypse, CVE-2025-0033) |
| AMD-SB-3023 | 2026-04-14 | SNP 0x1b | SNP 0x1b, bits 0 | SNP 0x04, bits 1, 2, 4, 5 | 0A0011DE 0A001247 0A101156 0A101251 0AA0021B 0B002151 0B10104E | Vulnerabilities of February 2026, among them the RMP written to during SNP's initialization (CVE-2025-29939) and its protection bypassed (CVE-2025-29948) |
| AMD-SB-3027 | 2026-02-27 | — | — | — | 0A0011DE 0A001247 0A101156 0A101251 0AA0021B 0B002151 0B10104E | A guest's stack pointer corrupted through the configuration of the core's pipeline (StackWarp, CVE-2025-29943) |
| AMD-SB-3029 | 2025-12-03 | — | — | — | 0A0011DB 0A001244 0A101154 0A10124F 0AA00219 0B00211E 0B101028 | A guest run on stale TLB entries, another machine's among them (CVE-2025-29934) |
| AMD-SB-3037 | 2026-11-10 | SNP 0x1e, bits 3, 7 | SNP 0x1d, bits 3, 5 | SNP 0x06, bits 3, 6, 7, 8, 10, 11 | — | Ten vulnerabilities of the SEV firmware, among them the RMP's protection bypassed by a hypervisor (CVE-2025-0027, CVE-2025-62621) |
| AMD-SB-3038 | 2026-11-10 | SNP 0x1e, bits 5, 9, 10, 11 | SNP 0x1d, bits 4, 7, 8, 9 | SNP 0x07, bits 13, 14 | — | Twelve vulnerabilities of the SEV firmware and the boot loader, among them a static key by which the firmware is taken back to an older one (CVE-2026-0003) |
| AMD-SB-3054 | 2026-11-10 | SNP 0x1e, bits 6 | — | SNP 0x06, bits 9 | — | A debug interface of the core, open to a privileged attacker, that writes past the RMP (CVE-2025-54501) |
| AMD-SB-3055 | 2026-11-10 | — | — | — | 0B002175 0B101066 | The L1 data cache read through transient execution (CVE-2026-0004); the fix is the microcode's and the operating system's together |
| AMD-SB-3058 | 2026-11-10 | — | — | SNP 0x05 | — | Several RMP entries for one address of a guest (CVE-2025-54507) |
| AMD-SB-3059 | 2026-11-10 | SNP 0x1f, bits 8 | SNP 0x1e, bits 6 | SNP 0x08, bits 12 | — | A guest's accesses to its devices redirected by the hypervisor (CVE-2026-0462) |
| AMD-SB-3061 | 2026-11-10 | — | — | — | 0A0011E1 0A00124E 0A10115B 0A10125B 0AA0021F 0B002176 0B101067 | A guest's registers left behind when VMRUN fails (CVE-2026-40671) |
| AMD-SB-3064 | 2026-11-10 | ECC | ECC | ECC | — | Rowhammer against the RMP, shown on a platform with ECC off; AMD's answer is to keep ECC on |
| AMD-SB-7039 | 2025-11-11 | SNP 0x11 | — | — | — | The registers of the crypto co-processor reached from the x86 cores (CVE-2023-20599) |
| AMD-SB-7073 | 2026-11-10 | — | — | SNP 0x06 | — | Transient scheduler attacks on Zen 5 (CVE-2024-36350, CVE-2024-36357) |

Milan stands for Milan-X as well, Genoa for Genoa-X, Turin for Turin Dense. A
microcode is written as AMD writes it: 0A0011E1 is the patch 0xE1 of the chip with the
signature 00A00F11, and that 0xE1 is what TCB[MICROCODE] shows. The numbers of the bits
are a product line's own: bit 6 is one fix on Milan and another on Genoa.

A report that lacks a bulletin's fix is refused, and the refusal names, all at once,
every bulletin that is asked for and whose fix the report does not show, whether it was a
bulletin's floor or the operator's own that the report fell short of. What the policy does
not ask for is in no refusal: a bulletin it accepts the chip without, and the version of
one where the operator's own floor stands below it. `min_reported_tcb`, a floor on
REPORTED_TCB read as one number, is asked before all of this, and a refusal by it names no
bulletin.

The audit log says of every machine that is admitted or given a key what its chip showed:
a worker's in `peer_detail.sev_snp` of TRUST_EVALUATED, that of the machine a key goes to
in `destination_detail.sev_snp` of CROSS_CLOUD_ATTESTATION_VERIFIED, and that of the
server a model is moved to from the console in `target_detail.sev_snp` of the
CONSOLE_ACTION `model_released`. `bulletins` there has the day the table was read, the
bulletins whose fixes the report does not show, asked for or not (`not_shown`), and those
of them the policy accepted it without (`accepted_without`). `floor` is what its versions
were held to, and `floor_source` says whose each one is, the operator's by the name of the
setting and the bulletins' by the one that prints it:

```text
sev_snp.tcb_floor: bootloader 0x4 snp 0x1f; AMD bulletins read 2026-12-25 for Milan: microcode 0xe1 AMD-SB-3061
```

A floor that a fleet's policy pins for one machine (ADR 0044) comes first, on what it
raises: `pinned for this machine: bootloader 0x4; …`. The line either daemon logs when a
session opens says the same of the other side (`peer_tcb_floor`, `peer_fixes_not_shown`,
`peer_accepted_without`). A report that comes with a heartbeat, a custodian's word or
statement, or a receipt is held to the same policy and refused with the same words; the
log has no reading of the ones it passes.

## Accepting a chip without a fix

`tee.peer.sev_snp.accept_without` names bulletins:

```json
"sev_snp": { "accept_without": ["AMD-SB-3037", "AMD-SB-3038", "AMD-SB-3059", "AMD-SB-3061"] }
```

What the named ones print is not asked for; what every other one prints still is. The
record names the ones a chip was accepted without.

`tcb_floor` puts the operator's own version in the place of the bulletins' on the
components it names, for every chip, and leaves the others to them. AMD counts the
versions of each product line apart: 0x5c is a microcode newer than Genoa's floor, and
far below Milan's. So a floor meant for one chip stands in `tcb_floor_by_variant`, under
the name the first table gives the chip, and goes before `tcb_floor` on what it names:

```json
"sev_snp": { "tcb_floor_by_variant": { "Genoa": { "microcode": 92 } } }
```

Below the bulletins either has to be said with `accept_below_bulletin`. One that names no
component is refused at start.

These settings are for a chip that this verifier appraises. Beside
`tee.peer.verifier.mode: rats`, where an outside Verifier does, they are refused at start,
and so is a `sev_snp` in a registry's entry for a kind of TEE that has no such chip:
nobody would hold a report to them. A name the policy does not have is refused as well, and
one that is given twice, of which a decoder would keep the last and say nothing of the
first: by the daemons at start, and by `acpctl` when it makes a console's pass of a
daemon's configuration or fills its caches.

AMD-SB-3016 is asked for in part. Its firmware version is held like the others. Its bit
is held only where the operator sets `require_iommu_write_safe`, because half of that fix
is the host operating system's and a cloud can have it in place while its reports do not
show it: Google reports its hosts mitigated (GCP-2026-021) while their reports carry the
vector 0xfeb, without the bit. The record names AMD-SB-3016 wherever it is not shown. A
chip whose hardware has the fix says so with IOMMU_WRITE_SAFE in PLATFORM_INFO instead,
and that is taken for the bit.

## What a report does not show

- Fixes AMD prints no value for. They come with the platform's firmware package or the
  host's operating system, and nothing in a report tells whether they are there. In
  AMD-SB-3038 these are CVE-2025-29941, CVE-2026-28248, CVE-2026-40668 and
  CVE-2026-40670, CVE-2026-28249 on Milan and Genoa, and CVE-2026-0435, CVE-2026-0454
  and CVE-2026-0480 on Turin. AMD-SB-3039, 3045, 3049 to 3053, 3057, 3060 and 7072
  print no value at all.
- Values AMD has withdrawn. AMD-SB-3030 lost its mitigation bits and TCB values, and
  AMD-SB-3034 (FABRICKED, CVE-2025-54510) its TCB values, in the revisions of
  2026-09-24. They are not asked for.
- Bulletins not read on that day, because AMD's site stopped answering: AMD-SB-3047,
  3048, 3056, 3066 and 7029.

## What the chips on record show

`TestSEVSNPPolicy_GenuineReportsAgainstTheBulletins` reads genuine reports in this
repository against the table:

| Platform | SNP | Microcode | Vector | Fixes the report does not show |
|---|---|---|---|---|
| Google Cloud, Milan, since 2026-10-28 | 0x1f | 0xe1 | 0xfeb | the bit of AMD-SB-3016 |
| Amazon EC2, Milan, since 2026-10-29 | 0x1f | 0xe1 | 0xfef | none |
| Azure, Genoa (DCasv5) | 0x1c | 0x58 | 0x7 | AMD-SB-3037, AMD-SB-3038, AMD-SB-3059, AMD-SB-3061 |
| Azure, Genoa with an H100 (NCC H100 v5) | 0x1b | 0x58 | 0x7 | the same four |
| Google Cloud, Milan, 2026-10-22 to 2026-10-28 | 0x1d | 0xde | 0xb | AMD-SB-3037, AMD-SB-3038, AMD-SB-3054, AMD-SB-3059, AMD-SB-3061, the bit of AMD-SB-3016 |

The default policy admits the first two rows. It refuses the third and the fourth, and
admits them once `accept_without` names the four: with them accepted, a Genoa is still
held to SNP 0x1b, microcode 0x56, bits 0 and 1, the alias check and ECC. On 2026-12-25
Azure's DCasv5 hosts still showed the values of the third row, and not all of them did:
of the 63 such machines this project's runs got in West Europe that day, 18 stood on a
host with SNP 0x1c and 45 on one with SNP 0x17, which is refused with the four accepted
too. On every chip of the table the alias check is complete, ECC is on, and the launch
vector equals the current one. No Turin chip has been on record.

## The intermediates AMD has revoked

AMD signs the certificate of a chip's key with an
intermediate of its own, one of a product line, and lists the ones it has revoked at
`https://kdsintf.amd.com/vcek/v1/<product>/crl`, signed by the line's root. The verifier
refuses a chain through one of them, with or without a route to AMD. Read on 2026-12-26
(the day `amdRevokedReadOn` in `internal/shared/tee/amd_roots.go` names); the lists stand
as served in `internal/shared/tee/testdata/amd/`, and `TestAMDRevoked_IsWhatAMDLists`
holds the code's table and this one to them.

| Product | Serial | Revoked on | In its place |
|---|---|---|---|
| Genoa | 0x20001 | 2022-10-31 | 0x20002, which AMD serves |

## How to refresh

1. Read the live bulletins (the site refuses non-browser fetches; the library's
   `wayback_latest_fetch.py` takes the archive's byte-exact copy) and save what was read
   to the library with its hashes.
2. Change `sevBulletins` and `sevBulletinsReadOn` in
   `internal/shared/tee/sev_snp_bulletins.go` and both tables here in one commit; the
   test refuses a mismatch. A value a bulletin withdraws lowers no floor by itself: the
   operator decides, with `accept_without` or a floor of their own, on the record.
3. Read AMD's revocation lists on the same day. Put them in the place of the ones in
   `testdata/amd/`, and `amdRevoked` and `amdRevokedReadOn` after them.
4. `make bulletins-fresh` passes. It holds both days to the last fourteen, and
   `release.yml` runs it before it builds: no release is made on an older reading.
