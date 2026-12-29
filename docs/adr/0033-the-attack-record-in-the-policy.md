# ADR 0033 — The attack record in the verifier's policy: TCB floors per chip, the platform's word, the guest's policy, the mitigation vector and the machine

- **Status:** Accepted (2026-10-22) — part one (the code: every field of the report read and on the record, the floors per chip variant, the predicates, the configuration, the identity) and part two (the runs on hardware: two GCP Milan hosts admitted at the live floors with their reports on the record, a release refused under a floor raised one above the chip) in the tree; claim C46. Amended 2026-12-25: the bulletins one by one, and the ones a chip is accepted without; and 2026-12-26: what a file says is in force, or the file is refused
- **Tags:** tee, sev-snp, attestation, policy, tcb, verifier
- **Extends:** ADR 0014 and 0018 (SEV-SNP on the Return Path), ADR 0024 (the vendor roots pinned in the binary), ADR 0025 (families, not clouds); ADR 0009's key binding and ADR 0021's GPU evaluation are unchanged

## Context

The SEV-SNP verifier of this tree checks what a report proves about
itself: the ECDSA P-384 signature under the VCEK, the VCEK's chain to
the AMD root pinned in the binary, the DEBUG bit clear, the VMPL, the
challenge in REPORT_DATA, the launch measurement and the host data
against the operator's lists, and one number — `min_reported_tcb`, the
packed TCB_VERSION compared as an integer. The rest of the report it did
not read: the current, committed and launch TCB versions, the platform's
PLATFORM_INFO, the guest policy beyond DEBUG, the mitigation vector, the
chip's family, model and stepping. A report from any genuine AMD chip at
the pinned measurement was admitted, whatever firmware it ran.

The attack record of the project library (Tier 7, 2026-09-30) names what
that leaves open. EntrySign (AMD-SB-3019), RMPocalypse (AMD-SB-3020) and
StackWarp (AMD-SB-3027) are fixed in SEV firmware and microcode whose
versions the report carries, and AMD prints the minimum version in each
bulletin; BadRAM (AMD-SB-3015) is confirmed by one bit of PLATFORM_INFO,
`ALIAS_CHECK_COMPLETE`; StackWarp's alternative to the microcode is a
guest policy without SMT; RMPocalypse's fix is readable from a bit of the
mitigation vector; and Contrast's advisory of 2026 showed the last gap —
a verifier that accepts any report that verifies, regardless of which
machine produced it, is open once one machine is broken, so the policy
must be able to name the machine. The record's conclusion was to write
per-product minimums into the verifier (D2) and make the machine's
identity a policy (D11).

What the floors are was read from AMD's live bulletins on 2026-10-22,
in the browser (the site refuses other clients), and kept in the library
with the archive's byte-exact copies. Two things that reading changed.
AMD-SB-3034 (FABRICKED), which the July captures had with TCB[SNP]
minimums of 0x1d (Milan) and 0x1c (Genoa), was revised on 2026-09-24 —
"Removed TCB values" — and now names platform firmware only; a table
taken from the July capture would have called the Azure Genoa chip of
this tree's own record below its floor, and the live bulletin does not.
The floors that stand are RMPocalypse's SNP firmware (0x1b on Milan and
Genoa, 0x04 on Turin, with the mitigation vector bit), StackWarp's
microcode per variant, and BadRAM's alias check. A floor is therefore a
dated fact: the table carries the day it was read, and refreshing it is
part of the work.

The chips on record show where the product stands. The GCP n2d Milan of
the key-binding probe (2026-09-13) reports SNP 0x1d and microcode 0xde —
on StackWarp's floor exactly — with the alias check complete, the
mitigation vector 0xb, SMT allowed by the guest policy and enabled on the
platform. The Azure NCC H100 v5 Genoa of the confidential-GPU record
(2026-10-22) reports SNP 0x1b and microcode 0x58, the alias check
complete, the mitigation vector 0x7, SMT disabled on the platform. Both
meet every live floor.

## Decision

1. **The verifier reads the whole report and puts it on the record.** The
   version, the guest SVN, the chip's family, model and stepping, the
   guest policy bit by bit, PLATFORM_INFO bit by bit, the current,
   reported, committed and launch TCB versions decomposed for the chip's
   product line (Table 5 for Milan and Genoa, Table 4 for Turin), the
   firmware version, both mitigation vectors and the chip id go into
   `AttestationDetail.sev_snp` with the floor the report was held to and
   where that floor came from — on every `TRUST_EVALUATED`,
   `CROSS_CLOUD_ATTESTATION_VERIFIED` and `KEY_RELEASE_*` record, in the
   session-opened log line's detail, and in `acpctl audit query`. The
   `gcp-sev-snp` verifier gains `VerifyDetailed`, which it lacked: a
   SEV-SNP peer's admission now carries the same detail as an Azure one.
2. **Floors per chip variant, component by component, over all four
   TCBs.** The variant is the CPUID family, model and stepping the report
   carries (Milan 00A00F11, Milan-X 00A00F12, Genoa 00A10F11, Genoa-X
   00A10F12, Bergamo/Siena 00AA0F02, Turin 00B00F21, Turin Dense
   00B10F10); the table in the binary names, per variant, the SNP firmware
   SVN and the microcode level AMD's bulletins print, the bulletins and
   their revision dates, and the day the table was read
   (`docs/compliance/sev-snp-tcb-floors.md`, held equal to the code by a
   test). A report whose current, reported, committed or launch TCB is
   below the floor in any component is refused, naming the component, the
   values and the bulletin. A chip the table does not name is refused
   until the operator sets `tcb_floor`: the product runs anywhere, but
   not silently on firmware nobody has looked at.
3. **The operator's floor replaces the table's; one below it is a
   decision on the record.** `tee.peer.sev_snp.tcb_floor` names the
   components; a floor below the bulletins' for any variant is refused at
   configuration unless `accept_below_bulletin` is set, and then
   `identity` and every record say which floor was in force and that it
   was the operator's. `min_reported_tcb` stays what it was, a raw floor
   on the packed value, for configurations that have it.
4. **The platform's word.** `ALIAS_CHECK_COMPLETE` is required where the
   bulletin names the product (the Milan and Genoa families; the alias
   check is the mitigation of BadRAM); `IOMMU_WRITE_SAFE` on request.
5. **The mitigation vector.** `CURRENT_MIT_VECTOR` must carry the bits
   the bulletins name for the variant (bit 1 on Milan and Genoa, bit 0 on
   Turin: RMPocalypse), unless the operator turns the check off.
6. **The guest's policy.** DEBUG clear, as before. A migration agent
   (`MIGRATE_MA`) is refused by default: a guest the host can move is not
   the guest the measurement describes. SMT disallowed, and
   `PAGE_SWAP_DISABLE`, on request — the microcode floor is StackWarp's
   other mitigation, and the chips on record run it.
7. **The machine.** `chip_ids` names the chips a peer or a destination
   may be; a report from any other chip is refused. Empty admits any chip
   the rest of the policy admits; the chip id is on the record either
   way.
8. **Where the policy lives.** `tee.peer.sev_snp` in `sagvd` and
   `acp-compute`; `sev_snp` on a `verifier_registry` destination in
   `sagvd` (the cross-cloud destination, the failover standby); the same
   predicates behind `azure-sev-snp` and `azure-cgpu`, whose chip is the
   same report. `identity` prints `sev_snp_policy`: the day the floors
   were read, the floors per variant, the operator's floor and the chips
   named. Every refusal is `attestation_denied` naming the predicate.

## Alternatives considered

- **`go-sev-guest`'s `validate` package.** It has the same checks
  (`MinimumTCB`, `MinimumLaunchTCB`, platform info, policy). The tree
  parses the report itself at the offsets of ABI 56860, pinned by the
  genuine reports on record (ADR 0014); a dependency for a table of seven
  rows would be the larger change. Rejected; the names of the checks
  follow its vocabulary where they coincide.
- **One number, as before.** `min_reported_tcb` compares the packed
  TCB_VERSION as an integer: the bytes' order is the layout's, not the
  components', and a higher bootloader byte would clear a lower SNP byte.
  Kept for compatibility, not extended.
- **Floors from the VCEK's extensions.** The same values, from the
  certificate AMD issued for the reported TCB; the report is what the
  chip signed for this nonce, and the four TCBs it carries are more than
  the certificate's one. Rejected.
- **A floor that follows the bulletin automatically.** A floor is a
  reviewed fact with a date; a bulletin that withdraws a value (SB-3034)
  must not lower a deployment's floor by itself, and one that raises a
  value must be read by someone. The table moves with the code, in a
  commit, with the library's capture beside it.

## Consequences

- A deployment on a chip below the live floors stops at the handshake,
  with the component and the bulletin on the record, until the operator
  sets a floor. The chips this tree has run on pass today; a Turin host
  has not been on record.
- The record of every admission grows by what the chip said about
  itself. A reader of the audit log can tell what firmware a decision was
  taken on; a bank's reviewer can hold it to the bulletin.
- The table ages. `identity` says when it was read; the library's live
  reading, the document and the code refresh together.
- The kits carry a refusal run: a floor raised one above the chip,
  refused on the record (part two, below).

## Implementation notes

- **Part one (code, 2026-10-22):** `internal/shared/tee/sev_snp_policy.go`
  (the fields, the table, `SEVSNPPolicy`, `SEVSNPPolicyConfig`,
  `checkSEVSNPPolicy`, the summary); `gcp_sev_snp.go` (`SEVSNP` in the
  verifier's configuration, the check after the raw floor,
  `VerifyDetailed`); `azure_vtpm.go` and the two Azure verifiers (the
  check behind the chip's report, the detail on the verdict);
  `AttestationDetail.sev_snp`; `tee.peer.sev_snp` and the registry's
  `sev_snp` in `sagvd` and `acp-compute`; `sev_snp_policy` in both
  identities; `docs/compliance/sev-snp-tcb-floors.md` and the test that
  holds it to the code; the synthetic reports of the test suites stamped
  at the floors, the way the genuine ones are; the genuine Milan and
  Genoa reports on record admitted by the default policy in the tests.
- **Part two (hardware, 2026-10-22):** both GCP kits on the tree of part
  one (`be37c6f`), `n2d` SEV-SNP guests in us-central1-c under `fips` on
  the certified module with enforcement on. `keyrelease-e2e`, run
  `20261022T193735Z` (ECDSA P-384 on the authority and the audit log):
  the chip on the `CROSS_CLOUD_ATTESTATION_VERIFIED` record — Milan
  00A00F11, report version 5, SNP 0x1d, microcode 0xde, boot loader
  0x04, the four TCBs the same, firmware 1.58.1, guest policy 0x30000,
  PLATFORM_INFO 0x25 with the alias check complete, mitigation vector
  0xb at launch and now, held to the bulletins' Milan floor 0x1b/0xde —
  then the release, the restore and the two refusals as before, and a
  fourth: the stop lifted, the registry entry's `sev_snp.tcb_floor.snp`
  set to 0x1e, the release refused with `TCB floor: reported TCB snp
  0x1d below 0x1e (tee.peer.sev_snp.tcb_floor)` and the
  `KEY_RELEASE_DENIED` record at the attestation stage naming it; the
  audit log verified over 12 events. `returnpath-e2e`, run
  `20261022T194156Z`: `sagvd identity` carries `sev_snp_policy`
  (`bulletins_read_on` 2026-10-22, the Milan row); the admitted worker's
  `TRUST_EVALUATED` record carries its chip — another Milan host, SNP
  0x1d, microcode 0xde, firmware 1.58.1, the alias check complete,
  mitigation vector 0xb, the same floor; the rogue's record carries no
  chip, a simulated TEE having none; both rogues refused, the gate job
  EXACT, the audit log verified over 17 events; 127 s on the guest.
  Claim C46; VG-039; `banking.md` (DORA Art. 9(4)(d); RTS Art. 10).

## Amendment (2026-12-25): the bulletins one by one, and the ones a chip is accepted without

AMD published nine more SEV-SNP bulletins with a value a report shows on
2026-11-10. The table of this decision had been read on 2026-10-22, and
0.15.0 went out with it on 2026-11-29: a chip without the November fixes
is admitted by it, and nothing on the record says that it lacks them. The
bulletins were read again on 2026-12-25, and five things change.

1. **The table is of bulletins, not of floors** (point 2). For each
   SEV-SNP bulletin that prints a value a report shows, the binary carries
   the day AMD last revised it and what it prints: the security version of
   the boot loader and of the SNP firmware for each product line, the
   microcode of each chip, bits of the mitigation vector, bits of
   PLATFORM_INFO. A chip is held to all of them, which is the largest
   version of each component and every bit. A refusal names every bulletin
   asked for whose fix the report does not show, not the first number that
   fell short, and does so too when the number was the operator's own.
   Turin Dense is known by the family, model and stepping AMD's signature
   00B10F10 spells (0x1A/0x11/0x00); the table had 0x1A/0x10/0x00, under
   which a genuine one was refused as a chip not on record.
2. **`accept_without` names the bulletins a chip is accepted without.**
   What a named one prints is not asked for; what every other one prints
   still is. The clouds do not bring a fix to their hosts on the day it is
   published, and an operator who runs on them before that decides by
   bulletin, which is how AMD describes a weakness and how a cloud reports
   it closed. A lower `tcb_floor`, the only way before, let every bulletin
   above it go at once and named none. What the audit log says of a chip
   that is admitted (TRUST_EVALUATED) or given a key
   (CROSS_CLOUD_ATTESTATION_VERIFIED) now has `bulletins`: the day the
   table was read, the ones the report does not show (`not_shown`, also
   when nothing was refused) and the ones the policy accepted the chip
   without (`accepted_without`). Both daemons say it on the line they log
   when a session opens, which is the only record a worker keeps.
   `acpctl provision --accept-without` writes the list into the
   configuration. `acpctl tee prefetch` reads this host's chip under the
   policy its configuration names for the peer's; until now it held it to
   the default, whatever stood there.
3. **The operator's floor speaks for the components it names, and for no
   other** (point 3). Until now a `tcb_floor` that named the SNP firmware
   alone put nothing in the place of the bulletins' microcode, and the
   microcode was not held to anything. The components it does not name now
   stay with the bulletins. One it names below them has to be said with
   `accept_below_bulletin`, as before. `tcb_floor_by_variant` is such a
   floor for the chips of one variant and goes before the other, because
   AMD counts the versions of each line apart: the number that raises
   Genoa's microcode by one is far below Milan's, and as a floor for every
   chip it could only be written down with `accept_below_bulletin`, which
   then lowered Milan to it.
4. **Both mitigation vectors, and ECC** (points 4 and 5). The bits have to
   stand in LAUNCH_MIT_VECTOR as well as in CURRENT_MIT_VECTOR: a guest
   launched before its platform had a fix ran without it. ECC_EN is
   required, which is AMD's answer to Rowhammer against the RMP
   (AMD-SB-3064). The bit of AMD-SB-3016 is asked for only with
   `require_iommu_write_safe`, because half of that fix is the host
   operating system's, and a chip with the fix in its hardware sets
   IOMMU_WRITE_SAFE in PLATFORM_INFO in its place.
5. **A floor is held, or it is refused at start.** Any `tcb_floor` used to
   open the door to a chip the table does not list, and to a report of
   version 2, which does not say what chip it is of: under
   `{"microcode": 225}` either was admitted with SNP firmware 0x05. A
   chip that is not listed now needs a floor that names both its SNP
   firmware and its microcode, and a report that names no chip is refused
   whatever the policy. A floor that names nothing does not start. Nor
   does a setting nobody would hold a report to: `sev_snp`,
   `min_reported_tcb` or `acceptable_tcb_statuses` beside a delegated
   Verifier (ADR 0025), which appraises the chip under a policy of its
   own; a field of a verifier registry's entry that its kind of TEE does
   not read; a second entry of one kind, of which the later one's policy
   was taken in silence. `acpctl tee prefetch` refuses a field of `sev_snp`
   it does not know, as the daemons do.

By default a chip that lacks a fix is refused, on every cloud. On the
records of the runs the servers Google and Amazon gave since the end of
October show every fix the default policy asks for. The newest of Azure's
lack four, AMD-SB-3037, AMD-SB-3038, AMD-SB-3059 and AMD-SB-3061, the same
four on 2026-12-25 as on 2026-10-15. The template for Azure names those
four (`deploy/azure/accept-without.txt`, which the project's own runs there
read), and a name leaves the list when Azure's hosts show its fix. Others
of its hosts still run SNP firmware 0x17, and are refused with the four
accepted too.

Considered and rejected: a period of grace after a bulletin, during which
a chip without its fix is admitted. The verifier cannot know what a cloud
has brought to its hosts, and an admission it makes on a date is nobody's
decision. And a `tcb_floor` that raises a line where it is above the
bulletins' and is passed over where it is below: one number still means
another thing on each line, and the one that raises Turin's microcode by one
would refuse every Genoa.

The table is read again before every release: `make bulletins-fresh`, in
the release's checklist and in its workflow, refuses a table or a set of
revocation lists read more than fourteen days ago.

## Amendment (2026-12-26): what a file says is in force, or the file is refused

Point 5 above held a chip's settings to this rule. It was still broken in the
places below, and is in 0.15.0, but for a fleet's pin, which came after it. It
stands now for every file that says how a peer is verified:

1. **A name is read once.** Go's decoder goes by the last of two values under
   one name, also where the two differ in case, and says nothing of the first:
   of a `min_reported_tcb` of 9 and one of 1 further down, the 1 stood. The
   configurations of the three daemons, the verifier registry, the list of
   measurements a key may go to and the registry of workers are refused for a
   name given twice in one object, at any depth, and for anything after the end
   of the document (`safejson.Strict`). The policy for a chip holds to this by
   itself, whoever reads the file around it (`SEVSNPPolicyConfig.UnmarshalJSON`).
2. **A setting is for the kinds of TEE that read it, in every reader**
   (`tee.ReadBy`). The registry asked this of its entries; the pin of a console's
   pass, `acpctl console invite` and `acpctl tee prefetch` now ask it as well,
   and `acpctl provision` asks it of its flags. One table of the settings and the
   kinds (`test/heldtest`) is run against every reader: a setting has to stand in
   the verifier where the verifier acts on it, and one of another kind has to be
   refused by its name.
3. **What is printed is what is held.** `identity` prints the policy of the
   verifier the daemon built (`tee.SEVSNPPolicyOf`), and `min_reported_tcb` with
   it, which it left out. `floor_source` says of each number whose it is, and
   begins with the floor a fleet's policy pins for the machine (ADR 0044) where
   that raises one. It has one name for a setting wherever that stands,
   `sev_snp.tcb_floor` and `sev_snp.tcb_floor_by_variant`: a registry's entry is
   no `tee.peer`.
4. **A model moved from the console is on the record with the chip it went to**
   (`target_detail` of `model_released`), as a key that is released is.

Beside a delegated Verifier (ADR 0025) the AMD chain, the vendors' addresses and
the caches are still taken and read by nobody. They hold no chip to anything, and
a deployment that goes over to a Verifier keeps them for the way back.

## References

- The project library: `_LIBRARY/attestation/attacks.md` (Tier 7, §1,
  §9, the correction of 2026-10-22), `_LIBRARY/sources/attacks/bulletins/amd/live-20261022/`
  (the seven bulletins as read, the archive copy of AMD-SB-3034 of
  2026-10-03, `snp-tcb-minimums-live-20261022.DERIVED.tsv`, `SHA256SUMS.txt`),
  and `live-20261225/` (the bulletins of the amendment's table, value by value).
- AMD, SEV Secure Nested Paging Firmware ABI Specification, 56860 Rev.
  1.59 (August 2026): Tables 4 and 5 (TCB_VERSION), Table 12 (guest
  policy), Table 28 (PLATFORM_INFO), the ATTESTATION_REPORT structure,
  §3.5 (mitigation vectors).
- AMD-SB-3015, -3019, -3020, -3027, -3034, -3039, -3045.
- The genuine reports: [`runs/gcp-sev-snp/keybind/20260913T222343Z/report-vaultgenome.bin`](https://github.com/vault-genome/evidence/blob/main/runs/gcp-sev-snp/keybind/20260913T222343Z/report-vaultgenome.bin),
  [`runs/azure-cgpu/20261022T140119Z/snp-report.bin`](https://github.com/vault-genome/evidence/blob/main/runs/azure-cgpu/20261022T140119Z/snp-report.bin).
- Edgeless Systems, Contrast advisory GHSA-hjgc-jc5v-fw7h (the machine's
  identity).
