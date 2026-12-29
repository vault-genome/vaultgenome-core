# ADR 0033 — The attack record in the verifier's policy

**Status:** Accepted, 2026-10-22; amended 2026-12-25 and 2026-12-26.

## Context

A SEV-SNP report proves which guest started on a genuine AMD chip. It proves
nothing about that chip's firmware, and the attacks on SEV-SNP are closed there:
EntrySign (AMD-SB-3019), RMPocalypse (AMD-SB-3020) and StackWarp (AMD-SB-3027)
by firmware and microcode, BadRAM (AMD-SB-3015) by a check the platform makes at
its start. The report shows whether a chip is past them: it carries the versions
of the firmware, the mitigation vectors and the bits of PLATFORM_INFO, and AMD's
bulletins print the value each fix has. A verifier that reads none of this admits
any genuine chip at the pinned measurement. One that names no machine is open once a
single machine is broken (Edgeless Systems, GHSA-hjgc-jc5v-fw7h).

## Decision

1. **The verifier reads the whole report and puts it on the record.** The chip's
   family, model and stepping, the guest's policy, PLATFORM_INFO, the four TCBs
   (current, reported, committed, launch), the firmware, both mitigation vectors
   and the chip's id stand in `sev_snp` of the attestation detail. Beside them
   are the floor the report was held to (`floor`), where each number comes from
   (`floor_source`), and in `bulletins` the ones whose fix the report does not
   show (`not_shown`, also when nothing was refused) and the ones the policy
   accepted the chip without (`accepted_without`). The audit log has this in
   TRUST_EVALUATED for a worker, in CROSS_CLOUD_ATTESTATION_VERIFIED for a machine
   that is given a key, and in the console's `model_released` for a server a model
   is moved to.

2. **The binary carries AMD's bulletins, one by one.** Each that prints a value a
   report shows is in the table with what it prints: versions of the boot loader
   and the SNP firmware for a product line, the microcode of each chip, bits of
   the mitigation vector and of PLATFORM_INFO. A chip is held to all of them: the
   largest version of each component, in each of the four TCBs, and every bit. A
   refusal names every bulletin whose fix is asked for and not shown.
   [The TCB floors](../compliance/sev-snp-tcb-floors.md) has the table, and a test
   holds the page and the code equal.

   A chip the table does not list is refused, unless the operator's own floor
   names both its SNP firmware and its microcode. A report of a version below 3
   does not say what chip it is of, and is refused whatever the policy.

3. **An operator departs from the table by name, on the record.** A bulletin in
   `accept_without` is not asked for; every other one still is. A floor of the
   operator's own speaks for the components it names, and the rest stay with the
   bulletins; below the bulletins it needs `accept_below_bulletin`. AMD counts the
   versions of each product line apart, so a floor meant for one chip stands in
   `tcb_floor_by_variant` and goes before `tcb_floor`.

4. **The platform's word.** `ALIAS_CHECK_COMPLETE` is required on Milan and
   Genoa, whose bulletin names it (BadRAM), and `ECC_EN` on every line: it is
   AMD's answer to Rowhammer against the RMP (AMD-SB-3064).

5. **Both mitigation vectors.** The bits the bulletins name must stand in
   CURRENT_MIT_VECTOR and in LAUNCH_MIT_VECTOR: a guest launched before its
   platform had a fix ran without it. The bit of AMD-SB-3016 is asked for only on
   request, because half of that fix is in the host's operating system; a chip
   with the fix in its hardware shows `IOMMU_WRITE_SAFE` in its place.

6. **The guest's policy.** DEBUG is refused always, and a migration agent
   (`MIGRATE_MA`) by default: a guest the host can move is not the one the
   measurement describes. SMT is refused on request only, because the microcode
   floor covers StackWarp.

7. **The machine.** `chip_ids` names the chips a peer or a destination may be.
   Without it every chip that passes the rest of the policy is admitted, with its
   id on the record.

8. **One policy for every SEV-SNP family, and a setting in force or refused.**
   `gcp-sev-snp`, `gcp-sev-snp-vtpm`, `azure-sev-snp`, `azure-cgpu` and
   `aws-sev-snp` hold a report to the same predicates. The policy stands in
   `tee.peer.sev_snp` of `sagvd` and `acp-compute`, in `sev_snp` of a
   `verifier_registry` entry, and in the pin of a console's pass. A floor that a
   fleet's policy pins for one machine is held beside it.

   - A file with a name twice in one object, with a name nobody knows, or with
     anything after its end is refused.
   - A setting beside a kind of TEE that does not read it is refused by its name.
     So are `sev_snp` and `min_reported_tcb` beside a delegated Verifier
     ([ADR 0025](0025-any-hardware-rats-roles-not-cloud-adapters.md)), which
     appraises the chip under a policy of its own.
   - A floor that names no component, and a bulletin or a chip that is not in the
     table, are refused at start.
   - `identity` prints the policy of the verifier the daemon built, as
     `sev_snp_policy`.

### The settings of `sev_snp`

| Setting | Default | Meaning |
| --- | --- | --- |
| `accept_without` | none | the bulletins a chip is accepted without, as `AMD-SB-3059` |
| `tcb_floor` | the bulletins' | the operator's own version of the components it names, for every chip |
| `tcb_floor_by_variant` | none | the same for the chips of one variant |
| `accept_below_bulletin` | `false` | allows the two above to stand below the bulletins |
| `require_alias_check_complete` | where the bulletin names the line | `true` asks it of every chip, `false` of none |
| `require_mitigation_bits` | `true` | `false` asks for no bit of the vectors |
| `require_iommu_write_safe` | `false` | asks for the fix of AMD-SB-3016 |
| `require_smt_disallowed` | `false` | refuses a guest policy that allows SMT |
| `require_migrate_ma_disallowed` | `true` | `false` admits a guest with a migration agent |
| `require_page_swap_disable` | `false` | asks for `PAGE_SWAP_DISABLE` in the guest's policy |
| `chip_ids` | any chip | the ids of the chips admitted, as `identity` prints them; not for `aws-sev-snp`, whose report names no chip |

`min_reported_tcb` stands beside `sev_snp`: a floor on REPORTED_TCB read as one
number, asked first.

## Consequences

- A chip that lacks a fix is refused by default, on every cloud. The hosts of
  Google and Amazon on record show every fix the default asks for. Azure's newest
  lack four, AMD-SB-3037, AMD-SB-3038, AMD-SB-3059 and AMD-SB-3061; the template
  for Azure accepts those four by name (`deploy/azure/accept-without.txt`), and
  Azure's hosts on SNP firmware 0x17 are refused all the same.
- `acpctl provision --accept-without` writes the list into the configuration, and
  `acpctl tee prefetch` reads this host's chip under the policy its configuration
  names.
- The table ages. `make bulletins-fresh`, which the release workflow runs, refuses
  a table or a set of revocation lists read more than fourteen days before.
- On record: two Milan hosts admitted with their reports, and a release refused
  under a floor one above the chip ([C46](../../VERIFIABLE-CLAIMS.md#c46)). No
  Turin chip has been on record.

## Alternatives

- **The `validate` package of `go-sev-guest`.** It has the same checks, and a
  table is a smaller change than a dependency.
- **One number, as `min_reported_tcb`.** The order of the bytes is the layout's: a
  higher boot loader would clear a lower SNP firmware.
- **The floor from the VCEK's extensions.** The certificate has one TCB; the
  report has four, signed for this nonce.
- **A floor that follows AMD's page by itself.** AMD also withdraws values, so a
  person reads each change.
- **A time of grace after a bulletin.** The verifier cannot know what a cloud has
  brought to its hosts, and an admission made by a date is nobody's decision.
- **A `tcb_floor` passed over where it is below the bulletins.** One number means
  another thing on each line: what raises Turin's microcode by one would refuse
  every Genoa.
