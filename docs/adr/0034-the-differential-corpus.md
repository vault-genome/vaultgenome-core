# ADR 0034 — The differential corpus

**Status:** Accepted, 2026-10-22.

## Context

The SEV-SNP verifier is written here from AMD's specification (56860). How it
reads a report — which bytes are which, what must be zero, what the signature
covers, how r and s lie in their slots — is one reading of one document, and a
second implementation by the same hands would read it the same way. Two readings
by others exist: Google's `go-sev-guest`, the library behind Google's own
tooling, and VirTEE's `snpguest`, the tool for guests that is written with AMD's
engineers. A second reading is worth what a test proves that runs both on the
same bytes.

## Decision

1. **The corpus is every genuine report on record.** `test/corpus/sev-snp/` holds
   the raw reports the hardware kits kept and the ones inside the restore receipts
   of the key release. Beside each is the certificate it verifies under and AMD's
   chain for its product. Today it is 107 reports:

   | | |
   | --- | --- |
   | From the kits' files | 66, nine of them of EC2, signed by a VLEK |
   | From the restore receipts | 41 |
   | Chips | 55; a report of EC2 names none |
   | Product lines, report versions | Milan and Genoa, 3 and 5 |
   | SNP firmware | 0x17 to 0x1f |

   `build.py` makes the corpus from a checkout of the
   [evidence repository](https://github.com/vault-genome/evidence) and keeps
   `SHA256SUMS` over it; CI holds the corpus to what it writes. `expected.tsv` has
   what every verifier must read from each report, taken from the raw bytes at the
   specification's offsets with no verifier involved.

2. **The second reading is Google's, in a Go module of its own.** `tools/oracle`
   depends on `go-sev-guest` v0.15.0. The product does not import it, its list of
   allowed dependencies is untouched, and nothing of it ships. VirTEE's `snpguest`
   0.10.0 is the third reading; it builds on Linux x86-64 only, and
   `VG_SNPGUEST` names it.

3. **One test calls all of them.** `internal/shared/tee/differential_test.go`
   (`make differential`, and the `differential` workflow on every push) requires
   of each report:

   - the product, `go-sev-guest` and `snpguest` verify it under the same
     certificates;
   - nineteen fields are equal between the product and `go-sev-guest`: version,
     guest SVN, policy, PLATFORM_INFO, VMPL, signature algorithm, the current,
     reported, committed and launch TCBs, the measurement, host data, report data,
     chip id, both mitigation vectors, both firmware versions, and the CPUID's
     family, model and stepping as one value; `snpguest` shows the same
     measurement and chip id;
   - of its 1184 mutants of one byte neither the product nor `go-sev-guest`
     verifies one. The stage of a refusal, at the parse or at the signature, may
     differ; the verdict may not.

4. **The parser refuses what the firmware never writes.** Three spans of the
   signature block are not under the signature: the 24 bytes above r and above s in
   their 72-byte slots, and the 368 bytes after s (offsets 0x2D0–0x2E7 and
   0x318–0x49F). A byte there that is not zero is refused at the parse
   (`sev report: reserved byte … of the signature block is not zero`). Without that
   rule a report nobody's firmware emitted would verify. A reserved byte inside the
   signed body is refused at the signature.

5. **The claim is narrow.** The readings agree on every report of the corpus, and
   no mutant of one byte verifies. Nothing is claimed for a report the corpus does
   not hold or for another family of TEE. Three readings of one specification can
   share a misreading.

6. **The audit log has an auditor's own verifier.** `tools/auditor/verify_audit.py`
   replays a log with nothing of the product in it, the standard library of Python
   alone. It reads the bbolt file as pages, encodes each event's canonical JSON as
   the daemons do, recomputes the SHA-256, follows the links from the first event
   or from a continued segment's `prev_tip_hex`, and checks the signatures. Ed25519
   and ECDSA P-384 are written out in the file; a log under ML-DSA-87 is reported
   as not verified by this tool, not as broken. A test runs it and
   `acpctl audit verify` on every log on record, on logs under each suite and on
   mutants, and requires the same verdict, count and tip.

7. **Any verifier can run the corpus.** `tools/corpus-harness/run.py` runs a
   command on every report, reads one JSON object from it, holds its fields to
   `expected.tsv`, and with `--mutants N` requires N mutants of each report
   refused. Adapters for `tools/oracle` and `snpguest` come with it. A verifier in
   Go calls `teeconformance.RunSEVSNPCorpus`, as the product does in
   `TestSEVSNPCorpus_ProductReading`. The corpus, the harness and the conformance
   package are under Apache-2.0
   ([ADR 0003](0003-agpl-commercial-dual-licensing.md)), so that any verifier can
   carry them in its own tests.

## Consequences

- A field, a verdict or an accepted mutant that differs is a red test. A synthetic
  report in a test keeps the reserved bytes of its signature block at zero.
- The corpus holds no report of a Turin chip. The auditor's tool does not read the
  restore receipts, and a tail cut off a log is invisible to it, as to every
  replay.
- The readings on record are in the evidence repository, for the
  [reports](https://github.com/vault-genome/evidence/tree/main/readings/sev-snp)
  ([C47](../../VERIFIABLE-CLAIMS.md#c47)) and for the
  [audit logs](https://github.com/vault-genome/evidence/tree/main/readings/audit)
  ([C48](../../VERIFIABLE-CLAIMS.md#c48)).
- The arithmetic of the [custodians'](0042-the-authority-is-a-set-of-custodians.md)
  key shares has a second reader of the same kind, `tools/keyshare`.

## Alternatives

- **A second implementation of the report written here.** The same hands read the
  same specification. For the audit log, where no other implementation exists, an
  auditor's small verifier is the point.
- **`go-sev-guest` inside the product.** What the product trusts stays the
  standard library, and it needs none of this at run time.
- **Veraison as the only second reading.** It appraises as a service with a scheme
  of its own ([ADR 0025](0025-any-hardware-rats-roles-not-cloud-adapters.md)); a
  library reads every report in seconds.
