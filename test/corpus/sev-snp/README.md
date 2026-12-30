# The SEV-SNP corpus

Every genuine AMD SEV-SNP attestation report on record at Vault Genome, for
any verifier to run: 107 reports from Milan and Genoa, versions 3 and 5,
firmware from SNP 0x17 to 0x1F. The VCEKs of 55 chips signed 98 of them; nine
are of Amazon EC2, signed by a VLEK, and name no chip.

The directory is whole on its own, and a tarball of it is the corpus.

| File | What it is |
| - | - |
| `manifest.tsv` | one row per report: id, product line (by CPUID), version, reported TCB, chip id, the files, the SHA-256 of the report, where its key came from, and `source`, where the report stands in [vault-genome/evidence](https://github.com/vault-genome/evidence) |
| `expected.tsv` | what every verifier must read from each report, taken from the raw bytes at the offsets of the specification (AMD 56860) with no verifier involved: version, guest SVN, policy, PLATFORM_INFO, VMPL, signature algorithm, the four TCBs, measurement, host data, report data, chip id, both mitigation vectors, both firmware versions, CPUID as FMS; and the verdict |
| `reports/` | the raw reports, 1184 bytes each |
| `vcek/` | the key each report verifies under, DER: the one kept beside the report, or AMD's by the chip id and TCB the report names. AMD's service issues a certificate afresh on every request, so one fetched again has other bytes; the corpus keeps the first |
| `chains/` | AMD's intermediate and root certificate for each product, as its service serves them |
| `SHA256SUMS` | the digests of all of the above |
| `build.py` | makes all of it from a checkout of the records; `--no-fetch` stays offline. The `differential` workflow holds the corpus to what it writes |

Nothing here is secret: a report and its certificates are what any verifier is
handed.

## Run your verifier against it

**Any language.** The [harness](../../../tools/corpus-harness/) runs a command
once per report and reads one JSON object from its standard output:

```bash
python3 -I tools/corpus-harness/run.py --corpus test/corpus/sev-snp \
  --cmd 'myverifier --report {report} --vcek {vcek} --chain {chain}' --mutants 8 --record run.json
```

**Go.** The corpus is part of the public
[conformance package](../../../pkg/teeconformance/):

```go
teeconformance.RunSEVSNPCorpus(t, "test/corpus/sev-snp", func(report, vcek, chain []byte) (teeconformance.SEVSNPReading, error) { … })
```

Every report must verify with the fields the corpus expects, and two mutants
of each, a byte of the measurement and a byte of the signature, must be
refused. The product runs it in `internal/shared/tee/sev_snp_corpus_test.go`.

What the product, Google's go-sev-guest and VirTEE's `snpguest` read from it:
[`readings/sev-snp`](https://github.com/vault-genome/evidence/tree/main/readings/sev-snp),
[C47](../../../VERIFIABLE-CLAIMS.md#c47).

## License

[Apache-2.0](LICENSE), like the harness and the conformance package, so that
any verifier can carry the corpus in its own tests. The product around them is
AGPL-3.0-or-later. AMD's certificates are AMD's.
