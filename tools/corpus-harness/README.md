# The corpus harness

Holds any SEV-SNP verifier, given as a command, to the
[corpus](../../test/corpus/sev-snp/) of genuine reports. It runs the command
once per report with the report, the key it verifies under and AMD's chain for
its product, and reads one JSON object from standard output. With
`--mutants N` it flips N bytes of each report, spread over the signed body and
the signature, and requires every one refused. The exit is 0 when every report
verified as expected and every mutant was refused. The standard library only.

```bash
go build -C tools/oracle -o /tmp/oracle .
python3 -I tools/corpus-harness/run.py --corpus test/corpus/sev-snp --mutants 8 --record /tmp/harness-oracle.json \
  --cmd 'python3 -I tools/corpus-harness/adapters/oracle.py --oracle /tmp/oracle --report {report} --vcek {vcek} --chain {chain}'
python3 -I tools/corpus-harness/run.py --corpus test/corpus/sev-snp --mutants 8 --record /tmp/harness-snpguest.json \
  --cmd 'python3 -I tools/corpus-harness/adapters/snpguest.py --snpguest ~/.cargo/bin/snpguest --report {report} --vcek {vcek} --chain {chain}'
```

The JSON the verifier prints: `verified` (true or false, required), and any of
`measurement_hex`, `chip_id_hex`, `report_data_hex`, `host_data_hex`,
`version`, `policy`, `platform_info`, `reported_tcb`, `current_tcb`,
`committed_tcb`, `launch_tcb`, numbers as integers or `0x…` strings. Each
field given is held to `expected.tsv`.

Two adapters show the shape: `adapters/oracle.py` for Google's go-sev-guest
(`tools/oracle`), and `adapters/snpguest.py` for VirTEE's `snpguest` (Linux
x86-64), which reads the measurement and the chip id.

[Apache-2.0](LICENSE), as the corpus and the
[conformance package](../../pkg/teeconformance/) are.
