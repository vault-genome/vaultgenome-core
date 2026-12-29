# veraison-live: the delegated verifier against a live Veraison

A daemon can leave the appraisal of its peer's Evidence to a RATS Verifier
([`tee.peer.verifier.mode: rats`](../../../docs/operator/runbooks/delegated-verifier.md)).
This kit takes that client, `tee.RATSVerifier`, through a whole session with
Veraison's verification service, on a report from a real AMD SEV-SNP guest of
Google Cloud. It needs no cloud and no special hardware.

## What it needs

- Go, as for the rest of the tree, `git` and `python3`.
- A running Veraison with its `sevsnp` scheme. It has AMD's Milan root as the
  trust anchor, and the launch measurement of
  [the report](../../../internal/shared/tee/testdata/veraison/) as a reference
  value.
- The root that Veraison's TLS certificate chains to, and a client certificate
  its verification API accepts.

| Variable | Default |
| --- | --- |
| `VG_VERAISON_URL` | `https://localhost:8443` |
| `VG_VERAISON_CA` | `certs/rootCA.crt` in `$BENCH_HOME/veraison` |
| `VG_VERAISON_CLIENT_CERT` | `$BENCH_HOME/tls/ca-gateway.crt` |
| `VG_VERAISON_CLIENT_KEY` | `$BENCH_HOME/tls/ca-gateway.key` |
| `BENCH_HOME` | `~/.attestation-bench`, where [`attestation-bench`](https://github.com/TWI-Unified-Model/attestation-bench) installs Veraison |

## Run it

```bash
scripts/hardware-test/veraison-live/run.sh
```

## What it does

The script runs one test, `TestRATSVerifier_LiveVeraison_GCPSEVSNPReport`
(`internal/shared/tee/rats_live_test.go`), which is skipped wherever
`VG_VERAISON_URL` is not set.

1. It opens a challenge-response session. The nonce is the report's
   REPORT_DATA: what the handshake derives for a live peer, and what Veraison
   compares the report with.
2. It posts the report, with the host's certificate table inside, in the JSON
   form the daemons send and under its media type.
3. It verifies the attestation result, an EAR, under the key Veraison publishes
   in its well-known document, and holds it to the session's nonce.
4. The result must say `affirming` for `SEVSNP`, with genuine hardware and
   encrypted memory. The measurement the client reads from the report must be
   the one it was given as the pin.

A good run ends with `PASS:`, what it has shown and the folder of its record.
`check.sh <record>` judges a record brought back earlier in the same way. It
asks that the test passed, that Veraison's signed answer affirms the chip and
its encrypted memory and is of this session, and that the client read the
expected measurement from the report by itself.

## Evidence files

`evidence/<UTC time>/` holds `metadata.txt` (the tree, Veraison's services, the
SHA-256 of the reference values it was given), `well-known.json`, `ear.jwt`
(the result as it was received), `summary.json`, `go-test.log` and
`sha256sums.txt`. The runs on record are in
[`runs/veraison-live`](https://github.com/vault-genome/evidence/tree/main/runs/veraison-live),
and claim [C30](../../../VERIFIABLE-CLAIMS.md#c30) stands on them.

The report is a captured one, so its challenge is not fresh, and on record
Veraison stood on the same computer. In the kit
[`gcp-sev-snp/returnpath-rats`](../gcp-sev-snp/returnpath-rats/README.md) a chip
answers a fresh challenge and the Verifier is another host: claim
[C31](../../../VERIFIABLE-CLAIMS.md#c31).
