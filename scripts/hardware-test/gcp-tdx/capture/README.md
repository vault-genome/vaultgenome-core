# gcp-tdx/capture: a genuine quote of an Intel Trust Domain

The kit takes two TDX quotes from a Google Cloud Confidential VM, each over a
nonce of the kit's own, and fetches the documents Intel publishes to judge them.
The TDX verifier is tested against such a capture, offline
([C15](../../../../VERIFIABLE-CLAIMS.md#c15)). Everything captured is public: no
key, seed or token is made or kept.

## What it needs

- A Google Cloud project with the Compute and Storage APIs on and room for one
  `c3-standard-4` Confidential VM (Intel TDX), for about five minutes.
- `gcloud`, signed in; `python3`, `openssl` and a way to Intel's PCS.

## Run it

```bash
scripts/hardware-test/gcp-tdx/capture/run.sh <gcp-project> [zone]
```

The zone is `us-central1-a` unless given.

## What it does

1. Boots the VM. Its startup script asks the kernel for a quote through
   `/sys/kernel/config/tsm/report` (provider `tdx_guest`), twice with different
   nonces. The 64 bytes of a nonce are a SHA-256 and then 32 zero bytes, the
   form the daemons use.
2. Records what the guest sees of itself: the kernel, its messages, the device,
   the CPU flags.
3. `pcs_fetch.py` takes the PCK certificate chain out of the first quote, reads
   the FMSPC in it and fetches from Intel the TCB info, the QE identity, the
   Intel SGX Root CA and the revocation lists.
4. Deletes the VM and the bucket, also when a step has failed.

## Evidence files

The kit writes to `evidence/<stamp>/`, which git leaves out. The runs kept are
in [`runs/gcp-tdx/capture`](https://github.com/vault-genome/evidence/tree/main/runs/gcp-tdx/capture).

| | |
| - | - |
| `q1.quote.bin`, `q2.quote.bin` | the two quotes |
| `q1.layout.txt` | the first quote read by the offsets of the specification |
| `q1.meta.txt` | the nonce of the first quote and the sizes |
| `tcb-info.json`, `qe-identity.json` | Intel's word on the platform and on the Quoting Enclave, with their issuer chains |
| `intel-sgx-root-ca.pem`, `pcs.json` | Intel's root, and what was fetched from where |

The capture is whole when the kit prints a line that begins with `evidence:`.
REPORTDATA carries the nonce of each quote. MRTD and the RTMRs are the same in
both, and hold until the guest boots another kernel, initrd or command line, which is
what a pin needs.

## The tests

[`test/captures`](../../../../test/captures/README.md) holds the quotes and
documents of one capture, and
[`gcp_tdx_test.go`](../../../../internal/shared/tee/gcp_tdx_test.go) reads them
there:

```bash
go test -count=1 -run 'GCPTDX|TDX' ./internal/shared/tee/
```

The genuine quote verifies under Intel's root. It is refused under another root,
with the DEBUG bit set, with a byte of the TD report changed, with another nonce
and with a measurement that is not on the list. An edited or expired document of
Intel's, or an old cache without a network, is refused too.
