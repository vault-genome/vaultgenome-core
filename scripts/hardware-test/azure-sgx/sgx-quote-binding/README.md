# azure-sgx/sgx-quote-binding: an SGX quote over 64 bytes of your choice

An SGX quote carries 64 bytes of the caller's, REPORT_DATA. This package has the
chip sign a quote over exactly the 64 bytes given, and verifies such a quote with
Intel's library. The [kit](../README.md) uses it to bind a manifest of what was
sealed to the machine that sealed it. There REPORT_DATA is the SHA-256 of the manifest,
followed by 32 zero bytes, the form that Microsoft Azure Attestation checks.

`oeutil generate-evidence` of Open Enclave 0.19 cannot do this: it has no option
for the caller's bytes, and `oe_get_evidence` fills REPORT_DATA with a hash of its
own. The enclave here calls `oe_get_report`, which passes the 64 bytes to the chip
as they are.

## What is in it

| File | What it is |
| --- | --- |
| `binding.edl` | the enclave's one call: 64 bytes in, a report out |
| `enc/enc.c` | the enclave |
| `enc/enc.conf` | its signing configuration: a release enclave (`Debug=0`), product 1, security version 1 |
| `host/host.c` | the host program: reads the bytes, calls the enclave, writes the quote |
| `host/verify-quote.c` | the verifier, on Intel's `libsgx-dcap-quote-verify` |

## Build

`02b-cryptographic-attestation.sh` of the kit does this on the VM. By hand, on a
DCsv3 VM prepared by `01-bootstrap-vm.sh`, run `make` in this folder. It makes:

| Program | What it is |
| --- | --- |
| `binding_enc.signed` | the signed enclave. Its MRENCLAVE identifies the code; its MRSIGNER is of the key that `make` creates |
| `binding_host` | the host program |
| `verify_quote` | the verifier |

## Make a quote and verify it

Log in again after the bootstrap, or run `export SGX_AESM_ADDR=1` first: the group that
may use the chip's provisioning device holds from the next login.

```bash
# 64 bytes: the manifest's SHA-256, then 32 zero bytes
{ sha256sum manifest.json | awk '{print $1}' | tr -d '\n'; printf '%064d' 0; } | xxd -r -p > report-data.bin

./binding_host binding_enc.signed report-data.bin quote.bin
./verify_quote quote.bin report-data.bin
```

`binding_host` writes the quote, `quote.bin`, and the same in Open Enclave's
wrapping, `quote.bin.oe`, which `oeverify` reads as a second verifier. Any 64 bytes
will do as `report-data.bin`.

`verify_quote` prints what the quote says (MRENCLAVE, MRSIGNER, the product and
its security version, REPORT_DATA), whether REPORT_DATA is the expected one, and
what `sgx_qv_verify_quote()` says of the chain to the Intel SGX Root CA. Its exit
status:

| Status | What it means |
| --- | --- |
| 0 | the chain is valid, and REPORT_DATA is the expected one |
| 1 | the arguments or the files are wrong |
| 2 | the chain is not valid |
| 3 | REPORT_DATA is not the expected one |

The TCB status Intel gives the platform is printed too, for example
`SW_HARDENING_NEEDED` or `OUT_OF_DATE`. It does not change the exit status.
