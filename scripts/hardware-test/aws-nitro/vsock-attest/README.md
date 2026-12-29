# aws-nitro/vsock-attest: the attestation client inside the enclave

`vsock-attest` runs inside a Nitro enclave in production mode. It asks the Nitro
Security Module for an attestation document and sends it to the parent instance.
An enclave in production mode has no console, so the document leaves over vsock.
In debug mode there would be a console, but the hypervisor then sets PCR0, PCR1
and PCR2 to zero, and the document identifies no image.

## What it does

1. It reads 64 bytes from `/etc/vault-genome/report-data.bin`, which is part of
   the image: the SHA-512 of the build manifest.
2. It asks `/dev/nsm` for an attestation document with those bytes as
   `user_data`.
3. It connects to the parent (CID 3, port 5005, or the port in `VSOCK_PORT`) and
   sends the document's length in four bytes, big-endian, and then the document.
4. It exits, and the enclave ends with it.

[`vsock-receive.py`](../scripts/vsock-receive.py) is the other end: it runs on the
parent, waits up to 180 seconds for one connection and writes the document to a
file. Start it before the enclave.

## Build and run

The [kit](../README.md) does both: `02d-build-enclave-image-prod.sh` builds the
program and the enclave image and records the image's PCR0, PCR1 and PCR2, and
`02e-capture-attestation-prod.sh` starts the listener and the enclave and compares
the document's PCRs with those. To build the program alone, in this folder:

```bash
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 \
  go build -mod=readonly -trimpath -ldflags="-s -w" -o vsock-attest .
```

The result is one static program of about 2 MB. `go.mod` names the versions of Go and
of the two libraries it uses, and `go.sum` their hashes:

- `github.com/hf/nsm`, for the Nitro Security Module
- `github.com/mdlayher/vsock`, for vsock
