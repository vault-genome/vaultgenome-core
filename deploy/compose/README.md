# Local deployment with Docker Compose

The authority `sagvd` and one worker `acp-compute` on your computer, with every
channel authenticated as in a real deployment. The TEE is the simulated one, so the
pair runs on any machine and proves nothing about its chip. For AMD SEV-SNP see the
[runbook](../../docs/operator/runbooks/real-tee-sev-snp.md).

| Channel | What protects it |
|---|---|
| Worker → `sagvd`, the Return Path (`9443`) | mutual TLS 1.3 against a private CA, then a handshake over TEE evidence against the pinned key and measurement of the worker. Each part of a job is sealed under the session key |
| You → the REST API (`9080`) | a bearer token, compared in constant time |
| Health and metrics (`9091`, `9092`) | read-only, published on loopback only |

`sagvd` does not start where a listener that the network can reach would be
unauthenticated: a Return Path over plain TCP, or a REST API without a token, on an
address other than loopback.

## Run it

From the root of the repository:

```
make build         # acpctl seals the demo genome
make demo-certs    # make the keys and certificates in deploy/compose/secrets with acp-keygen
make demo-genome   # fine-tune a tiny model, seal its genome into deploy/compose/genomes
make demo-up       # docker compose build + up, wait for sagvd /readyz
make demo-submit   # POST /v1/jobs naming the genome, poll the gate's verdict
make demo-down     # stop and remove
```

`make demo-test` probes both services and then runs the same round trip. The keys are
made once: `make demo-up` goes on with those that are there, and
`make demo-certs-force` makes new ones for a pair that is down.

`make demo-genome` builds a tiny random model and downloads nothing, but it needs the
worker's runtime on your computer. On Linux x86_64 with CPython 3.12 install it from
the hash-pinned locks, as CI, the images and the kits do:

```
python -m pip install --require-hashes --only-binary=:all: --index-url https://pypi.org/simple -r workers/genome/requirements-ci.lock
python -m pip install --require-hashes --only-binary=:all: --no-deps --index-url https://download.pytorch.org/whl/cpu -r workers/genome/requirements-torch-cpu.lock
```

Those wheels do not fit another platform, such as macOS. There, take the pins:

```
pip install --index-url https://download.pytorch.org/whl/cpu torch==2.14.1
pip install -r workers/genome/requirements.txt
```

To restore a model of your own, seal its genome with
`acpctl genome seal --content-dir` into `genomes/`, and mount its base directory into
the worker with `ACP_BASE_MODEL=/path/to/base`.

A genome sealed on the runtime of the worker's image comes back `EXACT`. One sealed
elsewhere comes back `EQUIVALENT`, with the error measured, or `FAIL`
([ADR 0013](../../docs/adr/0013-worker-restores-the-genome.md)).

## Run the released images instead of building

The images of a release are on `ghcr.io`, signed by digest
([supply chain](../../docs/security/supply_chain.md)). Beside `sagvd` and
`acp-compute` there are `sagvd-fips` and `acp-compute-fips`, the same images over the
programs built on the certified Go Cryptographic Module
([ADR 0030](../../docs/adr/0030-the-fips-140-3-build.md)), with the program at the same
path. Take the digests from the release's `images-<tag>.txt`, which you verify first
like any file of the release. Then verify each image, and name it in an override file:

```
cosign verify ghcr.io/vault-genome/sagvd@sha256:… \
  --certificate-identity-regexp '^https://github\.com/vault-genome/vaultgenome-core/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

```yaml
# deploy/compose/docker-compose.release.yml
services:
  sagvd:
    image: ghcr.io/vault-genome/sagvd@sha256:…
    build: !reset null
  acp-compute:
    image: ghcr.io/vault-genome/acp-compute@sha256:…
    build: !reset null
```

In `deploy/compose`, make the folder of the audit log with `mkdir -p audit` before the
first start, then:

```
ACP_USER="$(id -u):$(id -g)" docker compose -f docker-compose.yml -f docker-compose.release.yml up
```

The keys, the certificates, the genome and the mounts stay as they are.

### On an AMD SEV-SNP machine

An image carries the daemon, and the TEE is the host's. On a SEV-SNP guest at Google
Cloud (Ubuntu 24.04, Docker 29) a container reaches the chip with all four of these:

| What | Why |
|---|---|
| `-v /sys/kernel/config:/sys/kernel/config:rw` | the whole `configfs`, read-write; a bind of `/sys/kernel/config/tsm` alone does not mount |
| `--security-opt apparmor=unconfined` | Docker's `docker-default` profile denies every write under `/sys`, and a request for a report is a `mkdir` there |
| `--device /dev/sev-guest --device /dev/tpmrm0` | the devices |
| `--user 0:0` | the images run as `nonroot`, but `configfs` makes the files of a request owned by root, so another user can make the directory and cannot write `inblob`. A `chown` on the host does not change it |

The kit [`release-deploy-images`](../../scripts/hardware-test/release-deploy-images/README.md)
runs the Return Path this way from the released images. They serve `gcp-sev-snp`. The
families that use a vTPM (`gcp-sev-snp-vtpm`, `gcp-tdx`, `azure-sev-snp`,
`azure-cgpu`) call `tpm2-tools`, which the images do not carry: run those from the
released programs on the host.

## The keys

`acp-keygen`, a program of the release too, writes:

```
secrets/
  shared/
    sealing.key               32 B AES-256 session sealing key (pre-shared)
    workers.json              worker signing registry consumed by sagvd
    tls/ca.crt                private CA certificate (the CA key is never written)
  sagvd/
    tee_seed                  32 B Ed25519 seed (vault simulated TEE)
    authority_signing_seed    authority signing key file (Ed25519 seed; another suite with -signature-suite, ADR 0031)
    audit_signing_seed        audit signing key file (Ed25519 seed; another suite with -signature-suite)
    peer_worker_pubkey        pinned worker TEE public key
    peer_worker_measurement   pinned worker workload measurement
    api_token                 REST API bearer token (64 hex chars)
    tls/server.crt|.key       Return Path server certificate (sagvd, localhost, 127.0.0.1, ::1)
  acp-compute/
    tee_seed                  32 B Ed25519 seed (worker simulated TEE)
    worker_signing_seed       worker signing key file (Ed25519 seed; another suite with -signature-suite)
    peer_vault_pubkey         pinned vault TEE public key
    peer_vault_measurement    pinned vault workload measurement
    tls/client.crt|.key       Return Path client certificate
```

- git and Docker ignore `secrets/`, `genomes/` (the sealed bundles and their key
  files), `models/` (the base model) and `audit/`. The last holds the audit log of the
  Return Path and the store of jobs, `sagvd-jobs.db`, from which `sagvd` takes up again
  after a restart what was queued or in flight
  ([ADR 0026](../../docs/adr/0026-the-job-queue-on-disk.md)).
- `acp-keygen` writes over an existing tree only with `-force`. New keys under a
  running pair break it: sealed material does not open, evidence does not match its
  pin, TLS does not verify.
- The files have mode 0644 here. A real deployment takes its keys from
  `acpctl provision`, sealed to the host, or from a secrets manager.
- A genome's key file has mode 0600, as `acpctl genome seal` writes it, and `sagvd`
  refuses one that other users can read. So the containers run as whoever starts them:
  the make targets set `ACP_USER` to your user and group. Without it a container runs
  as uid 65532, the images' own, which on Linux can neither read that key nor write
  into `audit/`.
- The workload descriptors `sagvd-phase1-demo-v1` and `acp-compute-phase1-demo-v1` have
  to be the same in the two `config.json` files and in `cmd/acp-keygen/main.go`: the
  peers' measurements are SHA-256 of these strings.

## What a job does

`submit_job.sh` posts the names of a bundle and of its key file to `POST /v1/jobs`,
with the token of `secrets/sagvd/api_token`:

```json
{"genome": {"bundle": "gen-0.genome", "key_file": "gen-0.key"}}
```

`sagvd` opens the genome in memory and gives its model side, sealed, to the worker that
has proved its pinned key. The worker runs the door,
`python3 -m vg_genome door --stdin-genome --base /models/base`: it checks the base model
against the genome's manifest, applies the adapter and computes the model's outputs at
the reference tokens. Nothing of the genome touches the worker's disk. `sagvd` holds the
outputs to the genome's references and signs the release decision. A model that misses
them fails the job with `gate_failed`; the refusal is signed too, and the answer is not
given out. [The nine stages](../../docs/operator/02_recovery_flow.md) have each step, and
`GET /v1/jobs/{id}` shows them with every signed artifact
([REST API](../../docs/reference/api.md)).

Every decision is in `audit/returnpath-audit.db`, signed and linked to the one before,
ahead of its effect. The daemon holds the file while it runs. Take its public key, stop
the pair, and read the log:

```bash
docker compose -f deploy/compose/docker-compose.yml exec sagvd sagvd identity -config /etc/acp/config/sagvd.json | jq -r .audit_public_key_pem > audit.pem
make demo-down
./bin/acpctl audit verify --audit deploy/compose/audit/returnpath-audit.db --audit-pubkey audit.pem --audit-kid sagvd-audit-demo
./bin/acpctl audit query  --audit deploy/compose/audit/returnpath-audit.db --limit 0 --json | jq .
```

## What CI runs of it

The `images` workflow follows this page whenever an image, its base, the worker's
runtime or this folder changes: both images are built, the genome is sealed and comes
back `EXACT`, and the audit log verifies. Then the images a release makes
(`deploy/image`) take the place of these two by an override file, and do the same.
[`test/integration`](../../test/integration) (sub-check 06 of the gate) runs the same
programs, keys and configurations on every change, with what has to be refused: a
genome that misses its references, REST calls with no token or a wrong one (401) or
with a wrong genome key (403), a client without a trusted certificate, a worker with a
foreign TEE key, and a start with an open listener.

## When something is wrong

| Look at | For |
|---|---|
| `docker logs acp-sagvd` | the class of the error: `structural` is a bad configuration, `authority` a peer that is not the pinned one (usually a stale `secrets/`), `integrity` a wrong sealing key. `sagvd TLS handshake failed` is a problem with a certificate |
| `docker logs acp-worker` | `return-path cycle failed` with its class. The first dial can come before `sagvd` listens, and the next one succeeds. A job rejected with `door_failed` carries the door's message: `base model does not match the genome's manifest` means that `/models/base` is not the model the genome names |
| `GET /v1/jobs/{id}` on `127.0.0.1:9080`, under `gate` | the verdict of a finished job, and every door that was tried |
| `/readyz` on `127.0.0.1:9091` and `127.0.0.1:9092` | `sagvd` is ready once it has started; the worker is ready after its first successful job, and until then its `/healthz` answers |
| `/metrics` on `127.0.0.1:9091` | `sagvd_handshake_failures_total` by `phase`, `tls` or `handshake`: which layer refused a peer |

## Files

- `docker-compose.yml`: the services, the network, the mounts, and the hardening: a
  read-only root file system, no new privileges, every capability dropped
- `sagvd/Dockerfile`: `golang:1.27.5-alpine` builds, `distroless/static-debian12:nonroot`
  runs
- `acp-compute/Dockerfile`: the same builder, and `python:3.12-slim-bookworm` with the pinned
  CPU torch and `vg_genome`, for the worker needs a door
- `sagvd/config.json`, `acp-compute/config.json`: the configurations inside
- `scripts/make_genome.sh`, `scripts/submit_job.sh`: what the make targets run; the
  second needs `curl` and `jq`
