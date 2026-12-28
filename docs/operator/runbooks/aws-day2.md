# Day-2 Operations Runbook — AWS

What this repository has for AWS, and what to look at on an EC2 instance that
runs the daemons, on the first day and after it.

Disaster recovery is the same on every cloud:
[disaster_recovery.md](disaster_recovery.md).

---

## What there is for AWS

- **One button.** [`deploy/aws`](../../../deploy/aws/README.md) is a
  CloudFormation template that stands up one EC2 instance with AMD SEV-SNP from
  a signed release, and leaves `sagvd` and `acp-compute` running on it as
  `systemd` services.
- **By hand, on one host or two.** `acpctl provision --provider auto` on an
  `m6a`, `c6a` or `r6a` that was started with SEV-SNP enabled:
  [real-tee-aws-sev-snp.md](real-tee-aws-sev-snp.md).
- **Container images.** `deploy/compose/` runs the released images, signed by
  digest, on any Linux host ([README](../../../deploy/compose/README.md)).
- **A Nitro enclave as a destination.** `acp-bootstrap` runs in an enclave,
  seals its keys through AWS KMS, and takes a key that an authority on SEV-SNP
  releases to it (ADR 0035, ADR 0036; KNOWN_ISSUES 1 says what is proven of it).
  `sagvd` and `acp-compute` do not run in one.
- **What there is not.** The daemons write nothing to S3 or CloudWatch, and ask
  KMS from an enclave alone. No family here is of a confidential GPU on AWS.

---

## The first day

### 1. sagvd is alive and ready

The health listener (`health.listen_address`) is apart from the REST API
(`http_api.listen_address`, `127.0.0.1:9080`). It is at `127.0.0.1:9081` where
`acpctl provision` wrote the configuration, as the button does, and at
`127.0.0.1:9091` where the configuration names no address. On the host:

```bash
vg health                                  # after the button: both daemons, and their units
curl -fsS http://127.0.0.1:9081/healthz    # ok
curl -fsS http://127.0.0.1:9081/readyz     # ready — once the Return Path listener is bound
```

Both addresses answer in plain text; `/metrics` on the same listener serves
Prometheus text. The REST API answers 404 for `/healthz`.

If there is no answer:

- See that the process runs, and read what it said
  (`journalctl -u sagvd`, or `vg logs`). `sagvd` writes JSON lines to stderr and
  to no file. A start that failed is the line `sagvd: terminated with error`,
  whose `err` names the cause.
- Where you bound a listener beyond loopback, see that the security group lets
  your monitoring and operator hosts in. Beyond loopback the REST API needs a
  bearer token of at least 32 characters and the Return Path needs mutual TLS;
  `sagvd` does not start otherwise.

### 2. Workers are connected

- `sagvd` logs `sagvd session opened` for every handshake of the Return Path
  that was completed, and `sagvd_sessions_opened_total` rises.
- A worker that cannot connect logs `return-path cycle failed` with a growing
  `backoff_ms`. See that its `vault.address` reaches `sagvd`'s
  `vault.listen_address` (the security group), its mutual TLS files, and what
  each side pins of the other's chip.
- One that is refused for its chip is told the bulletins of AMD's that its
  report shows no fix for. The host is AWS's choice: stop and start the
  instance, and it moves to another
  ([deploy/aws](../../../deploy/aws/README.md#when-the-host-aws-chose-is-refused)).

### 3. Logs in CloudWatch, if you send them there

Send `sagvd`'s stderr with an agent of your own. Each line is a JSON object with
`time`, `level`, `msg` and, where something failed, `err`. Watch two levels.
`ERROR` is, for example, a message or an answer that did not verify, an audit log
or a job store that took no record, or a daemon that ended; a peer that was
refused, a job that failed and a release that was refused are `WARN`. A metric
filter for both is `{ ($.level = "ERROR") || ($.level = "WARN") }`; a query of
Logs Insights:

```
fields @timestamp, level, msg, err
| filter level in ["ERROR", "WARN"]
| sort @timestamp desc
| limit 50
```

---

## After it

- **Keys and trust.** [disaster_recovery.md](disaster_recovery.md), scenarios 1
  and 2, and [06](../06_cross_cloud_restore.md#rotating-what-you-trust). A
  change to a key file, `workers.registry_path`, a TLS file or the bearer token
  is read at the next start.
- **Restarts.** SIGTERM ends `sagvd` in order and wipes the keys it has in
  memory. A job that was waiting or running is admitted again at the next start
  where `queue.path` is set, as `acpctl provision` sets it (ADR 0026). Without
  it such a job is lost, and is submitted again by whoever sent it.
- **A stop and start of the instance** moves it to another host. The sealed key
  files open there again: the key they are sealed with is the same for every
  SEV-SNP guest of one launch measurement and guest policy on EC2 (KNOWN_ISSUES
  19).
- **Another release.** [08_upgrading.md](../08_upgrading.md).

---

## When something is wrong

1. Read the lines of `ERROR` and `WARN` (the query above). The ones that matter
   most are `sagvd integrity failure on wire`, `sagvd worker signature
   verification failed` and `sagvd return-path handshake failed`:
   [triage_table.md](../triage_table.md).
2. What cannot be mended goes to whoever is on call:
   [03_incident_response.md](../03_incident_response.md).

---

## Taking it down

```bash
deploy/aws/destroy.sh --region us-east-2       # the button's stack: the instance, its disk, the key pair, the security group
```

The kit of the Nitro captures has its own Terraform directory: `terraform
destroy` in `scripts/hardware-test/aws-nitro/terraform/`.

---

_Document history: 2026-09-14 — checked line by line against the code; 2026-12-26 — written anew: the button, the family `aws-sev-snp`, the released images, the enclave as a destination and the queue on disk have come since._
