# Day-2 operations on AWS

What there is for AWS, and what to look at on an EC2 instance that runs the
daemons. Disaster recovery is the same on every cloud:
[disaster_recovery.md](disaster_recovery.md).

## What there is

| Way | What it gives |
| --- | --- |
| [`deploy/aws`](../../../deploy/aws/README.md) | one button: a CloudFormation template that stands up one EC2 instance with AMD SEV-SNP from a signed release, with both daemons as `systemd` services |
| `acpctl provision --provider auto` | the same by hand, on one host or two, on an `m6a`, `c6a` or `r6a` started with SEV-SNP enabled: [real-tee-aws-sev-snp.md](real-tee-aws-sev-snp.md) |
| [`deploy/compose`](../../../deploy/compose/README.md) | the released container images, signed by digest, on any Linux host |
| `acp-bootstrap` in a Nitro enclave | a destination that seals its keys through AWS KMS and takes a key from an authority on SEV-SNP ([ADR 0036](../../adr/0036-the-nitro-enclave-as-a-key-release-destination.md)). `sagvd` and `acp-compute` do not run in one |

The daemons write nothing to S3 or CloudWatch, and ask KMS from an enclave
alone. No family covers a confidential GPU on AWS. The limits:
[KNOWN_ISSUES.md](../../../KNOWN_ISSUES.md#chips-and-clouds).

## sagvd is alive and ready

The health listener (`health.listen_address`) is apart from the REST API
(`http_api.listen_address`, `127.0.0.1:9080`). It is at `127.0.0.1:9081` where
`acpctl provision` or the button wrote the configuration, and at
`127.0.0.1:9091` where the configuration names no address. On the host:

```bash
vg health                                  # after the button: both daemons, and their units
curl -fsS http://127.0.0.1:9081/healthz    # ok
curl -fsS http://127.0.0.1:9081/readyz     # ready — once the Return Path listener is bound
```

`/metrics` on the same listener serves Prometheus text. The REST API answers 404
for `/healthz`.

If there is no answer, read what the process said: `journalctl -u sagvd`, or
`vg logs`. `sagvd` writes JSON lines to stderr and to no file; a start that
failed is the line `sagvd: terminated with error`, whose `err` names the cause.
Where a listener is bound beyond loopback, the security group must let your
hosts in, the REST API needs a bearer token of at least 32 characters, and the
Return Path needs mutual TLS; `sagvd` does not start without the two.

## Workers are connected

`sagvd` logs `sagvd session opened` for each completed handshake, and
`sagvd_sessions_opened_total` rises.

- A worker that cannot connect logs `return-path cycle failed` with a growing
  `backoff_ms`. See that its `vault.address` reaches `sagvd`'s
  `vault.listen_address`, its mutual TLS files, and what each side pins of the
  other's chip.
- A worker that is refused for its chip is told which of AMD's bulletins its
  report shows no fix for. Stop and start the instance: it moves to another host
  ([deploy/aws](../../../deploy/aws/README.md#when-the-host-aws-chose-is-refused)).

## Logs in CloudWatch

Send `sagvd`'s stderr with an agent of your own. Each line is a JSON object with
`time`, `level`, `msg` and, where something failed, `err`. Watch `ERROR` and
`WARN`; a peer refused, a job failed and a release refused are `WARN`. A metric
filter for both is `{ ($.level = "ERROR") || ($.level = "WARN") }`; a query of
Logs Insights:

```
fields @timestamp, level, msg, err
| filter level in ["ERROR", "WARN"]
| sort @timestamp desc
| limit 50
```

Look each line up in [triage_table.md](../triage_table.md).
`sagvd integrity failure on wire`, `sagvd worker signature verification failed`
and `sagvd return-path handshake failed` matter most. What cannot be mended goes
to whoever is on call: [03_incident_response.md](../03_incident_response.md).

## After the first day

- Keys and trust: [disaster_recovery.md](disaster_recovery.md), scenarios 1 and
  2, and [06](../06_cross_cloud_restore.md#rotating-what-you-trust). A change to
  a key file, `workers.registry_path`, a TLS file or the bearer token is read at
  the next start.
- A restart: SIGTERM ends `sagvd` in order and wipes the keys in memory. A job
  that waited or ran is admitted again at the next start where `queue.path` is
  set, as `acpctl provision` sets it; without it the job is lost, and whoever
  sent it sends it again.
- A stop and start of the instance moves it to another host. The sealed key
  files open there: on EC2 their key is the same for every SEV-SNP guest of one
  launch measurement and guest policy.
- Another release: [08_upgrading.md](../08_upgrading.md).

## Taking it down

```bash
deploy/aws/destroy.sh --region us-east-2       # the button's stack: the instance, its disk, the key pair, the security group
```

The kit of the Nitro captures: `terraform destroy` in
`scripts/hardware-test/aws-nitro/terraform/`.
