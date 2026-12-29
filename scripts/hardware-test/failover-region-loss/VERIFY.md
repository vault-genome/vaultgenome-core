# failover-region-loss: check a record yourself

For a reporter, an editor or their technical reviewer. Part A needs a text editor
and a browser. Part B checks the signatures on your own computer. Part C runs the
whole drill again in your own cloud accounts.

The records are the folders of
[`runs/failover-region-loss`](https://github.com/vault-genome/evidence/tree/main/runs/failover-region-loss).
Claim [C35](../../../VERIFIABLE-CLAIMS.md#c35) stands on
[`20261016T210544Z`](https://github.com/vault-genome/evidence/tree/main/runs/failover-region-loss/20261016T210544Z).

## A. Read the record

About 15 minutes. The files are named as they stand in a run's folder.

| To see | Read |
| - | - |
| The whole run in one list, each line with the clock it comes from, then the intervals | `TIMELINE.txt`, or what [`timeline.py`](timeline.py) prints for the folder |
| The primary's last word: its number, its time, `status`, the newest generation sealed. The sentinel has signed it, and it carries the chip's SEV-SNP report (`attestation`) | `authority/last-heartbeat.json` |
| That the machine went dark, in Google's words: `TERMINATED`, Google's `lastStopTimestamp`, the deletion, and *was not found* | `operator/operator-destroy.txt`, `operator/gcp-audit-primary.json` |
| What it was doing: training generation 2, which was never sealed | `primary/steps.txt`, `primary/finetune-2.log` |
| What the operator had decided in advance: one standby, the proof it must show, no heartbeat for 15 s as the trigger, the gate required | `authority/failover-verify.txt`; the signed policy is `authority/failover-policy.json` |
| The decision and the release of the key: the trigger, when the heartbeat was last seen to rise, the genome chosen, where the key went, the times | `authority/report.json`; as signed events, `authority/audit-events.jsonl` |
| What the GPU's machine had to prove: the AMD chip's report (Genoa), the vTPM quote with its PCRs, NVIDIA's word on the H100 (`GH100`, driver, VBIOS) | `destination_detail` of the event `CROSS_CLOUD_ATTESTATION_VERIFIED`, and the standby's signed receipt in `destination/`. NVIDIA's tokens in it are JWTs, which any JWT decoder shows; the keys they are checked with are in `authority/cache-nras-jwks.json` |
| That the model came back right: 16 reference prompts sealed with it, the largest error, the tolerance, the verdict | `restore.gate` in `authority/report.json` |

Compare the times. The restore is confirmed before Google's audit log records the
end of the machine (`compute.instances.guestTerminate`): nobody had to tell the
authority that the primary was dead.

## B. Check the signatures

From a clone of this repository, with
[the records](https://github.com/vault-genome/evidence) cloned beside it; `<run>`
is the name of a run's folder:

```bash
R=../evidence/runs/failover-region-loss/<run>/authority
python3 -I tools/auditor/verify_audit.py --audit $R/xcc-audit.db --audit-pubkey $R/audit.pem --audit-kid sagvd-audit-demo
go run ./cmd/acpctl audit verify --audit $R/xcc-audit.db --audit-pubkey $R/audit.pem --audit-kid sagvd-audit-demo
```

The first command is the [auditor's tool](../../../tools/auditor/README.md), which
shares no code with the product and needs Python alone; the second is the
product's. Each recomputes the hash chain and checks every event's signature.
The tip they print must equal `audit_tip` in `report.json`.

`policy_sha256` in `report.json` ties the log to the policy the operator signed,
and the event `FAILOVER_DECIDED` carries it too, in base64. It is the SHA-256 of
`failover-policy.json` written with sorted keys and no spaces:

```bash
python3 -c 'import hashlib, json, sys; print(hashlib.sha256(json.dumps(json.load(open(sys.argv[1])), sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()).hexdigest())' $R/failover-policy.json
```

## C. Run it again

What it needs, what it costs and the command are in the
[README](README.md#what-it-needs).

## What the drill does not show

- The machine switched itself off. The sysrq trigger cuts it off at once, without
  a shutdown, the closest a guest can come to losing power, but it is no real
  outage. The deletion comes after the power-off, not before it.
- "The region" is one machine in us-central1. Nothing else there is touched, and
  the bucket is in europe-west4 on purpose, as a deployment keeps its copies
  outside the region they protect.
- The model is small, Qwen2.5-0.5B with a LoRA adapter. What has been measured
  with larger ones: [Known limits](../../../KNOWN_ISSUES.md#models).
- The operator's computer carried the hand-offs and copied the sealed bundles to
  the standby. In production that is a service.
- The intervals marked *across clocks* subtract one machine's clock from
  another's. Those of the report are each read on one clock.

How mature the software is: [Known limits](../../../KNOWN_ISSUES.md#maturity).
