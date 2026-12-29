# AWS EC2 on AMD SEV-SNP (`aws-sev-snp`)

An `m6a`, `c6a` or `r6a` instance started with
`--cpu-options AmdSevSnp=enabled`, in US East (Ohio) or Europe (Ireland), runs
the daemons as the family `aws-sev-snp`
([ADR 0038](../../adr/0038-ec2-sev-snp-under-a-vlek.md)). The report comes
through configfs-tsm and is held to AMD's root and bulletins as on Compute
Engine. What differs:

| | Compute Engine (`gcp-sev-snp`) | EC2 (`aws-sev-snp`) |
|---|---|---|
| The report's signer | the chip's VCEK, from AMD KDS by CHIP_ID and TCB | the provider's VLEK (FLAGS.SIGNING_KEY = 1). The host shows it beside the report, and the Evidence carries it |
| The chain | ASK + ARK (`/vcek/v1/<product>/cert_chain`) | ASVK + ARK (`/vlek/v1/<product>/cert_chain`): `acpctl tee fetch-amd-chain --signer vlek` |
| The machine's identity | CHIP_ID, pinned in `sev_snp.chip_ids` | none: CHIP_ID is zero. The policy pins the provider, by the VLEK's CSP_ID (`tee.peer.csp_ids`, such as `CN=cc-us-east-2.amazonaws.com`). REPORT_ID, new at each boot, is on the record |
| The launch measurement | Google's UEFI per vCPU count | AWS's published UEFI per vCPU count, which you can compute (§3) |
| The sealing key | one machine's | the fleet's: a file opens on any EC2 SEV-SNP guest of the same launch measurement and guest policy, so it survives a stop and start |
| A vTPM | with `gcp-sev-snp-vtpm` | none: `tee.sealer` `tpm2` and `both` are refused |

## 1. The instance

```bash
AMI=$(aws ssm get-parameter --region us-east-2 --name /aws/service/canonical/ubuntu/server/24.04/stable/current/amd64/hvm/ebs-gp3/ami-id --query Parameter.Value --output text)
aws ec2 run-instances --region us-east-2 --image-id "$AMI" --instance-type m6a.xlarge --cpu-options AmdSevSnp=enabled \
  --key-name <your key pair> --security-group-ids <ssh from your address> --associate-public-ip-address
```

The guest needs configfs-tsm (Linux 6.7 or later) and the sev-guest driver.
Ubuntu 24.04 has them; Amazon Linux 2023 needs its kernel-6.12 variant. On the
guest:

```bash
sudo mount -t configfs none /sys/kernel/config 2>/dev/null; ls /sys/kernel/config/tsm/report   # present
cat /sys/class/dmi/id/sys_vendor                                                             # Amazon EC2
```

From these two facts `tee.provider: auto` resolves to `aws-sev-snp`. If the
report on such a host is signed by a VCEK, the daemon does not start.

## 2. One command

```bash
acpctl provision --out /etc/vaultgenome --bin-dir /opt/vaultgenome/bin --provider auto --fetch-amd-chain milan \
  --door-python /opt/vaultgenome/venv/bin/python3 --base-model /opt/vaultgenome/base --worker-package /opt/vaultgenome/worker/genome
```

`--fetch-amd-chain milan` fetches the VLEK chain here. `provision.json` records
the chain (`amd-milan-vlek-cert_chain.pem`), each side's `vlek_csp_id`, the
sealer (`sev-snp-derived-key`) and the measurements, and each side's
configuration pins the other's measurement and provider (`tee.peer.csp_ids`). On
two hosts the worker's bundle carries the authority's CSP_ID and `join` pins it;
`pin-worker` pins the worker's, from its `acp-compute-identity.json`.

Where `csp_ids` is not set, as in a configuration written by hand or by a
release before 0.16.0, a daemon accepts any VLEK that chains to AMD's root and
records whose it was. `identity` prints `aws_sev_snp.csp_id` for the pin.

At start the daemons refuse in an `aws-sev-snp` configuration:
`sev_snp.chip_ids`; `vcek_cache_dir` and `amd_kds_url`; a VCEK (ASK) chain in
`amd_cert_chain_path`; `tee.sealer` `tpm2` or `both`; and a delegated
`tee.peer.verifier`.

## 3. The launch measurement, computed

The chip reports [AWS's published UEFI](https://github.com/aws/uefi), measured
for the instance's vCPU count. Check the pin that `provision` took from the
first report against the publication:

```bash
curl -fsSLO https://github.com/aws/uefi/releases/download/20260814/ovmf_img.fd
sha256sum ovmf_img.fd        # 67aaae01a6f4245cc071e008859b00ea2b5c05824362c41d165c3b4751372bc9 (release 20260814)
pip install sev-snp-measure==0.0.13
sev-snp-measure --mode snp --vcpus 4 --vmm-type ec2 --ovmf ovmf_img.fd    # m6a.xlarge: 1d8ee9bae96e2b88…
sev-snp-measure --mode snp --vcpus 2 --vmm-type ec2 --ovmf ovmf_img.fd    # m6a.large:  7a89cceaaba0bbdd…
```

A new release of AWS's UEFI is a new measurement: compute it from the new binary
and add it to the policy before the fleet moves. The operating system on the
disk is not in the measurement, and there is no vTPM here to pin the boot with.

## 4. What the record says

The admission (`TRUST_EVALUATED`, `peer_detail.sev_snp`) carries the chip's TCB
and the floors it was held to, `signing_key: vlek`, `report_id_hex`,
`chip_id_hex` (all zero), and `vlek` with `csp_id`, `product_name`, `tcb`,
`not_before`, `not_after` and `sha256`.

## 5. Day 2

- A stop and start moves the instance to another host, and the key files open
  there. A reboot keeps the host.
- The VLEK is valid to a date (`peer_detail.sev_snp.vlek.not_after` on the
  record, `aws_sev_snp.vlek_not_after` in `identity`). AWS loads a new one
  before then, and nothing changes on your side: the policy pins the provider,
  not the certificate.
- New AMD firmware or microcode is a new VLEK from AWS and a new reported TCB,
  held to the same floors.
- Another region is another CSP_ID (`CN=cc-<region>.amazonaws.com`). Add it to
  `csp_ids` before a peer there is admitted.

The kit [`aws-sev-snp`](../../../scripts/hardware-test/aws-sev-snp/README.md)
(`run.sh [region] [instance-type]`) does all of this on a fresh instance, checks
it, and takes the instance down ([C58](../../../VERIFIABLE-CLAIMS.md#c58)).
