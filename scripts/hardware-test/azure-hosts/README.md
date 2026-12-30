# azure-hosts: the firmware of the hosts Azure gives, by datacenter

The host of a Confidential VM is Azure's choice, and the firmware of its hosts is not
the same: the verifier takes a chip that shows the fixes AMD has published and refuses
one that does not ([the chip Azure gives](../../../deploy/azure/README.md#the-chip-azure-gives)).
This kit makes small VMs on AMD SEV-SNP in the zones you name, has each read the report
of its chip, and says which firmware stands in which datacenter. Where one datacenter of
a region has the newer hosts, name its zone to `deploy.sh --zone`.

## What it needs

- `az`, signed in to a subscription with two vCPUs of quota for each VM; the family
  `standardDCASv5Family` starts at 16 in a region
- `python3` and `ssh-keygen`
- about three minutes

## Run it

```bash
scripts/hardware-test/azure-hosts/run.sh                                        # westeurope:1=3,2=3,3=2
scripts/hardware-test/azure-hosts/run.sh westeurope:1=8 eastus:1=4,3=4          # REGION:ZONE=N[,ZONE=N...]
```

| Variable | Default | What it sets |
| --- | --- | --- |
| `VG_AZ_SIZE` | `Standard_DC2as_v5` | the size of the VMs |

## What it does

1. For each region it makes a resource group and a network, and in each zone as many VMs
   as you ask for, side by side. All VMs of a region stand at one time. None has a public
   address, and nobody logs in.
2. Azure's agent runs [`guest.sh`](guest.sh) on each VM. It reads the report of the chip
   out of the vTPM, where Azure's paravisor keeps it, and prints it.
3. It writes a line for each VM and counts them by datacenter and firmware. A
   subscription numbers the zones its own way, so the record has the datacenter's name
   beside the number.
4. The resource groups are deleted, after a failure too.

A run ends with status 0 when every VM gave its report, and names the folder of its
record. A run that fails keeps its files outside the tree, in
`$HOME/.cache/vaultgenome/azure-hosts` unless `VG_E2E_RAW_DIR` names another folder; one
that ends with 4 may have left a resource group, and says which.

## Evidence files

`evidence/<UTC time>/` holds:

- `hosts.tsv`: a line for each VM, with the datacenter, the zone's number, the product
  line of the chip, its SNP firmware and microcode as the report has them (REPORTED_TCB),
  the report's version and the first 16 digits of the chip's id
- `<vm>/snp-report.bin`: the report, 1184 bytes, as the chip signed it. A VM is named
  after its datacenter, such as `westeurope-az1-1`
- `runner.log` and `sha256sums.txt`

The runs on record are in
[`runs/azure-hosts`](https://github.com/vault-genome/evidence/tree/main/runs/azure-hosts).
