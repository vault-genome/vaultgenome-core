# Real Intel TDX attestation (`gcp-tdx`)

With `tee.provider` `"gcp-tdx"`, `sagvd`, `acp-compute` and `acp-bootstrap`
attest with the Trust Domain they run in
([ADR 0018](../../adr/0018-intel-tdx-on-the-return-path.md)). The kernel's
configfs-tsm gives a TDX quote that the host's Quoting Enclave signed, under a
certificate chain that ends in the Intel SGX Root CA. The verifier runs
anywhere. It needs two public documents of Intel's, the TCB info and the QE
identity, from Intel PCS or its cache.

It serves Google's `c3` Confidential VMs and the CPU side of its `a3` machines,
whose H100 it does not attest. For a GPU that is attested see
[real-tee-azure-cgpu.md](real-tee-azure-cgpu.md); for SEV-SNP,
[real-tee-sev-snp.md](real-tee-sev-snp.md).

## A. A Trust Domain on GCP

```bash
gcloud compute instances create <name> --zone us-central1-a \
  --machine-type c3-standard-4 --confidential-compute-type TDX \
  --maintenance-policy TERMINATE \
  --image-family ubuntu-2404-lts-amd64 --image-project ubuntu-os-cloud
```

In the guest (Linux 6.7 or later, as Ubuntu 24.04's kernel for Google Cloud is):

```bash
mount -t configfs none /sys/kernel/config 2>/dev/null || true
ls /sys/kernel/config/tsm/report      # the interface the producer uses
ls -la /dev/tdx_guest                 # the TDX guest driver
dmesg | grep -i tdx                   # "tdx: Guest detected", "Memory Encryption Features active: Intel TDX"
```

Nothing else is installed. The daemons run as root, which configfs-tsm needs, or
as a user to whom a udev rule opens `/sys/kernel/config/tsm/report`.

## B. What a TDX pin is

`sagvd identity`, `acp-compute identity` and `acp-bootstrap identity` print
`tee_provider: gcp-tdx`, the 48-byte measurement (`tee_measurement_hex`; for
`acp-bootstrap`, `measurement_hex`) and a `tdx` block:

```json
"tdx": { "mrtd_hex": "c1ee9c16…", "rtmr_hex": ["60d411d6…", "c7183cb4…", "90e31c74…", "0000…"] }
```

The measurement is `SHA-384(MRTD ‖ RTMR0 ‖ RTMR1 ‖ RTMR2 ‖ RTMR3)`:

| Register | What it measures |
| --- | --- |
| MRTD | the virtual firmware |
| RTMR0 | its configuration |
| RTMR1, RTMR2 | the kernel, the initrd and the command line |
| RTMR3 | what the guest extends at run time: nothing on a stock image |

Compute it from the block to check what you pin:

```bash
python3 -c 'import hashlib,json,sys; j=json.load(sys.stdin); t=j["tdx"]
print(hashlib.sha384(bytes.fromhex(t["mrtd_hex"]+"".join(t["rtmr_hex"]))).hexdigest()==(j.get("tee_measurement_hex") or j["measurement_hex"]))' < identity.json
```

Write the 48 raw bytes to the other side's `tee.peer.measurement_path`:

```bash
python3 -c 'import json,sys; sys.stdout.buffer.write(bytes.fromhex(json.load(sys.stdin)["tee_measurement_hex"]))' < identity.json > /etc/acp/pins/peer.measurement
```

A new image is a new pin: a change of kernel, initrd or command line moves RTMR1
or RTMR2, and the measurement with them. Take the peer's pin from `identity`
again after every such change.

## C. The Return Path on TDX

`sagvd`:

```json
"tee": {
  "provider": "gcp-tdx", "workload_descriptor": "sagvd-v1",
  "peer": { "provider": "gcp-tdx",
            "measurement_path": "/etc/acp/pins/worker.measurement",
            "pcs_cache_dir": "/var/lib/acp/pcs-cache" } }
```

`acp-compute` mirrors it: `tee.provider: "gcp-tdx"`, the vault's measurement in
`tee.peer`, a `pcs_cache_dir` of its own. There is no seed and no attestation
key file. The daemon does not start with a setting of the other family:
`amd_cert_chain_path`, `vcek_cache_dir`, `amd_kds_url` or `min_reported_tcb`
beside a TDX peer; `pcs_url`, `pcs_cache_dir` or `acceptable_tcb_statuses`
beside a SEV-SNP one.

The verifier goes through a peer's quote in this order, and a refusal names its
step in the log and on the audit record:

1. The layout: version 4, an ECDSA-P256 attestation key, TEE type TDX.
2. The PCK certificate chain in the quote, up to the pinned Intel SGX Root CA.
3. The signatures: the attestation key's over the TD report, the PCK leaf's over
   the QE report, and the QE report's binding of the attestation key.
4. Intel's TCB info for the platform's FMSPC and the QE identity, each verified
   before it is read; then the status of the platform, the TDX module and the
   QE.
5. The TD is not debuggable, REPORTDATA binds the handshake's challenge, and the
   measurement is the pin.

### Intel PCS and the cache

- `pcs_url` (`https://api.trustedservices.intel.com` by default) may name a PCCS
  or a mirror. The documents are signed by Intel, so the mirror is not trusted.
- `pcs_cache_dir` holds the TCB info (`tdx-tcb-<fmspc>.json`) and the QE
  identity (`tdx-qe-identity.json`), each with its issuer chain beside it. Set
  it: a burst of handshakes then asks Intel once. A cached document is verified
  on every use, and fetched again past its `nextUpdate`, about a month; a newer
  one that is carried there is taken by a running daemon.
- With no usable document and no route to Intel the peer is refused. Fill the
  cache at deploy time. `acpctl tee prefetch --config <daemon config>` fetches
  the QE identity and the TCB info of the platform it runs on; one handshake
  fetches those of the peer's; or copy all four files from a machine that has
  them, since a document without its `.issuer-chain.pem` is not used.
  `acpctl tee cache-status --config` says until when they hold
  ([air_gap.md](air_gap.md)).

### TCB statuses

`acceptable_tcb_statuses` lists the statuses of Intel's that are accepted for
the platform, the TDX module and the QE; `["UpToDate"]` by default. A list of
yours takes the default's place: name `UpToDate` in it, and beside it
`SWHardeningNeeded`, `ConfigurationNeeded` or
`ConfigurationAndSWHardeningNeeded` where you accept them. A configuration that lists `OutOfDate`,
`OutOfDateConfigurationNeeded` or `Revoked` is refused at start. The refusal of
a peer names the part (`platform TCB`, `TDX module TCB`, `QE TCB`) and its
status.

## D. A TDX destination for a key release

Run `acp-bootstrap` with `"tee": { "provider": "gcp-tdx" }`. On the source
register the family in `sagvd`'s verifier registry, and put the same measurement
on the allow-list under `"gcp-tdx"`:

```json
{ "verifiers": [ {
  "provider": "gcp-tdx",
  "expected_measurement_hex": "<measurement_hex from acp-bootstrap identity>",
  "pcs_cache_dir": "/var/lib/acp/pcs-cache",
  "acceptable_tcb_statuses": ["UpToDate"]
} ] }
```

The release itself is the one of
[06_cross_cloud_restore.md](../06_cross_cloud_restore.md).

## E. The kits

| Kit | What it runs |
| --- | --- |
| [`gcp-tdx/capture`](../../../scripts/hardware-test/gcp-tdx/capture/README.md) | takes a quote and Intel's documents for it; the verifier's tests read such a capture, offline |
| [`gcp-tdx/returnpath-e2e`](../../../scripts/hardware-test/gcp-tdx/returnpath-e2e/README.md) | both daemons on one Trust Domain, a gate job with the real `vg_genome`, a rogue worker refused |
| [`failover-tdx`](../../../scripts/hardware-test/failover-tdx/README.md) | a failover to a Trust Domain ([C21](../../../VERIFIABLE-CLAIMS.md#c21)) |
| [`failover-tdx-authority`](../../../scripts/hardware-test/failover-tdx-authority/README.md) | a failover by an authority on a Trust Domain |

## F. Key files: sealed to the vTPM

TDX gives a guest no sealing key of its own, and a plaintext escrow key is
refused on any hardware TEE. The key files are sealed to the guest's vTPM
(`/dev/tpmrm0`) with `tpm2-tools` (`apt-get install tpm2-tools`), under a policy
of this boot's PCRs (`tee.vtpm_seal_pcrs`, 0 to 14 by default): the escrow key
by `sagvd escrow-provision`, the seeds, TLS keys and tokens by
`sagvd seal-keys`, `acp-compute seal-keys` and `acp-bootstrap seal-keys`.

After an update of the kernel or the firmware no file sealed before it opens: hold
the kernel against the system's own upgrades
([01](../01_preflight.md#sealing-the-key-files)).
The escrow key comes back from its recovery envelope, every other file from the
operator's copy of it as it was before it was sealed
([first deployment](../09_first_deployment.md), §3 step 2).

Seal after systemd's PCR phase barrier. systemd extends PCR 11 with the boot's
phases (`systemd-pcrphase-sysinit.service`, then `systemd-pcrphase.service`),
and a file sealed under the default selection opens only in the phase it was
sealed in. Run `seal-keys` after `systemd-pcrphase.service` has finished, and
give the daemons' units `After=network-online.target systemd-pcrphase.service`,
as `deploy/gcp` and `deploy/azure` do.

## Cleanup (cost hygiene)

Delete the VM after a run: a stopped Confidential VM still pays for its disk.
The kits delete their VM and bucket on exit.
