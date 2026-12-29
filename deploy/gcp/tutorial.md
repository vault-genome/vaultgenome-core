# Deploy Vault Genome on a Confidential VM

<walkthrough-tutorial-duration duration="10"></walkthrough-tutorial-duration>

One command sets up a Vault Genome deployment on a Compute Engine Confidential VM from
the signed release, proves it, and leaves it running for you.

You get one Confidential VM with Ubuntu 24.04: an `n2d-standard-4` on AMD Milan with
SEV-SNP, or with `--platform tdx` a `c3-standard-4` Trust Domain on Intel TDX. On it run
the authority `sagvd` and the worker `acp-compute` as systemd services. Their key files
are sealed to the hardware, a first genome has passed the gate, and the audit log is
verified. It costs about USD 0.20 an hour while it runs, USD 0.25 on TDX. The last step
removes it.

You need a project with billing, and the right to create Compute Engine instances in it.

## Choose the project

<walkthrough-project-setup billing="true"></walkthrough-project-setup>

The deployment goes into the project selected above. `deploy.sh` reads it from `gcloud`
and asks before it creates anything.

When Cloud Shell opened this repository it said that the repository is not Google's.
With **Trust repo** ticked it opened in your own Cloud Shell, and the record will stay in
your home directory. The first `gcloud` request asks you to authorize Cloud Shell: allow
it. Unticked, this session is temporary, and `gcloud` has no credentials until you sign
in; `deploy.sh` says so and stops:

```sh
gcloud auth login
```

## Turn on Compute Engine

<walkthrough-enable-apis apis="compute.googleapis.com"></walkthrough-enable-apis>

`deploy.sh` turns it on too when it is off.

## Deploy

```sh
./deploy.sh
```

Or, for an Intel TDX Trust Domain instead of an AMD SEV-SNP VM:

```sh
./deploy.sh --platform tdx
```

Answer `y` when it names the project. Then, in this order:

1. **The release is verified before any of it runs**: the signed list of checksums under
   the release workflow's identity for this very tag (cosign); the programs and the
   worker package against the list; their SLSA provenance against the source tag
   (slsa-verifier); the tag's own signature against the keys pinned on `main`. A file
   that does not verify stops the deployment here.
2. **The Confidential VM is created**, with `guest.sh` as its startup script and the
   verified list in its metadata.
3. **The VM sets itself up.** It fetches the release, runs only what is on the list, and
   installs the worker's runtime from the hash-pinned locks. `acpctl provision` makes the
   keys and both configurations, reads each daemon's identity from the hardware, pins it
   on the other side and seals every key file. On SEV-SNP the AMD chain comes from KDS and
   is verified against the pinned roots, and the files are sealed with the chip's derived
   key. On TDX Intel's documents come from PCS, and the files are sealed to the vTPM,
   after one reboot. Then a first genome is made and sealed, both daemons start as
   services, the genome goes through the gate over the Return Path, and the audit log is
   verified.
4. **The record comes back** over the serial console into `records/<stamp>/`, beside what
   step 1 verified.

It takes about four minutes. The line at the bottom says what the VM is doing.

## Read the proof

The summary begins with `PROVEN`. Each line says what was shown, and the record has the
file:

- **release**: the tag's signature, the signed list, 5 of 5 files on it, 5 of 5
  provenances (`records/<stamp>/verify/`)
- **chip** or **trust domain**: on SEV-SNP the AMD product and its TCB as the authority
  read them from the worker's report, and the VCEK's chain to AMD's root
  (`guest/chip.txt`, from the `TRUST_EVALUATED` event of the audit log); on TDX the MRTD
  and RTMRs of the Trust Domain and the Intel documents the verifier took from PCS
  (`guest/chip.txt`, `guest/pcs-*`)
- **identities**: the measurement each daemon read from the hardware and the other pinned
  (`guest/provision.json`)
- **key files**: how many were sealed, and to what (`guest/sealed-files.txt`)
- **gate**: the job's verdict, `EXACT`, every fixture byte for byte, signed by the
  authority's key (`guest/job.json`)
- **audit log**: verified under the operator's key, which the record keeps
  (`guest/audit-verify.json`, `guest/audit-public-key.pem`)

Keep `records/<stamp>/`, and a copy of it outside Cloud Shell: an auditor compares the
next deployment with it.

## Use it

The VM is yours. On it, `vg` is your hand (root only, for it reads the API token):

```sh
gcloud compute ssh vaultgenome --zone us-central1-c -- sudo vg health
```

`deploy.sh` printed the exact zone: it is `us-central1-c` unless that had no room and the
next one was taken.

- `sudo vg status`: the live counters
- `sudo vg submit gen-0.genome gen-0.key`: another job
- `sudo vg logs sagvd`: the authority's log
- `sudo vg verify`: replays the audit chain; `sudo vg audit` sums it up, and
  `sudo vg events 20` lists its last events. The open part of the log is the authority's
  while it runs, so these three pause both services for about fifteen seconds and start
  again what ran

Your own model: seal its genome with `acpctl genome seal` into
`/var/lib/vaultgenome/genomes` and submit it the same way. The operator guide's
[first deployment](https://github.com/vault-genome/vaultgenome-core/blob/main/docs/operator/09_first_deployment.md),
§4, has the steps, and what comes next: monitoring, the failover drill, the next release.

<walkthrough-footnote>On SEV-SNP the key files are sealed to this chip: a stop and start
that puts the VM on another host does not open them, and the services say so. Run
`destroy.sh`, then `deploy.sh` again, for a new deployment, or pass `--sealer tpm2` to
seal to the instance's vTPM instead. On TDX they are sealed to the vTPM under this boot's
PCRs: a reboot of the same image opens them. A new kernel would not, so the VM's own
upgrades leave the kernel as it is.</walkthrough-footnote>

## Remove it

```sh
./destroy.sh
```

<walkthrough-conclusion-trophy></walkthrough-conclusion-trophy>

The VM and its sealed keys are gone; the record stays.
