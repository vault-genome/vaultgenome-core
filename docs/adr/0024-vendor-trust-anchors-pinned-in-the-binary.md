# ADR 0024 — Vendor trust anchors pinned in the binary

**Status:** Accepted, 2026-10-15; amended 2026-12-25. Extends ADR 0014
([the Return Path on the record and on hardware](0014-return-path-on-the-record-and-on-hardware.md))
and ADR 0019
([a confidential GPU worker on Azure](0019-a-confidential-gpu-worker-on-azure.md)).
Extended by ADR 0038
([EC2 on AMD SEV-SNP under a VLEK](0038-ec2-sev-snp-under-a-vlek.md)).

## Context

The key of an AMD chip, the VCEK, signs a SEV-SNP report. AMD's intermediate,
the ASK, certifies that key, and AMD's root, the ARK, certifies the ASK. Each
EPYC product line has a root of its own. A verifier gets the chain in a file
that the operator names. If the file could also name the root, any self-signed
certificate at the end of it would pass for AMD.

## Decision

A vendor's root is part of the binary. A test holds AMD's to fingerprints read
from three independent sources: AMD's own service, the copy that Azure serves to
its machines, and Google's `go-sev-guest`.

| Vendor | The root in the binary | What a configuration can change |
| --- | --- | --- |
| AMD | the ARK of Milan, of Genoa and of Turin, byte for byte as AMD's Key Distribution Service (KDS) serves them | nothing |
| Intel | the Intel SGX Root CA, for the quotes of TDX | nothing |
| AWS | the Nitro Enclaves Root CA G1 | nothing |
| NVIDIA | the Device Identity CA, for a GPU's certificates; the CoRIM signing Root CA, for reference manifests | `gpu_policy.nvidia_device_root_path` and `gpu_policy.nvidia_rim_root_path` each name another in its place |
| Google | the EK/AK CA Root, for the vTPMs of Compute Engine | `gce_ek_ak_roots_path` adds roots beside it |

A chain to AMD is accepted only if its root is one of the pinned certificates,
byte for byte. Another root is refused with its name and its fingerprint. A
daemon checks the file when it starts, not at the first handshake.

`amd_cert_chain_path` names the product lines whose chips are accepted, and lets
a verifier work with no route to AMD. It holds one chain for each line, in any
order: a cloud gives a machine the host it has, and the machines of one fleet
stand on chips of more than one line. All chains of a file are for one kind of
key, the VCEK or the VLEK that AMD issues to a cloud (ADR 0038). A chip is held
to the chain of the line its report names, and to no other; a missing line is
named in the refusal.

`acpctl tee fetch-amd-chain --product milan,genoa` fetches the chains from KDS,
or from a mirror with `--kds-url`, and verifies them in the same way before it
writes the file.

A chain says that AMD issued a certificate, not that it is this chip's. So a
VCEK has to carry the chip that the report names and each component of its
REPORTED_TCB (AMD 57230, tables 10 and 11), and has to be in its validity. A
verifier keeps it, in memory and in `vcek_cache_dir`, only once a report has
verified under it: a forged report leaves nothing there.

The binary also carries the intermediates that AMD has revoked. A chain through
one is refused at start and at every verification.
[The TCB floors](../compliance/sev-snp-tcb-floors.md#the-intermediates-amd-has-revoked)
names them, and a test holds the table to the lists AMD signs. The lists are
read again before each release.

## Consequences

- A rotated AMD root, a new product line such as Venice and a newly revoked
  intermediate each take a release.
- "Verified to AMD's root" ([C7](../../VERIFIABLE-CLAIMS.md#c7)) is a property
  of the binary, whatever file the operator was given.
- `TestAMDChain_ForeignRootRefused` builds a chain in AMD's form under foreign
  keys. It is refused at load, at construction and at verification.

## Alternatives

- **A setting that names another AMD root.** It is one more way to point a
  verifier at the wrong root by mistake. A sovereign root is a reviewed change
  to the source.
- **AMD's revocation list asked for at every verification.** A verifier with no
  route to AMD has to refuse the same chains as one that has it.
