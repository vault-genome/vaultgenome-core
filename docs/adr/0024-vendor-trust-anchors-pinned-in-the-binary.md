# ADR 0024 — Vendor trust anchors are pinned in the binary

- **Status:** Accepted (2026-10-15), amended 2026-12-25 (below)
- **Tags:** tee, attestation, amd, sev-snp, azure-cgpu, trust-anchors
- **Extends:** ADR 0014 (real SEV-SNP attestation) and ADR 0019 (the Azure
  confidential GPU adapter), on what their verifiers take the AMD root to be.

## Context

A SEV-SNP report is trusted through its VCEK: the chip's key, certified
by AMD's ASK, certified by AMD's self-signed ARK — one ARK per EPYC
product line (Milan, Genoa, Turin). The verifiers took that chain from
the operator's `amd_cert_chain_path` and checked VCEK ← ASK ← ARK and
that the ARK was self-signed — nothing more. Any self-signed root at the
end of that file was accepted as "AMD": the file named the trust anchor,
and the binary verified a chain to whatever it named. The configuration
comment promised "the AMD-published Milan / Genoa / Turin roots embedded
at build"; the tree embedded Intel's SGX root and NVIDIA's roots, and no
AMD root. In every recorded run the file had come from AMD KDS over TLS
or from Azure THIM, so the recorded verdicts stand; the binary did not
require it, and a deployment that was handed a different file would have
verified to a different root with the same green summary. The security
review of 2026-10 records this as F12.

## Decision

The three AMD roots are embedded in the binary
(`internal/shared/tee/amd_roots.go`), byte for byte as AMD KDS serves
them, with their SHA-256 fingerprints beside them; the fingerprints were
read from three independent sources on 2026-10-15 (KDS over TLS, the
copies already in this tree from KDS and from Azure THIM, and the roots
embedded in Google's `go-sev-guest`), and a test holds the bytes to them.

Every verification of an AMD chain requires the ARK to be one of the
pinned certificates, byte for byte, after the signature checks: a chain
that ends in any other root is refused with the root's name and
fingerprint. Both verifiers that take an AMD chain (`gcp-sev-snp`,
`azure-cgpu`) refuse such a file when they are constructed, so an
operator sees the refusal at start rather than at the first handshake.

The operator's `amd_cert_chain_path` stays: it names the product line
(the ASK differs per line) and keeps the verifier offline-capable. What
it can no longer do is name the trust anchor. `acpctl tee
fetch-amd-chain` fetches a product line's chain from KDS or a mirror and
verifies it the same way before writing it, so the file an operator
installs is one the daemons will accept.

There is no configured override. A deployment that must trust another
root — a sovereign root, an AMD key rotation — changes this file in a
reviewed release, not a configuration field: one fewer way to point a
verifier at the wrong root by mistake. The same holds for the Intel SGX
root and the NVIDIA roots already embedded.

## Consequences

- An AMD root rotation or a new product line (Venice) is a release.
- The negative test (`TestAMDChain_ForeignRootRefused`) builds an
  AMD-shaped chain under foreign keys and shows it refused at load, at
  verification and at construction; before this decision the first two
  accepted it.
- Claim C7's "verified to AMD root" is now a property of the binary, not
  of the file an operator supplied.

## Amendment of 2026-12-25 — several product lines, the chip's own certificate, and what AMD has revoked

**One file, a chain of every line that is accepted.** A cloud gives a
machine the host it has: the machines of one fleet, and one machine started
again, stand on chips of more than one product line. `amd_cert_chain_path`
holds one chain of each line whose chips the verifier accepts, in any order
(`acpctl tee fetch-amd-chain --product milan,genoa` writes them), all for one
kind of key, the VCEK or the VLEK (ADR 0038). Each is held to its own pinned
root when the verifier is constructed. A chip is held to the chain of the line
its report names, the line its TCB floors are chosen by (ADR 0033), and to no
other; where the file has none of that line, the refusal names it.

**The chip's certificate is held to the report.** That a certificate chains to
AMD says that AMD issued it, not that it is this chip's. Before its key is
trusted with a report's signature, a VCEK must carry the chip the report names
and each component of the REPORTED_TCB it says (the extensions of AMD 57230,
tables 10 and 11), and be in its validity at the verifier's clock, as a VLEK
must (ADR 0038). A verifier keeps it, in memory and in `vcek_cache_dir`, once a
report has verified under it, so a forged report leaves nothing there; one read
back from the directory that does not hold is asked for anew.

**What AMD has revoked is refused.** AMD lists the intermediates it has
revoked (`/vcek/v1/<product>/crl`), signed by the line's ARK. The binary
carries the entries as it carries the roots (`amdRevoked`), with the day they
were read; `docs/compliance/sev-snp-tcb-floors.md` names them, and a test
holds both to AMD's own lists. A chain through one of them is refused at start
and at every verification.

Not taken: AMD's list asked for at each verification. What a verifier trusts
is the release's, and one with no route to AMD must refuse the same chains as
one that has it. The lists are read anew with the bulletins.
