# ADR 0011 — Genome v3 and attested self-restore

**Status:** Accepted, 2026-09-14. Amended by ADR 0030
([the FIPS 140-3 build](0030-the-fips-140-3-build.md)): the format written is
v4. Extended by ADR 0042
([the authority is a set of custodians](0042-the-authority-is-a-set-of-custodians.md)).

## Context

A model outlives its machine only when three things hold. Its sealed genome has
to be safe to keep anywhere, so nothing in the file may open it. The machine
that receives the key has to bring the genome up by itself. And the authority
has to know that it did, from something better than somebody's word. A genome
can also be larger than the memory of the machine that seals it.

## Decision

### The bundle

[`internal/genome/bundle`](../../internal/genome/bundle/bundle.go) writes
`vault-genome-v4`:

```
magic(16) ‖ u32 BE header length ‖ header JSON ‖ segment 0 ‖ … ‖ segment n-1
segment i = nonce(12) ‖ AES-256-GCM ciphertext ‖ tag(16)
```

- Every seal draws a new 32-byte key, which is not in the file.
- The payload is cut into segments of 1 MiB, or of `segment_bytes`. The
  additional data binds each to the header, to its place and to whether it is
  the last, so an edited, reordered, truncated or extended bundle does not open.
  The construction is that of Hoang, Reyhanitabar, Rogaway and Vizár (CRYPTO
  2015).
- A reader gives out no byte of a segment before its tag checks, and reports the
  end only after the last segment, the size and the payload's SHA-256 check.
- The key's ID, `genome-<payload prefix>-g<generation>-<key tag>`, names the key
  and does not reveal it: the tag is 6 bytes of a SHA-256 over a label and the
  key. A wrong key is refused before it opens, releases or registers anything.
- The header is public, and every segment authenticates it: the generation, the
  parent's digests, the files with theirs, the payload's digest and size.

v3, which releases before 0.8 wrote, opens as v4 does. A v2 file carries what
opens it: `acpctl genome open` takes one only with `--allow-v2`, to seal it
again.

### Restore, all or nothing

The payload goes into a staging directory inside the target, is read to its
authenticated end, and is held to the header: exactly the files it lists, each
with its digest. Only then are the files moved into place. A payload that does
not open or match leaves the target as it was. Every step goes through an
`os.Root` on the target. `tree.Digest`, a SHA-256 over the sorted
`<path> <sha256>` lines, is the same wherever the genome is restored, and anyone
with the bundle can compute it without the key.

### The key: a file, or escrow

`acpctl genome seal --key-out` writes the key to a file of mode 0600, never over
an existing one. `--escrow-to` encapsulates it to the release authority's escrow
key instead, in an envelope beside the bundle, and the sealing machine keeps
nothing that opens the bundle. `sagvd crosscloud-restore` takes either,
`-key-file KID:PATH` or `-key-escrow ENVELOPE`. A key file that others can read
is refused, and no key is given on the command line.

### The destination restores by itself

With a `genome` section `acp-bootstrap` watches `genome.bundle_dir`, where
bundles can lie ahead of any release. When a key arrives, it finds the bundle
whose header names that key, opens it inside its keystore, restores it to
`restore_dir/<key id>/` and erases the key. A restore that fails leaves nothing
behind. The restorer acts only on keys released to it, and asks for none. A server of
a fleet also takes and gives copies of the sealed chains (ADR 0044, decision 7).

Its TEE then signs a receipt with a quote over
`SHA-512("vault-genome restore-receipt v1" ‖ u32 len ‖ receipt)`:

| Part | What it says |
| --- | --- |
| release | decision, request, token and key; for a key given in shares, every release that gave one |
| destination | TEE kind and measurement |
| genome | digests of the bundle, the payload and the tree; generation, kind, files and bytes |
| time | when the key came, when the restore was done, and the seconds it took |
| gate | level, door and largest error, when `genome.gate` is set (ADR 0008, [the equivalence gate](0008-equivalence-gate.md)) |

A model that misses its references is signed for as `FAIL`. The receipt stays
beside the tree and is served at `GET /v1/genome/receipt?key_id=…`;
`GET /v1/genome/restores` lists every restore.

### Confirmation

`sagvd crosscloud-confirm` reads the release from the verified audit log,
fetches the receipt and verifies its Evidence. The measurement has to be the one
the key went to, and the decision, the request, the token and the key the
recorded ones. With `-bundle` the genome has to be the operator's, digest for
digest. With `-require-gate` the verdict has to be `EQUIVALENT` or better, or
`EXACT`. Only then does it record `CROSS_CLOUD_RESTORE_COMPLETED`. A receipt
that fails records nothing.

### Who may write a genome out

Only `acpctl`, on the operator's machine, and `acp-bootstrap`, inside the TEE
the key went to, link code that writes a genome's plaintext to a disk.
`TestInvariant_07c_AuthorityLinksNoMaterialisation` holds every other binary to
that.

## Consequences

- A genome can be kept anywhere. Its key moves only by the operator's policy, to
  an attested machine on the allow-list, and on the record.
- A genome is bounded by the disk and not by memory. One sent to
  `POST /v1/genome/bundles` is at most `genome.max_bundle_bytes`, 1 GiB by
  default.
- The record of a restore is the hardware's statement: which TEE restored which
  genome, byte for byte, and how fast.
- Measured: a bundle opened on another machine
  ([C3](../../VERIFIABLE-CLAIMS.md#c3)), and a restore signed for by an SEV-SNP
  chip ([C7](../../VERIFIABLE-CLAIMS.md#c7)).

## Alternatives

- **v2 with its seed encrypted.** A key would stay in every bundle.
- **One AES-GCM message for a bundle.** The whole payload would be in memory,
  and a GCM message ends at about 64 GiB.
- **A restore on the operator's command.** The release is the operator's
  decision already: a second command would add a step and no check.
- **Completion from the destination's HTTP answer.** Anyone on the path could
  write it. Only the TEE that won the release can sign the receipt.
