# A second reader of key shares

`reader.py` does again, with nothing of the product in it, what
[`internal/genome/keyshare`](../../internal/genome/keyshare/) does: Shamir's
sharing over the scalars of NIST P-384 with Pedersen's commitments, and the
re-dealing of a sharing by its holders to a new set
([ADR 0042](../../docs/adr/0042-the-authority-is-a-set-of-custodians.md)). It
uses Python's standard library alone. The curve (SP 800-186), the hash to the
curve that gives the second generator (RFC 9380,
`P384_XMD:SHA-384_SSWU_RO_`) and the field are written out in the file, so that
what the product's arithmetic is held to can be read. It does not run in
constant time and is not for keys in use.

```bash
python3 -I tools/keyshare/reader.py --vectors internal/genome/keyshare/testdata/vectors.json \
  --aad-vectors internal/genome/escrow/testdata/subshare_aad.json
```

The exit is 0 when all of this holds, and 1 otherwise, naming the first
difference:

| Of | What the reader does |
| - | - |
| A sharing | derives the second generator from its label, deals the shares and the commitments again from the key and the coefficients written down, checks every share against the commitments, gives the key back from every set of shares as large as the threshold, and requires a share with one bit changed to fail and, above a threshold of two, fewer shares not to give the key |
| A re-dealing | deals every dealer's share again; checks every sub-share against that dealer's commitments and against the old sharing's; requires the old first commitment to stand first in the new sharing; joins the sub-shares into the new shares; gives the key back from every set of them as large as the threshold; and requires every old share to fail under the new commitments |
| The form | a threshold of two or more, up to 255 shares; every share and sub-share by its bytes, which it writes again and reads back, refusing another length, an index of 0 or 256 and a value at the group's order; the ID of every dealing |
| The envelope's AAD | computes again what a sub-share's envelope is bound under: the re-dealing, the key, the sharing, the dealing, the dealer and the member |

`make differential` runs it on the vectors that the packages' own tests write
and hold themselves to, and requires it to refuse each of them spoiled, saying
what (`internal/genome/keyshare/differential_test.go`).
