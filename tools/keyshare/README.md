# A second reader of key shares (ADR 0042)

`reader.py` does again, with nothing of the product in it, what
`internal/genome/keyshare` does: Shamir's sharing over the scalars of NIST
P-384 with Pedersen's commitments. The standard library of Python only;
the curve (SP 800-186), the hash to the curve that gives the second
generator (RFC 9380, `P384_XMD:SHA-384_SSWU_RO_`) and the field are
written out in the file, so that what the product's arithmetic is held to
can be read. It does not run in constant time and is not for keys in use.

```bash
python3 -I tools/keyshare/reader.py --vectors internal/genome/keyshare/testdata/vectors.json
```

The vectors file holds sharings dealt from written-down coefficients. For
each the reader derives the second generator from its label, deals the
shares and the commitments again from the key and the coefficients, and
requires what the file says; checks every share against the commitments;
gives the key back from every threshold-sized set of shares; requires a
share with one bit changed to fail; and, above a threshold of two,
requires fewer shares than the threshold not to interpolate to the key.
Exit 0 when all of it holds; 1 otherwise, naming the first difference.

`internal/genome/keyshare/differential_test.go` (build tag
`differential`) runs it on the vectors the package's own test writes and
holds itself to, and the `differential` workflow runs that test.
