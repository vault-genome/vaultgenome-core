# AWS's Signature Version 4 test suite, header signing

AWS's own test vectors for Signature Version 4, copied byte for byte from
`awslabs/aws-c-auth` at commit `84a26ea184d9ccd322c8164759510b3604ab13fd`,
directory `tests/aws-signing-test-suite/v4`, under the Apache License 2.0.
`LICENSE` and `NOTICE` here are that repository's own.

| | |
|---|---|
| Source | `https://api.github.com/repos/awslabs/aws-c-auth/tarball/84a26ea184d9ccd322c8164759510b3604ab13fd` |
| SHA-256 of the tarball | `97f39b13423eeb84c40ce167c2bad8b92ec0f67c0eadb6d6590419c4b3f1de95` |
| Taken | all 38 cases: the request (`request.txt`), its context (`context.json`: credentials, region, service, time, path normalization, body signing, the place of the session token) and the four answers for header signing (`header-canonical-request.txt`, `header-string-to-sign.txt`, `header-signature.txt`, `header-signed-request.txt`) |
| Left out | each case's `query-*` answers, the presigned-URL form: nothing in the product presigns, and the signer does not implement it |

`sigv4_suite_test.go` signs every request with its context's inputs and holds
to these files, exactly, the canonical request, the string to sign, the
signature, the Authorization header and the header fields of the signed
request.
