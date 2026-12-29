# The auditor's own verifier of the audit log

`verify_audit.py` replays a daemon's audit log with nothing of the product in
it: Python's standard library alone. It reads the bbolt file as pages, encodes
every event's canonical JSON as the daemons do, recomputes the SHA-256,
follows the links from the first event (or from where a continued segment says
it starts), and checks every signature under the audit public key that
`sagvd identity` prints: Ed25519 (RFC 8032) and ECDSA P-384 (SEC 1), written
out in the file so that what is checked can be read. ML-DSA-87 is not
implemented here: a log under it is reported as not verified by this tool, not
as broken.

```bash
python3 -I tools/auditor/verify_audit.py --audit returnpath-audit.db --audit-pubkey audit.pem --audit-kid sagvd-audit-demo
python3 -I tools/auditor/verify_audit.py --audit xcc-audit.db --audit-pubkey audit.pem --audit-kid sagvd-audit-demo --json
```

`pip install vaultgenome` installs the same file as the command
`vaultgenome-audit`, with no dependencies. The wheel is also a release asset,
signed like the programs.

The exit is 0 when every event links and verifies, with their count and the
tip, the hash of the last one; a log of no event has no tip. It is 1
otherwise, and names the first event that does not verify. Compare the tip
with one kept elsewhere, such as a run's `audit-verify.json`: a tail cut off a
log is invisible to any replay.

`make differential` runs this tool and `acpctl audit verify` on the same
files: every authority's log in
[vault-genome/evidence](https://github.com/vault-genome/evidence), a log under
each signature suite, one of no event, and mutants. The verdicts, counts and
tips must be the same. The readings:
[`readings/audit`](https://github.com/vault-genome/evidence/tree/main/readings/audit),
[C48](../../VERIFIABLE-CLAIMS.md#c48).
