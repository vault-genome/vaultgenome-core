# A delegated Verifier (`tee.peer.verifier.mode: rats`)

`sagvd` and `acp-compute` each verify the other's TEE Evidence before a job or a
key crosses the Return Path. By default the daemon's own verifier for the family
does it (`builtin`). An organization that runs one Verifier for its whole estate
can delegate the appraisal to it
([ADR 0025](../../adr/0025-any-hardware-rats-roles-not-cloud-adapters.md)): the
daemon sends the peer's Evidence to a RATS Verifier over Veraison's
challenge-response API, verifies the result (an EAR) under the Verifier's key on
file, and judges it by the policy here.

## What stays with the daemon

- The family. `tee.peer.provider` says what the peer must be. A record of
  another type is refused before the Verifier is asked.
- The pin. The daemon reads the launch measurement from the very message it
  posted and holds it against `tee.peer.measurement_path`. A peer that the
  Verifier affirms and whose measurement is not the pinned one is refused.
- The policy: which `ear.status` admits, which appraisal policy the Verifier
  must have applied, which submodule is judged.
- The record. The admission on the audit log (`TRUST_EVALUATED`, outcome allow)
  carries the EAR itself under `peer_detail.verifier.ear`, with the Verifier's
  URL and identity, the status, the policy id and the trustworthiness vector.
  Anyone with the Verifier's public key can verify that EAR again, offline.

It covers peers of `gcp-sev-snp`, `gcp-tdx` and `simulated`, whose measurement
the daemon can read from the Evidence. Every other family stays `builtin`.

## Configuration

Both daemons take the same block under `tee.peer`:

```json
"tee": {
  "provider": "auto",
  "peer": {
    "provider": "gcp-sev-snp",
    "measurement_path": "/etc/acp/pins/worker.measurement",
    "verifier": {
      "mode": "rats",
      "url": "https://verifier.bank.example",
      "ear_public_key_path": "/etc/acp/verifier/ear-verification-key.jwk",
      "ca_path": "/etc/acp/verifier/ca.pem",
      "policy_id": "policy:sevsnp-2026",
      "submod": "SEV-SNP",
      "accept": ["affirming"],
      "timeout_seconds": 10
    }
  }
}
```

| Field | Meaning |
|---|---|
| `mode` | `builtin` (default) or `rats` |
| `url` | The Verifier's base URL: `https`; plain `http` reaches loopback only |
| `ear_public_key_path` | The key the Verifier signs its results with (ES256, so EC P-256): a PEM `PUBLIC KEY` block or a JSON Web Key. Veraison publishes it at `GET /.well-known/veraison/verification` as `ear-verification-key`. Take it from the Verifier's operator out of band; the daemon never fetches it |
| `ca_path` | Optional: the CA bundle (PEM) the Verifier's TLS certificate must chain to; the system roots without it. The client speaks TLS 1.3 only |
| `client_cert_path`, `client_key_path` | Optional, together: this daemon's TLS client certificate and key, for a Verifier that takes only known callers. `seal-keys` seals the key with the daemon's others |
| `policy_id` | Optional: the `ear.appraisal-policy-id` the appraisal must name |
| `submod` | Optional: the appraisal (attester component) to judge by. Without it the result must carry exactly one |
| `accept` | The `ear.status` values that admit: `affirming` by default; `warning` may be added. No other value can admit |
| `timeout_seconds` | For each request to the Verifier; 10 by default |

In this mode the vendor inputs (`amd_cert_chain_path`, `pcs_url`, the caches)
are not required, and nothing reads them. The floors (`sev_snp`,
`min_reported_tcb`, `acceptable_tcb_statuses`) are refused at start: they belong
in the Verifier's own policy, and `identity` prints no `sev_snp_policy`. The
startup log says who appraises: `peer_verifier: rats https://…`, or `builtin`.

`acpctl console invite` and `acpctl tee prefetch` refuse a peer in this mode: a
console's pass has no place for a Verifier, and the caches that `prefetch` fills
are not asked.

## What the Verifier must be

A RATS Verifier with Veraison's challenge-response API:

1. `POST {url}/challenge-response/v1/newSession?nonce=<base64url>`. The daemon
   chooses the nonce. For `gcp-sev-snp` and `gcp-tdx` it is the 64-byte
   REPORT_DATA the peer's report carries (SHA-256 of the handshake challenge,
   then zeros); for `simulated`, the challenge itself.
2. `POST <session>` with the Evidence under its media type,
   `application/vnd.veraison.tsm-report+json` for the two configfs-tsm families:
   the kernel's `outblob`, the `auxblob` with the host's certificate table, the
   provider's name. The answer is the session document with `status: complete`
   and `result: <EAR>`, or `processing`, completed on a later `GET`.
3. The EAR is a compact JWS, ES256,
   `eat_profile tag:github.com,2023:veraison/ear`, with `eat_nonce` the
   session's nonce and one or more `submods`, each with `ear.status`,
   `ear.trustworthiness-vector` and `ear.appraisal-policy-id`.

For SEV-SNP this is Veraison with its `sevsnp` scheme, from its PR #488 on
(Google's certificate table is in DER).

## Setting it up

1. Give the Verifier its trust anchor and reference values: AMD's root for the
   product line (the ARK of KDS's `cert_chain`), and the approved launch's
   MEASUREMENT as a CoRIM under the profile
   `tag:amd.com,2024:snp-corim-profile`, submitted to
   `POST /endorsement-provisioning/v1/submit`. One entry serves every chip that
   runs that launch. Take the measurement from a launch endorsement the
   firmware's vendor signed, where there is one.
2. Take the Verifier's EAR key (`ear-verification-key`) to each daemon, as a
   file beside the pins.
3. Where the Verifier takes only known callers, issue each daemon a client
   certificate under its client CA (`client_cert_path`, `client_key_path`). Set
   `ca_path` to the CA that signed the Verifier's certificate, and `url` to its
   name.
4. Start the daemons. Each admission carries its EAR, and `handshake_ms` on the
   line `session opened` says what the delegation costs on your network.

The kits run this with a real SEV-SNP report:
[`returnpath-rats`](../../../scripts/hardware-test/gcp-sev-snp/returnpath-rats/README.md)
with the Verifier on a machine of its own over mutual TLS
([C31](../../../VERIFIABLE-CLAIMS.md#c31)),
[`veraison-live`](../../../scripts/hardware-test/veraison-live/README.md)
against a live Veraison ([C30](../../../VERIFIABLE-CLAIMS.md#c30)).

A site with no route ([air_gap.md](air_gap.md)) runs its Verifier inside the
perimeter and points `url` at it, or keeps `builtin` with its caches filled.

## When it is refused

Nothing is admitted without a verdict. At `sagvd` the refusal is on the audit log
as `TRUST_EVALUATED` deny; `acp-compute` keeps no audit log and says the same in
its own log:

| What happened | What is on the record |
|---|---|
| The Verifier does not affirm the peer | `reason`: the Verifier at `<url>` says `<submod>`: contraindicated, with the policy it applied |
| The Verifier affirms the peer, and the measurement is not the pin | `reason`: … affirms the … peer, but its measurement differs from the pin |
| The Verifier cannot be reached, refuses a session, or answers no result | code `verifier_unavailable`, the URL in `reason`; `sagvd_handshake_failures_total{phase="handshake"}` rises; the job stays queued |
| The EAR does not verify under the key on file, or carries another nonce | `reason`: EAR: signature does not verify …, or eat_nonce is not this session's nonce |
| A record of another family | `reason`: evidence type …, this peer verifier is … and reads …; the Verifier was not asked |
