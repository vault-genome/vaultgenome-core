# Limits, as measured

What one authority carries, how soon it is back after a loss, how large a model
has gone through, and how long a failover takes. Each figure holds for the
machine beside it. The claim has the record and the command that repeats the
measurement. What the product does not do is in
[KNOWN_ISSUES.md](../../KNOWN_ISSUES.md).

| What | Measured | Machine | Claim |
| - | - | - | - |
| Six jobs at once, with one session and with three | TDX: 23.7 s and 9.8 s. SEV-SNP: 27.7 s and 17.2 s | `c3-standard-8`, `n2d-standard-8` | [C32](../../VERIFIABLE-CLAIMS.md#c32) |
| An hour with three workers, three sessions and six jobs in flight | TDX: 2429 jobs, 40.4 a minute (38 to 42). SEV-SNP: 1607 jobs, 26.7 a minute (24 to 30). Every one EXACT, none failed, and the last ten minutes as fast as the first | `c3-standard-8`, `n2d-standard-8` | [C33](../../VERIFIABLE-CLAIMS.md#c33) |
| A job of that hour, from submission to verdict | TDX: p50 8.58 s, p99 9.26 s. SEV-SNP: p50 11.30 s, p99 17.74 s. About half is the wait for a session | the same | [C33](../../VERIFIABLE-CLAIMS.md#c33) |
| The worker's part of it, the restore and the answers | TDX: p50 4.15 s, p99 4.50 s. SEV-SNP: p50 4.95 s, p99 5.21 s | the same | [C33](../../VERIFIABLE-CLAIMS.md#c33) |
| A handshake of that hour | TDX: p50 94 ms, at most 490 ms. SEV-SNP: p50 58 ms, at most 10.3 s; 767 of 1609 took more than a second | the same | [C33](../../VERIFIABLE-CLAIMS.md#c33) |
| A handshake with the verifier built in, and with a Verifier on another machine | 230 ms, in which the chip's certificate is fetched, and 125 ms | `n2d-standard-4`, the Verifier on `e2-standard-4` | [C31](../../VERIFIABLE-CLAIMS.md#c31) |
| A handshake at Azure | 104 ms | `Standard_DC4as_v5` | [C36](../../VERIFIABLE-CLAIMS.md#c36) |
| Evidence in a handshake, each way | SEV-SNP: 15,088 bytes at Google Cloud, 4515 at Azure, 3402 at Amazon EC2. TDX: 10,704. With an NVIDIA H100: 19,286 | `n2d-standard-4`, `Standard_DC4as_v5`, `m6a.xlarge`, `c3-standard-4`, `Standard_NCC40ads_H100_v5` | [C55](../../VERIFIABLE-CLAIMS.md#c55), [C57](../../VERIFIABLE-CLAIMS.md#c57), [C59](../../VERIFIABLE-CLAIMS.md#c59), [C56](../../VERIFIABLE-CLAIMS.md#c56), [C20](../../VERIFIABLE-CLAIMS.md#c20) |
| The authority's private memory over two hours | TDX: at most 14,608 KB in 4901 jobs. SEV-SNP: at most 13,844 KB in 3223. The kernel also keeps pages of its two files, up to 103 MB, and takes them back when it needs memory. Open descriptors: at most 14 | `c3-standard-8`, `n2d-standard-8` | [C34](../../VERIFIABLE-CLAIMS.md#c34) |
| Disk for each job | TDX: 48 KB. SEV-SNP: 52 KB. The audit log takes 34 to 37 KB of it, in sixteen events, and the view of the job 14 to 16 KB | the same | [C34](../../VERIFIABLE-CLAIMS.md#c34) |
| Verifying an audit log | 78,416 events in 6.3 s on TDX, 51,568 in 5.0 s on SEV-SNP | the same | [C34](../../VERIFIABLE-CLAIMS.md#c34) |
| An hour of 1609 jobs with `audit.segment_events` at 5000 and `queue.retain_finished_seconds` at 1200 | Five segments closed, of 16 MiB each; the open one and the store of jobs at most 16 MiB each. The six files verify as one chain in 2.5 s, and the authority, started again over them, is ready in 10.7 s | `n2d-standard-8` | [C38](../../VERIFIABLE-CLAIMS.md#c38) |
| From the deploy command to a model EXACT and a verified log | SEV-SNP: 224 to 271 s at Google Cloud, 252 to 343 s at Azure, 264 to 328 s at Amazon EC2. TDX: 263 to 290 s | `n2d-standard-4`, `Standard_DC4as_v5`, `m6a.xlarge`, `c3-standard-4` | [C55](../../VERIFIABLE-CLAIMS.md#c55), [C57](../../VERIFIABLE-CLAIMS.md#c57), [C59](../../VERIFIABLE-CLAIMS.md#c59), [C56](../../VERIFIABLE-CLAIMS.md#c56) |
| The same at Azure where the verifier refused hosts on the way | 399 to 480 s with 1, 658 s with 2: up to three minutes for each | `Standard_DC4as_v5` | [C57](../../VERIFIABLE-CLAIMS.md#c57) |
| That machine restarted, its power cut, or stopped and started, until both daemons serve again | SEV-SNP: 78 to 93 s at Google Cloud, 37 to 166 s at Azure, 82 to 93 s at Amazon EC2, where a stop moves it to another host. TDX: 45 to 62 s | the same | [C55](../../VERIFIABLE-CLAIMS.md#c55), [C57](../../VERIFIABLE-CLAIMS.md#c57), [C59](../../VERIFIABLE-CLAIMS.md#c59), [C56](../../VERIFIABLE-CLAIMS.md#c56) |
| The authority's server deleted in the middle of a job | A new server finishes the job 224 to 236 s later, and 489 s later where the package mirror was slow. About 50 s of it come after its packages are installed | two `n2d-standard-4` | [C28](../../VERIFIABLE-CLAIMS.md#c28) |
| A host with no route out | A job EXACT in 5.3 s, from caches filled before. The chip's certificate in them is valid for seven years | `n2d-standard-4` | [C29](../../VERIFIABLE-CLAIMS.md#c29) |
| The genome of a model of 0.5 billion parameters | 2.2 MB, 1/447 of the weights | `n2d-standard-8` | [C1](../../VERIFIABLE-CLAIMS.md#c1) |
| The genome of a model of 7 billion | 10.1 MB, 1/1502 of the weights. EXACT on the GPU that sealed it | `g2-standard-8`, NVIDIA L4 | [C16](../../VERIFIABLE-CLAIMS.md#c16) |
| The genome of a model of 32 billion, the largest measured | 33.6 MB beside about 65 GB. EXACT on the GPU that sealed it | `Standard_NCC40ads_H100_v5`, NVIDIA H100 | [C26](../../VERIFIABLE-CLAIMS.md#c26) |
| A job on a confidential GPU, with the loading of the base weights | 7 billion parameters: 18.5 s and 57.5 s in two runs. 32 billion: 232 s and 251 s | `Standard_NCC40ads_H100_v5`, NVIDIA H100 | [C17](../../VERIFIABLE-CLAIMS.md#c17), [C26](../../VERIFIABLE-CLAIMS.md#c26) |
| The integer door on a CPU and on a GPU | The same bytes, on 16 of 16 prompts at 0.5 billion parameters and on the 3 compared at 7 billion | `g2-standard-8`: Intel Xeon, NVIDIA L4 | [C19](../../VERIFIABLE-CLAIMS.md#c19) |
| Failover on an alarm, SEV-SNP to SEV-SNP | RTO 16.81 s and 21.47 s in two runs, RPO 9 s and 12 s | `n2d-standard-8` to `n2d-standard-4` | [C8](../../VERIFIABLE-CLAIMS.md#c8) |
| Failover on an alarm, to a confidential GPU in another cloud | RTO 24.99 s and 20.99 s, RPO 12 s | `n2d-standard-8` to `Standard_NCC40ads_H100_v5` | [C18](../../VERIFIABLE-CLAIMS.md#c18) |
| Failover on an alarm, to Intel TDX in another region | RTO 24.09 s and 23.29 s, RPO 12 s | `n2d-standard-8` to `c3-standard-4` | [C21](../../VERIFIABLE-CLAIMS.md#c21) |
| Failover after 15 s of silence, to a confidential GPU in another cloud | RTO 25.80 to 26.24 s in four runs, RPO 21 to 24 s | `n2d-standard-8` to `Standard_NCC40ads_H100_v5` | [C35](../../VERIFIABLE-CLAIMS.md#c35) |
| Failover after 30 s of silence, to a standby that goes on training | RTO 40.85 s, RPO 111 s. The standby seals its first generation 346 s later | two `n2d-standard-8` | [C62](../../VERIFIABLE-CLAIMS.md#c62) |
| Failover after 30 s of silence, one of three custodians lost with the primary | RTO 43.14 s, and 42.41 s the second time | three `n2d-standard-8`; custodians on `n2d-standard-2`, `m6a.large`, `Standard_DC4as_v5` | [C63](../../VERIFIABLE-CLAIMS.md#c63) |
| A move after 30 s of silence, in a fleet of five servers in three clouds | The model starts on the next server 45.9 s and 50.3 s after the loss | three `n2d-standard-8`, `m6a.2xlarge`, `Standard_DC8as_v5` | [C64](../../VERIFIABLE-CLAIMS.md#c64) |

`n2d`, `c3`, `g2` and `e2` are machines of Google Cloud, `m6a` of Amazon EC2,
`Standard_…` of Azure. Here `n2d` and `m6a` run AMD SEV-SNP, and `c3` runs Intel
TDX.

The jobs of C28, C29, C31 to C34, C36, C38, C55 to C57 and C59 restore a tiny
model made for the test, with a genome of 25 to 69 KB. A larger model adds the
loading of its own weights, as the row on a confidential GPU shows.

RTO runs from the alarm, or from the last word of a primary that goes silent, to
the model restored and gated. RPO is the age of the restored state at that
moment. It depends on how often the training saves one.

## Sizing an authority

Size a deployment by its rate, not by the time of one job. A job costs the
worker its restore and its answers. It costs the authority the handshake, the
disclosures and the gate.

| Setting | How to choose it |
| - | - |
| `runtime.max_sessions` of `sagvd`, 1 unless set | As many as the workers that work at once. Workers on one host share its cores, so put more of them on machines of their own |
| `runtime.dial_backoff_initial_ms` and `runtime.idle_between_jobs_ms` of `acp-compute` | Workers on SEV-SNP at Google Cloud should dial one after another. The host answers one request for a report at once and lets others wait up to about 10 s; a handshake by itself takes about 25 ms. TDX shows nothing of the kind |
| `queue.path` and `queue.max_waiting`, 1000 unless set | One job is in flight for each session. The others wait on disk and survive a restart. A thousand are 25 minutes of work at 40 jobs a minute; a submission past them is answered 429 (`queue_full`) |
| `audit.segment_events`, `audit.segment_max_age_seconds` and `queue.retain_finished_seconds` | By the size of the disk. `acpctl provision` writes 100,000 events, a day, and thirty days. At 40 jobs a minute that is about 220 MB for the open log, 2 GB of archives a day until you move them, and 24 to 28 GB of views once the thirty days are full ([ADR 0027](../adr/0027-the-audit-log-in-closed-segments.md)) |

## Not measured

- a load of more than two hours
- many workers on many hosts under one authority
- a Verifier reached across the Internet
- more than one confidential GPU in one restore
- a model of 70 billion parameters: in bfloat16 it does not fit into one GPU of
  94 GB
- in a fleet, two servers lost at once, and a network cut during a move
