# Verifiable claims

Each claim is a measurement with its record. A row says what was measured; its
page has the hardware, the release, the record, the command that repeats it and
what it does not show. The records are in
[`vault-genome/evidence`](https://github.com/vault-genome/evidence), every file under its SHA-256, and a run is
repeated by its kit in [`scripts/hardware-test/`](scripts/hardware-test/).

| Word | What it means here |
| - | - |
| EXACT | the same bytes: of a sealed file restored, and of a model's outputs on the runtime that sealed it or through the integer door |
| EQUIVALENT | not the same bytes: the difference is measured, inside a declared tolerance, with the same first token and the same greedy continuation on the genome's own prompts |
| FAIL | the gate refuses, and nothing is set to work |
| pinned runtime | the class of device, the framework's build and the packages of the machine that sealed the genome |

## A model goes on when its server is lost

| | Claim | Measured |
| - | - | - |
| <a id="c8"></a>[C8](https://github.com/vault-genome/evidence/blob/main/claims/C08.md) | A model under attack goes on at another machine because its operator signed for it | RTO 16.81 s, from the tripwire's alarm to the model restored and proven on another machine; RPO 9.00 s; EXACT on 16 of 16 prompts |
| <a id="c14"></a>[C14](https://github.com/vault-genome/evidence/blob/main/claims/C14.md) | The escrow key is sealed to the authority's chip, and a stolen sentinel key is no use on a machine of another measurement | Failover from a chip-sealed escrow key: RTO 23.98 s, RPO 9.00 s, EXACT on 16 prompts; a sentinel's stolen key on a machine of another launch measurement moved nothing |
| <a id="c18"></a>[C18](https://github.com/vault-genome/evidence/blob/main/claims/C18.md) | A model under attack goes on at a confidential GPU in another cloud | RTO 24.99 s from the alarm on Google Cloud to the model proven on an attested H100 on Azure; RPO 12.00 s; EQUIVALENT within 1.52e-4 |
| <a id="c21"></a>[C21](https://github.com/vault-genome/evidence/blob/main/claims/C21.md) | A model under attack on AMD goes on at an Intel TDX machine | RTO 24.09 s from the alarm on an AMD server to the model proven on an Intel TDX machine; RPO 12.00 s; EQUIVALENT within 1.45e-4 |
| <a id="c22"></a>[C22](https://github.com/vault-genome/evidence/blob/main/claims/C22.md) | The authority refuses seven wrong orders for seven reasons, and moves once | 8 policies against one attack: 7 refused, each for its own reason; one restored the last intact state, EXACT on 16 prompts; 16 signed events |
| <a id="c35"></a>[C35](https://github.com/vault-genome/evidence/blob/main/claims/C35.md) | A server that goes dark without a word is replaced in 26 seconds, on a confidential GPU across the Atlantic | RTO 26.24 s, 15 s of it the silence the policy waits for; RPO 21.00 s; the model EQUIVALENT on an NVIDIA H100 |
| <a id="c61"></a>[C61](https://github.com/vault-genome/evidence/blob/main/claims/C61.md) | Training goes on at another machine after a loss, and ends where one uninterrupted run ends, byte for byte | The model is back in 40.30 s; the standby trains steps 160 to 240; all 7 files and 240 loss values equal an uninterrupted run's |
| <a id="c62"></a>[C62](https://github.com/vault-genome/evidence/blob/main/claims/C62.md) | A standby goes on by itself after a failover: it trains, seals and answers | 28 checks of 28: the model is restored 40.85 s after the loss, trains on, answers 26 times and is sealed again 346 s later |
| <a id="c63"></a>[C63](https://github.com/vault-genome/evidence/blob/main/claims/C63.md) | Custodians in three clouds give the key back after the primary and a custodian are lost at once, twice in a row | Twice the primary and a custodian are lost at once; twice the model is back, EXACT, within 43.14 s and 42.41 s |
| <a id="c64"></a>[C64](https://github.com/vault-genome/evidence/blob/main/claims/C64.md) | A model moves by itself between five servers in three clouds, through three losses in a row | Three servers destroyed in a row; each time the model is EXACT on the next; the first two moves take 45.9 s and 50.3 s |

## A model as a genome

| | Claim | Measured |
| - | - | - |
| <a id="c1"></a>[C1](https://github.com/vault-genome/evidence/blob/main/claims/C01.md) | A fine-tuned model travels as 2.2 MB instead of 988 MB | A LoRA fine-tune of Qwen2.5-0.5B-Instruct sealed into a genome of 2,208,446 bytes; the base model is not in it, only the digests of its files |
| <a id="c2"></a>[C2](https://github.com/vault-genome/evidence/blob/main/claims/C02.md) | The sealed recipe makes the same adapter again, bit for bit | A fine-tune's sealed recipe, run again on the same machine, gives the same adapter bit for bit: largest difference 0.0, every training loss identical |
| <a id="c3"></a>[C3](https://github.com/vault-genome/evidence/blob/main/claims/C03.md) | Opening a sealed genome gives its files back byte for byte, or nothing | 5 files, 2,202,926 bytes, sealed on one machine and opened on another: every file matches the digest it was sealed under |
| <a id="c4"></a>[C4](https://github.com/vault-genome/evidence/blob/main/claims/C04.md) | On the runtime that sealed it, the restored model answers bit for bit as before | EXACT at rung 0, `pinned-replay`: the restored model answers 16 of 16 prompts bit for bit as when it was sealed, largest error 0 |
| <a id="c5"></a>[C5](https://github.com/vault-genome/evidence/blob/main/claims/C05.md) | On other hardware the gate says EQUIVALENT, not EXACT, and by how much | A model sealed on AMD is EQUIVALENT on NVIDIA L4 and Intel Xeon: largest difference 1.907e-4 and 1.450e-4, tolerance 1e-2, 16 of 16 prompts |
| <a id="c6"></a>[C6](https://github.com/vault-genome/evidence/blob/main/claims/C06.md) | In floating point a CPU and a GPU give different bytes from the first transformer block on | Intel CPU and NVIDIA L4 part at the first transformer block on 16 of 16 prompts: up to 1.5e-4 in float32, 9.5e-6 in float64 |
| <a id="c11"></a>[C11](https://github.com/vault-genome/evidence/blob/main/claims/C11.md) | The worker restores a real fine-tune in memory, and the authority's gate says EXACT | EXACT on every prompt of a fine-tune restored from memory where it was sealed, by a test that runs on each change of the worker |
| <a id="c16"></a>[C16](https://github.com/vault-genome/evidence/blob/main/claims/C16.md) | A 7B model travels as a 10 MB genome and comes back EXACT on the GPU that sealed it | The genome of a fine-tuned Qwen2.5-7B-Instruct is 10,142,001 bytes; restored on the NVIDIA L4 that sealed it, EXACT on 16 of 16 prompts |
| <a id="c19"></a>[C19](https://github.com/vault-genome/evidence/blob/main/claims/C19.md) | The integer door gives the same bytes on a CPU and on a GPU | The same genome gives the same bytes on Intel Xeon and NVIDIA L4: 16 of 16 prompts at 0.5B, 3 of 3 compared at 7B |
| <a id="c26"></a>[C26](https://github.com/vault-genome/evidence/blob/main/claims/C26.md) | A 32B model is restored EXACT on one confidential H100 | A fine-tuned Qwen2.5-32B-Instruct, a genome of 33,632,423 bytes, restored on an attested NVIDIA H100: EXACT on 16 of 16 prompts |

## Machines that prove themselves

| | Claim | Measured |
| - | - | - |
| <a id="c7"></a>[C7](https://github.com/vault-genome/evidence/blob/main/claims/C07.md) | AMD SEV-SNP machines on Google Cloud and Azure are verified to AMD's root | Reports verified to AMD's root: a Milan chip on Google Cloud, a Genoa chip on Azure; a measurement off the operator's list got no key |
| <a id="c12"></a>[C12](https://github.com/vault-genome/evidence/blob/main/claims/C12.md) | Authority and worker prove their chips to each other, and each decision is logged before it takes effect | EXACT on 6 of 6 prompts in 4.30 s; a worker without the chip refused at the handshake; 7 signed events on a verified log |
| <a id="c15"></a>[C15](https://github.com/vault-genome/evidence/blob/main/claims/C15.md) | On Intel TDX, authority and worker prove their machines up to Intel's root | EXACT on 6 of 6 prompts in 3.37 s, both sides attested on Intel TDX; a worker without TDX refused; 17 signed events verified |
| <a id="c17"></a>[C17](https://github.com/vault-genome/evidence/blob/main/claims/C17.md) | A 7B model is restored on an attested NVIDIA H100 in confidential-computing mode | A 7B genome restored on an attested NVIDIA H100 in confidential mode: EXACT on 16 of 16 prompts in 18.5 s; an unattested worker refused |
| <a id="c20"></a>[C20](https://github.com/vault-genome/evidence/blob/main/claims/C20.md) | The verifier checks the H100's own report, measurement by measurement | A live H100 passes the verifier's own check: signature, chain to NVIDIA's root, firmware id, every measurement as in NVIDIA's signed manifests, 64 values each |
| <a id="c30"></a>[C30](https://github.com/vault-genome/evidence/blob/main/claims/C30.md) | The appraisal can be left to a Veraison Verifier, and its answer is checked | Veraison's answer on a real AMD SEV-SNP report: affirming, signature and nonce verified, the measurement equal to the pin, round trip 371 ms |
| <a id="c31"></a>[C31](https://github.com/vault-genome/evidence/blob/main/claims/C31.md) | On SEV-SNP both sides leave the appraisal to a Verifier on another machine | Each side's report appraised by a Verifier on another machine: handshake 125 ms, EXACT on 6 of 6 prompts; three kinds of wrong session refused |
| <a id="c36"></a>[C36](https://github.com/vault-genome/evidence/blob/main/claims/C36.md) | On an Azure Confidential VM both sides prove their chip, and the model comes back EXACT | Each side's chip verified in a 104 ms handshake; the job comes back EXACT, 6 of 6 fixtures, after 7 s; two impostors refused |
| <a id="c46"></a>[C46](https://github.com/vault-genome/evidence/blob/main/claims/C46.md) | A chip below AMD's published firmware floors gets no key, and what the chip said is on the record | A Milan chip at SNP 0x1f, microcode 0xe1 gets the key; under a floor of SNP 0x20, one above it, the release is refused |
| <a id="c47"></a>[C47](https://github.com/vault-genome/evidence/blob/main/claims/C47.md) | Two implementations nobody here wrote read AMD's reports as the product does, and no altered byte passes | 107 genuine reports verify in the product and in Google's `go-sev-guest`, 19 fields equal; with one byte of 1184 changed neither accepts a report |
| <a id="c49"></a>[C49](https://github.com/vault-genome/evidence/blob/main/claims/C49.md) | The AWS Nitro verifier, written from AWS's specification, verifies documents of production enclaves | Four documents of production enclaves in two regions verify: five certificates up to AWS's root, debug mode off, PCR0 the image expected |
| <a id="c53"></a>[C53](https://github.com/vault-genome/evidence/blob/main/claims/C53.md) | On Google Cloud's SEV-SNP the chip does not measure the kernel; with the vTPM the boot is held too | Four boots of one machine: the pinned boot is accepted, also after a reboot; another kernel is refused, and the sealed key file stays closed |
| <a id="c54"></a>[C54](https://github.com/vault-genome/evidence/blob/main/claims/C54.md) | On Azure a server is admitted by the boot its policy names, and refused on another | A worker whose boot the policy does not name is refused after 1 s; pinned, the same worker gates EXACT, 6 of 6 fixtures |
| <a id="c58"></a>[C58](https://github.com/vault-genome/evidence/blob/main/claims/C58.md) | On Amazon EC2 the chip's report verifies under AWS's key from AMD, and its measurement is AWS's published firmware | The report verifies under AWS's key from AMD (VLEK); the measurement equals AWS's published UEFI, measured apart; the gate is EXACT, 6 of 6 |

## Keys

| | Claim | Measured |
| - | - | - |
| <a id="c23"></a>[C23](https://github.com/vault-genome/evidence/blob/main/claims/C23.md) | An authority on Intel TDX keeps its escrow key sealed to the vTPM and moves a model with it | Failover by an authority on Intel TDX from a vTPM-sealed escrow key: RTO 20.27 s, RPO 12.00 s; the model EQUIVALENT within 1.45e-4 |
| <a id="c24"></a>[C24](https://github.com/vault-genome/evidence/blob/main/claims/C24.md) | The authority runs from key files sealed to its chip, and a failover completes from them | Three key files sealed to the authority's chip in place; the failover from them: RTO 22.10 s, RPO 9.00 s, EXACT on 16 prompts |
| <a id="c25"></a>[C25](https://github.com/vault-genome/evidence/blob/main/claims/C25.md) | The sentinel's key is sealed to its server's chip, and the stolen file does not open elsewhere | The sentinel's sealed key, stolen, does not open on another AMD chip; the failover on its word: RTO 18.53 s, RPO 9.00 s, EXACT |
| <a id="c28"></a>[C28](https://github.com/vault-genome/evidence/blob/main/claims/C28.md) | The authority's server is deleted, and a fresh one becomes the same authority | The authority's server deleted: a new one finishes the lost job under the same keys 236.1 s later, 50.5 s after its packages are installed |
| <a id="c50"></a>[C50](https://github.com/vault-genome/evidence/blob/main/claims/C50.md) | The client of AWS KMS signs as AWS specifies, and KMS accepts the signature | AWS KMS accepts the signature, and refuses a wrong secret, a date twenty minutes behind and an access key it does not know |
| <a id="c51"></a>[C51](https://github.com/vault-genome/evidence/blob/main/claims/C51.md) | A secret sealed to an enclave's image opens in that enclave alone, through AWS KMS | Of seven Decrypt calls in CloudTrail, KMS grants one, to the production enclave of the right image; the other six are refused |
| <a id="c52"></a>[C52](https://github.com/vault-genome/evidence/blob/main/claims/C52.md) | A genome's key goes from Google Cloud into an AWS Nitro enclave, once the enclave's document is verified | The enclave restores a 16 MiB genome, confirmed 10.5 s after the authorization; four other releases are refused, each on the record |

## The authority at work

| | Claim | Measured |
| - | - | - |
| <a id="c13"></a>[C13](https://github.com/vault-genome/evidence/blob/main/claims/C13.md) | The authority takes a job through nine stages, each a signed decision on the log | One job through nine stages in 4.48 s, EXACT on 6 of 6 prompts; 10 transitions, every decision signed, 17 events on a verified log |
| <a id="c29"></a>[C29](https://github.com/vault-genome/evidence/blob/main/claims/C29.md) | A host with no way out to the Internet goes on verifying from its caches | All egress denied: a job EXACT on 6 of 6 prompts from the cache; with the cache wiped, the handshake refused, naming AMD's service |
| <a id="c32"></a>[C32](https://github.com/vault-genome/evidence/blob/main/claims/C32.md) | One authority serves three workers at once | Six jobs on SEV-SNP take 17.2 s with three sessions, 27.7 s with one; on TDX 9.8 s and 23.7 s; all EXACT |
| <a id="c33"></a>[C33](https://github.com/vault-genome/evidence/blob/main/claims/C33.md) | One authority serves three workers for an hour, and no job fails | In an hour 2429 jobs on Intel TDX, 40.4 a minute, and 1607 on AMD SEV-SNP, 26.7 a minute: every one EXACT, none failed |
| <a id="c34"></a>[C34](https://github.com/vault-genome/evidence/blob/main/claims/C34.md) | The authority's private memory stays under 15 MiB through two hours and 4901 jobs | The authority's private memory: at most 14,608 KB over 4901 jobs on Intel TDX, 13,844 KB over 3223 on AMD SEV-SNP, two hours each |
| <a id="c38"></a>[C38](https://github.com/vault-genome/evidence/blob/main/claims/C38.md) | The audit log closes into segments under load and still verifies as one chain | In an hour of 1609 jobs the audit log closes five segments; its six files, 25,749 events, verify as one chain in 2.5 s |
| <a id="c48"></a>[C48](https://github.com/vault-genome/evidence/blob/main/claims/C48.md) | An auditor's own tool, with none of the product's code, reads the audit log to the same verdict | On 77 genuine logs, 1,008 events, `verify_audit.py` and `acpctl audit verify` give the same verdict, count and tip; both refuse six altered ones |
| <a id="c60"></a>[C60](https://github.com/vault-genome/evidence/blob/main/claims/C60.md) | With no terminal, the console verifies the chip, sets the stop and moves a model from Ohio to Ireland | 45 steps of 45 pass; the model is handed over in 0.60 s, and the second server gates it EXACT in 7.1 s |

## Cryptography and protocols

| | Claim | Measured |
| - | - | - |
| <a id="c40"></a>[C40](https://github.com/vault-genome/evidence/blob/main/claims/C40.md) | A key is released under X25519, P-384 or the ML-KEM-1024 + P-384 hybrid, as the deployment's profile says | The key is released under X25519, P-384 and ML-KEM-1024 + P-384, each restore confirmed, and refused to an unlisted guest and under the operator's stop |
| <a id="c42"></a>[C42](https://github.com/vault-genome/evidence/blob/main/claims/C42.md) | The product runs with FIPS 140-3 enforcement on, under the `fips` and `cnsa` profiles | Every program reports `fips140=only module=v1.0.0 enforced=true`, and the runs pass: a key released, both gates EXACT, both audit logs verified |
| <a id="c43"></a>[C43](https://github.com/vault-genome/evidence/blob/main/claims/C43.md) | The records are signed under ECDSA P-384 where the profile asks for it, and verify under it | In two regions under `cnsa` the job is EXACT and both audit logs, 17 and 10 events, verify under `ecdsa-p384-sha384`; the same under `fips` |
| <a id="c44"></a>[C44](https://github.com/vault-genome/evidence/blob/main/claims/C44.md) | A 7B model trained on a confidential H100 comes back EXACT with every program under FIPS enforcement | A 7B genome of 10,149,791 bytes: the job EXACT on the H100, 16 of 16 fixtures, after 56 s, every Go program under `fips140=only` |
| <a id="c45"></a>[C45](https://github.com/vault-genome/evidence/blob/main/claims/C45.md) | The daemons' protocols are checked in ProVerif against an attacker who owns the network: 160 models, 1,035 verdicts | ProVerif 2.05 gives 1,035 recorded verdicts on 160 models; every push to the repository repeats the run and compares it query by query |

## Releases and deployment

| | Claim | Measured |
| - | - | - |
| <a id="c9"></a>[C9](https://github.com/vault-genome/evidence/blob/main/claims/C09.md) | A release can be verified to its source and rebuilt byte for byte | v0.16.0: 33 of 33 files match the signed list, 67 of 67 signatures verify with and without a network, 29 files rebuilt byte for byte |
| <a id="c10"></a>[C10](https://github.com/vault-genome/evidence/blob/main/claims/C10.md) | Twenty-two checks stand between a change and the main branch | The gate runs 22 checks on every change, the tests of eleven of eleven invariants among them; one command runs 17 of the 22 locally |
| <a id="c27"></a>[C27](https://github.com/vault-genome/evidence/blob/main/claims/C27.md) | A release taken from its page verifies, deploys and proves a model on a confidential VM | v0.16.0 taken from its page: 67 signatures verified, then the downloaded programs on a confidential VM prove a model EXACT on 6 of 6 prompts |
| <a id="c37"></a>[C37](https://github.com/vault-genome/evidence/blob/main/claims/C37.md) | One command prepares a deployment on AMD SEV-SNP in 10.6 seconds, its key files sealed to the chip | `acpctl provision` takes 10.6 s and seals eight key files to the chip; the first job on what it wrote comes back EXACT |
| <a id="c39"></a>[C39](https://github.com/vault-genome/evidence/blob/main/claims/C39.md) | Two hosts in two clouds, on two chips, are joined by three commands | The three commands take 10.5 s, 0.58 s and 0.03 s; across the Internet the first job comes back EXACT in 6.2 s |
| <a id="c41"></a>[C41](https://github.com/vault-genome/evidence/blob/main/claims/C41.md) | Reference design 01, a bank in two regions, runs end to end in 317 seconds from one command | 317 s from the command to the third party's verdict: the job EXACT, the standby's restore gated EXACT, four refusals, both audit logs verified |
| <a id="c55"></a>[C55](https://github.com/vault-genome/evidence/blob/main/claims/C55.md) | One command deploys the signed release on Google Cloud's AMD SEV-SNP, proven in 251 seconds | 251 s from the command to a gate EXACT and a verified audit log; after a hard reset the services are back in 87 s |
| <a id="c56"></a>[C56](https://github.com/vault-genome/evidence/blob/main/claims/C56.md) | One command deploys the signed release on Google Cloud's Intel TDX, proven in 287 seconds | 287 s from the command to a gate EXACT and a verified audit log; after a hard reset the services are back in 59 s |
| <a id="c57"></a>[C57](https://github.com/vault-genome/evidence/blob/main/claims/C57.md) | One command deploys the signed release on Azure in 293 seconds; a host below AMD's firmware floor is refused | 293 s from the command to a gate EXACT and a verified audit log; a host with SNP firmware 0x17, below 0x1b, is refused |
| <a id="c59"></a>[C59](https://github.com/vault-genome/evidence/blob/main/claims/C59.md) | One command deploys the signed release on Amazon EC2 in 328 seconds; stopped and started, it comes back by itself | 328 s from the command to a gate EXACT and a verified audit log; after a stop and start it is back in 82 s |

<a id="what-we-do-not-claim"></a>
## Limits

What the product does not do today is in [KNOWN_ISSUES.md](KNOWN_ISSUES.md), by
subject; what a measurement does not show is on the claim's own page.
