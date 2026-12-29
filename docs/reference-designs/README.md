# Reference designs

Each design takes one kind of organization and shows how the product fits it: the
machines, what runs on each, the threats, the measured figures and the kit that
plays the design on real hardware. The organizations are examples, not
customers.

| Design | What it is for | Machines | Kit |
| --- | --- | --- | --- |
| [01: a bank that keeps its models across two clouds](01-tier1-bank-model-continuity.md) | A model comes back in another cloud after an attack or a loss, with a record for the auditor | Google Cloud on AMD SEV-SNP and Intel TDX; Azure on SEV-SNP and the NVIDIA H100 | [`reference-design-01`](../../scripts/hardware-test/reference-design-01/README.md) |
| [04: an AI lab whose fine-tune goes on after a server is lost](04-ai-lab-training-continuity.md) | A training run goes on by itself, from server to server | AMD SEV-SNP on Google Cloud, Amazon EC2 and Azure | [`fleet-ring`](../../scripts/hardware-test/fleet-ring/README.md) |

Take the design nearest to your case and hold it to three pages: the
[threat model](../security/threat_model.md), the
[known limits](../../KNOWN_ISSUES.md) and the [controls](../compliance/controls.md).
Then run its kit in your own accounts. The figures it prints are yours.
