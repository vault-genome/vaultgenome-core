# Commercial license

Vault Genome is licensed under **AGPL-3.0-or-later** ([LICENSE](LICENSE)). An
organization that cannot use it under the AGPL can take the same code under a
commercial license.

The conformance corpus, its harness and the conformance package
([`test/corpus/sev-snp`](test/corpus/sev-snp/),
[`tools/corpus-harness`](tools/corpus-harness/),
[`pkg/teeconformance`](pkg/teeconformance/)) are Apache-2.0 and need no
commercial license for any use.

To ask for one: info@thecapitalindex.com, or a
[GitHub discussion](https://github.com/vault-genome/vaultgenome-core/discussions).

## One code, two licenses

The build under the AGPL and the build under the commercial license are the same
code: no feature is held back and there is no enterprise edition
([ADR 0003](docs/adr/0003-agpl-commercial-dual-licensing.md)).

## When you do not need it

- You evaluate, audit, test or benchmark the code.
- You run it inside your organization, also on production data.
- You offer it over a network as it is. Section 13 of the AGPL is about your
  modifications, and an unmodified deployment has none.
- You modify it and publish the modifications under the AGPL.

## When you do

| What you do | Why |
| - | - |
| Link the libraries into a closed-source product or appliance | the AGPL would reach your source |
| Offer a modified build as a hosted service without publishing the changes | section 13 obliges you to publish them |
| Work under a rule that excludes copyleft code | the commercial license has none |
| Need a wider patent license | the AGPL's covers the contributions as they are |
| Need warranty, indemnity or agreed support | the AGPL gives none |

## What it adds

1. No obligation to publish your modifications.
2. A patent license for your licensed use. The patent applications are filed;
   no patent has been granted.
3. Warranty and indemnity, as agreed.
4. Support, response times and supported releases, as agreed.

The product's safeguards are the same under both licenses: a model moves only
under a policy its operator signed and only to a machine that has proved itself,
the operator's stop halts it, and every decision is in the audit log. None of
them can be bought off.

The price depends on the deployment, the support and the indemnity.

This page is an offer to discuss terms. The license is the agreement both sides
sign, and nothing here changes the AGPL license under which the code is
published.
