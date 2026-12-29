# ADR 0003 — AGPL-3.0-or-later and a commercial license

**Status:** Accepted, 2026-03-12. Amended 2026-10-23: three directories under
Apache-2.0 (decision 4).

## Context

- Whoever relies on this code for attestation and sealing has to be able to read
  it, build it and audit it.
- Whoever changes it and serves the changed version to others should publish the
  change.
- Some organizations cannot take copyleft code: it would be linked into a closed
  product, or a rule of theirs excludes it.
- A test suite that is to hold other people's verifiers to the same bytes has to
  be free for them to take into their own repositories.

## Decision

1. **AGPL-3.0-or-later is the default** ([`LICENSE`](../../LICENSE)). Its
   section 13 is about modifications: who runs a modified version over a network
   offers its source to the people who use it there. An unmodified deployment
   has nothing to publish.

2. **A commercial license is there for those who cannot use the AGPL**
   ([`COMMERCIAL-LICENSE.md`](../../COMMERCIAL-LICENSE.md)). It carries no
   obligation to publish modifications, and it has a patent license for the
   licensed use. Warranty, indemnity and support are in it as agreed.

3. **One code.** The build under the AGPL and the build under the commercial
   license are the same. No feature is held back, and there is no enterprise
   edition.

4. **Three directories are Apache-2.0**, with the documentation in them:
   [`pkg/teeconformance`](../../pkg/teeconformance/), the public conformance
   package; [`test/corpus/sev-snp`](../../test/corpus/sev-snp/), the corpus of
   genuine SEV-SNP reports; and
   [`tools/corpus-harness`](../../tools/corpus-harness/), the harness that runs
   any verifier over it. They are a contract, data and a runner: no daemon, no
   key handling and no protocol of the product. They are meant for the
   maintainers of other verifiers, and Apache-2.0 is the license of that
   ecosystem (go-sev-guest, snpguest, Veraison, Wycheproof). It also has an
   express patent license, which CC0 and CC-BY withhold by their text.

5. **The documentation in `docs/` is CC-BY-SA 4.0**, but for a page whose first
   line names another license. Test data of others that comes with a license file
   of its own stays under that license.

6. **Every Go, Python and shell file names its license** in its first ten lines,
   under the copyright line of [`NOTICE`](../../NOTICE). `make license-headers`
   requires `SPDX-License-Identifier: Apache-2.0` in the three directories and
   `SPDX-License-Identifier: AGPL-3.0-or-later` everywhere else.

7. **Contributors sign no agreement (CLA).** Each commit carries the sign-off of
   the Developer Certificate of Origin, and that is the whole of it
   ([`CONTRIBUTING.md`](../../CONTRIBUTING.md)). A contribution comes in under
   the license of the directory it changes.

8. **Patents.** Applications are filed; no patent has been granted. The AGPL's
   own patent license covers the contributions as they are. A wider one is a
   matter for the commercial license.

## Consequences

- To evaluate, audit or test the code, to run it inside an organization, to
  offer it unmodified over a network, or to change it and publish the changes
  takes no commercial license.
- To link it into a closed product, or to host a modified version without
  publishing the changes, takes one.
- CI refuses a file without its header and a commit without its sign-off.

## Alternatives

- **MIT or Apache-2.0 for all of it.** A modified version could be hosted
  without publishing the changes.
- **GPL-3.0.** It has no clause for use over a network.
- **SSPL.** The Open Source Initiative does not approve it, and many buyers of
  security software take it for closed.
- **BSL.** It becomes open after a delay. AGPL and a commercial license are the
  more familiar pair to those who review licenses.
- **Closed source.** Nobody could audit the attestation and the sealing.
