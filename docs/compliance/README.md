# Compliance: the controls, and what they contribute to a bank's requirements

For the risk function of a buyer, after the engineering review: for the requirements you
are held to, what does this software do, what shows it, and what stays yours?

| Page | What it holds |
| - | - |
| [The control catalogue](controls.md) | everything the software does by construction, VG-001 to VG-050: where in the code, what shows it, its trust boundary and its limit |
| [The banking map](banking.md) | DORA and its RTS on ICT risk management, 23 NYCRR Part 500, PCI DSS v4.0.1 by requirement number, the FFIEC booklet, the X9 and NIST registries for the cryptography in use, and what the bank does itself |
| [The SEV-SNP TCB floors](sev-snp-tcb-floors.md) | what each chip of AMD's is held to: every SEV-SNP bulletin that prints a value a report shows, by product, with the day it was read (VG-039) |
| [The OpenSSF badge](openssf-best-practices.md) | each criterion of the OpenSSF Best Practices badge, and where in the tree it is met |

Banking is the sector mapped. The catalogue serves any other: a map cites its controls by
number.

## What these pages are

They put a control with its proof next to the requirement it serves. They are no
certification, attestation or statement of conformity, and they call nothing "compliant"
or "certified". The regulations are addressed to the institutions that run the software.
An institution meets them with its own policies, people and processes, of which a
deployment is one part.

The maintainers' organization holds no certification (SOC 2, ISO/IEC 27001), and nobody
has been commissioned to audit it. The OpenSSF badge is earned on the tree and speaks of
the tree.

## How to use them

- To prepare a review, read the map of your sector, then the controls it cites, then
  their [claims](../../VERIFIABLE-CLAIMS.md). Every measured number in a map is in the record
  of a claim.
- For a security questionnaire, the catalogue answers what is asked about the software.
  What is asked about the maintainers' organization (screening, training, insurance,
  reporting of incidents) is answered by the maintainers.
- For an audit, the maps give the article and paragraph numbers of the published texts, and
  the auditor has the texts. Of PCI DSS they give the requirement's number and its topic in
  our words, because the Council's license does not allow its text to be reproduced here.

## What keeps them true

A test on every change holds the pages to the tree (`test/doctrine/catalogue_test.go`):
each file, test, setting, claim and decision they name exists, what they count is counted,
and every decision has its place in the catalogue. A map is revised when its texts change
or when a control it cites changes its meaning. The
[threat model](../security/threat_model.md) cites controls by the same numbers; the number
of a retired control is not given to another.
