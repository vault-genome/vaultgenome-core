<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

# Terminology

The names and words of the project. Two kinds of rules:

- **§4, names that are not used,** is enforced: `scripts/terminology_check.sh`
  (sub-check 09 of the gate) fails where one of them stands in the source or the
  pages.
- **§5, preferred words,** is advice. The words it speaks of ("restore",
  "backup") are also ordinary English and stand in many correct sentences, so no
  check reads them.

## 1. Canonical names

| Concept | Term |
|---|---|
| The product | **Vault Genome**; `vaultgenome` in the names of modules and packages |
| The sealed, content-addressed artifact | **genome** |
| Producing a genome | **seal** |
| Bringing a genome back, byte for byte | **rewind** |
| Reproducing behavior by computing again | **regenerate** |
| The equivalence decision over a regeneration | **verdict** (EXACT / EQUIVALENT / FAIL) |

## 2. Why these names

The names of §4 describe a store of weights. What the product gives is the
continuity of an AI system across hardware and time, proven by attested,
deterministic regeneration. The canonical names say that.

## 3. What the check reads

Files `*.go`, `*.md`, `*.yml`, `*.yaml`, `*.proto` and `*.sh` of the repository,
without `test/doctrine/` (tests that hold the names to prove that the check finds
them), the script itself, this page, `vendor/`, `dist/` and `bin/`.

## 4. Names that are not used (enforced)

Matched as whole words, upper and lower case as written:

- `NSV`
- `neural_seed`
- `NeuralSeedVault`
- `neural_seed_vault`
- `genome_vault`

## 5. Preferred words (advice)

For new prose and new identifiers. Existing ordinary English stays as it is.

| Prefer | Over | Because |
|---|---|---|
| rewind | restore, where the bytes come back exactly | "rewind" names the guarantee; "restore" is generic |
| regenerate | reconstruct, rebuild | a regeneration is gated by the equivalence verdict |
| sealed genome | backup | a genome is content-addressed and answers for itself at the gate; a copy does neither |
| seal | encrypt and store | what is sealed opens with a key that is not in the file, and the authority gives that key to an attested machine alone |
| genome, sealed content | model file, weights file | the unit is the whole sealed genome, not a loose file |
