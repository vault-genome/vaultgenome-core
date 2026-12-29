#!/usr/bin/env bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# The judge of the veraison-live kit: the client through which a daemon asks a
# Verifier about its peer's chip goes through one session with a live Veraison.
#
# Usage: check.sh <record>
# shellcheck source-path=SCRIPTDIR source=../judge.sh
. "$(dirname "$0")/../judge.sh"

ask "the test of that client ran against Veraison and passed" lines 1 go-test.log '^--- PASS: TestRATSVerifier_LiveVeraison_GCPSEVSNPReport '
ask "Veraison's signed answer affirms the report of a real AMD SEV-SNP guest: genuine hardware, encrypted memory" \
  holds '(lambda r: r["ear.status"] == "affirming" and r["ear.trustworthiness-vector"]["hardware"] == r["ear.trustworthiness-vector"]["runtime-opaque"] == 2)(answer(a)["submods"]["SEVSNP"])' ear.jwt
ask "the answer is of this session: it has the nonce the session was opened with" \
  holds 'base64.urlsafe_b64decode(answer(a)["eat_nonce"] + "==") == bytes.fromhex(b["session_nonce_hex"]) != b""' ear.jwt summary.json
ask "the client read the guest's measurement from the report by itself, and it was the one it had been told to expect" \
  holds 'a["local_measurement_equals_pin"] is True and len(bytes.fromhex(a["measurement_hex"])) == 48' summary.json
ask "every file of the record is as its sums say" \
  holds '(lambda sums: set(sums) == {"well-known.json", "ear.jwt", "summary.json", "go-test.log", "metadata.txt"} and all(digest(f) == s for f, s in sums.items()))({l.split()[1]: l.split()[0] for l in a.splitlines()})' sha256sums.txt

verdict "a live Veraison affirmed the report of a real chip, and the client checked its answer"
