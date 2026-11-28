#!/usr/bin/env bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# The authority-quorum kit's checks: what a record must say for the run to
# have shown what its mode is for.
#
#   quorum  the primary and one custodian lost at once; two custodians each
#           decide and each release a share; the standby assembles the key
#           and restores the last generation; then it goes on by itself,
#           its own sentinel deals what training makes there to the same
#           custodians, and each of them records the chain it continues
#   alone   one custodian lost with the primary and one away. The one that
#           is left releases its share, and no key comes to be: its decision
#           runs out the life the policy gives it, the standby is done with
#           its share, and it is a custodian still. Killed in the middle of
#           a failover and started again, it goes on with the decision on
#           its own log; the custodian that was away comes back, and the
#           two give the key
#   behind  a standby two generations behind, and a custodian whose copy of
#           the outbox has lost its oldest record: nothing that opens what
#           the standby holds was destroyed, and that generation comes back
#   quarantine  a policy that distrusts what was sealed shortly before the
#           trigger, and a primary lost while its newest generation is that
#           young: the standby names the generation before it, sealed
#           before the quarantine and the first of its run in a segment of
#           time, and it comes back; nothing is refused, and nothing
#           stepped back from
#   restart the sentinel killed, its tripwire touched and the model
#           changed while it was down, and the sentinel started again: it
#           holds the tripwire to what it was armed with, reports, and
#           seals nothing; the two custodians fail over on its report, and
#           the last generation comes back
#   rearmed the sentinel stopped, its tripwire touched and armed again
#           with the sentinel's key, and no policy that names the new
#           arming; the two custodians killed and started again while it
#           speaks on that arming, each going on from the sentinel's last
#           word that it kept: what the sentinel seals from then on, under
#           its key and its chip's report, the two custodians each refuse;
#           the standby steps back, and the last generation sealed on the
#           arming the policy names comes back
#   follows the primary lost and no custodian with it. One custodian has
#           lost the key its share of the newest generation was dealt to:
#           started again, it finds its share dealt to a key it has no
#           record of and puts that on its record, once; it decides, says
#           so to the standby and releases nothing. Another has that share
#           spoiled in its copy of the outbox: the file is another than
#           the one the record of the sentinel names by its digest, so it
#           finds no fault, takes the file the record names from the
#           standby, and gives its share. It and the third give the key,
#           and the standby goes on; its training waits for the word of
#           the first that it was refused. The first follows them — by
#           the record with which the standby's sentinel continues the
#           chain, and their two words beside its shares — and records
#           the chain once. Its share of that generation went to a key it
#           has destroyed: it says so, the standby's sentinel seals the
#           state anew, and all three hold their shares of that
#   word    two custodians away while generation 2 is sealed, back with
#           copies that end at generation 1 and the sentinel's word that
#           names it; the path to the standby does not carry the
#           sentinel's later word for a time: neither refuses meanwhile,
#           and once it is carried generation 2 comes back
#   replace part two of the kit: the acceptance under a policy that names
#           a reserve of one machine. The two custodians that stay hold the
#           one lost with the primary lost, and the replacement they open
#           by themselves brings the machine of the reserve into its place:
#           the shares of every generation they hold dealt anew and put in
#           force by all three, the keys of the old shares destroyed, no
#           key assembled anywhere; the standby's sentinel deals to the set
#           the re-dealing left. Then the operator's next policy — the
#           standby that went on its primary, a new standby C, the set in
#           force its custodians —; that primary and one custodian lost at
#           once, and the machine that came in gives the key to C with the
#           one that stayed
#   replace-alone  what part two refuses: under that policy the primary
#           and custodians 1 and 3 lost at once. Custodian 2 releases its
#           share, which is no key, and the standby restores nothing; its
#           decision runs out its life and it decides again, a custodian
#           still. It holds 1 and 3 lost, finds neither decided lost — no
#           other custodian holds them so —, and opens no replacement; the
#           machine of the reserve has nothing of a re-dealing
#   replace-stranger  what part two refuses: a machine no policy names is
#           not heard. Machine X, with keys and a chip of its own, stands
#           where the policy says the machine of the reserve answers while
#           the two that stay open the replacement: each refuses what it
#           answers, saying why, and gives it nothing of the re-dealing.
#           The path then leads to the machine of the reserve, which was
#           reached by nobody before, and the replacement brings it in as
#           in replace
#   preflight  the layout of three clouds before anything else of a run
#           stands: the three custodians alone, each as far as its keys on
#           its own chip — the two outside the cloud of the run's store
#           reached, started and carried the programs by the postman
#
# In every mode each custodian that was left kept, beside its audit log,
# the last heartbeat of the sentinel that it counted: the one its trigger
# stands on (ADR 0042, step 9g).
#
# In every mode the tripwire was armed before the policy was signed, and
# the policy names what it was armed with (ADR 0043); and the operator
# said what verifies a report of each family of chip the policy names,
# and every machine that verifies holds a registry built from that. And
# each machine held its own chip to the release's verifier before
# anything was asked of it (lib.sh, admit).
#
# A record of the layout of three clouds (layout.txt) is held to that
# layout as well: the custodians on three families of chip in three
# clouds, each cloud's own word for its machine, and what the run's
# postman carried to the two custodians outside Compute Engine and back.
#
# run.sh and dry-run.sh end with it; a record brought back earlier can be
# held to it again. It reads the record and writes nothing to it.
#
# Usage: check.sh <evidence directory>
set -uo pipefail

EVIDENCE="${1:?usage: check.sh <evidence directory>}"
[ -d "$EVIDENCE" ] || { echo "no record at $EVIDENCE"; exit 2; }
MODE="$(cat "$EVIDENCE/mode.txt" 2>/dev/null || echo quorum)"
P="$EVIDENCE/primary"; B="$EVIDENCE/standby"; O="$EVIDENCE/operator"
C() { echo "$EVIDENCE/custodian-$1"; }
leg() { sed -n "s/^$1=//p" "$EVIDENCE/legs.txt" 2>/dev/null; }
log() { printf '%s %s\n' "$(date -u +%H:%M:%S)" "$*"; }
fail=0
ok()  { log "   ok    $1"; }
bad() { log "   FAIL  $1"; fail=1; }
# j <file> <python expression over d>: one value of a JSON file; nothing when the file or the value is not there
j() { python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(eval(sys.argv[2], {"d": d}))' "$1" "$2" 2>/dev/null; }
# holds <file> <python expression over d>: true when the expression is
holds() { [ "$(j "$1" "$2")" = True ]; }
# events <custodian> <python expression>: over k, the kinds on its audit
# log in order; gone, the payloads of the keys it destroyed; and of(kind),
# the payloads of the events of that kind, in order. t(s) is a time of the
# log, to the nanosecond, as something that compares.
#
# What a custodian hears of the others (ADR 0042, decision 8) is on the
# same log — CUSTODIAN_LOST, CUSTODIAN_HEARD — and is not among these: when
# a loss is recorded is the silence of another custodian to say, and where
# it falls among what this one did with its shares and at its failover is
# no part of either. It is looked at by itself, further down.
events() { python3 -c 'import json,sys
e = [json.loads(l) for l in open(sys.argv[1]) if l.strip()]
e = [x for x in e if x["kind"] not in ("CUSTODIAN_LOST", "CUSTODIAN_HEARD")]
k = [x["kind"] for x in e]
gone = [x["payload"] for x in e if x["kind"] == "KEY_SHARE_DESTROYED"]
# Where the set was made whole again (vg-mode=replace) the record of what
# part one of the kit shows is the log before the first record of a
# re-dealing — this machine opening one, dealing, accepting, or one standing
# for it —, and the keys it destroyed that no re-dealing replaced; what the
# replacement did is looked at by itself, further down. With no re-dealing
# it is the whole log. A re-dealing may stand before the standby goes on —
# on servers the standby trains for minutes —: part one then goes on to the
# share this machine holds of the first generation the standby sealed
# (argv 3, NEXT) and the chain it records as continued by it, in whichever
# order the two came, with what the re-dealing recorded in between taken
# out.
redeal = lambda x: x["kind"] in ("KEY_SHARES_REDEALT", "CUSTODY_SET_CHANGED") or (x["kind"] == "KEY_SHARE_DESTROYED" and bool(x["payload"].get("replaced") or x["payload"].get("redealing")))
cut = next((n for n, x in enumerate(e) if x["kind"] in ("KEY_SHARES_REDEALT", "CUSTODY_SET_CHANGED")), len(e))
nxt = int(sys.argv[3]) if len(sys.argv) > 3 and sys.argv[3].isdigit() else -1
end = max([n + 1 for n, x in enumerate(e) if n >= cut and x["kind"] in ("KEY_SHARE_HELD", "CHAIN_CONTINUED") and (x.get("payload") or {}).get("generation") == nxt] or [cut])
part1 = [x for x in e[:end] if not redeal(x)]
before = [x["kind"] for x in part1]
mine = [x["payload"] for x in part1 if x["kind"] == "KEY_SHARE_DESTROYED"]
# And the log under the first policy, before the first record of the
# next policy of the operator (serial 2): with no next policy, the whole log.
cut2 = next((n for n, x in enumerate(e) if (x.get("payload") or {}).get("policy_serial") == 2), len(e))
first = k[:cut2]
def of_first(kind):
    return [x["payload"] for x in e[:cut2] if x["kind"] == kind]
def of(kind):
    return [x["payload"] for x in e if x["kind"] == kind]
def t(s):  # RFC 3339 in UTC; the zeros a fraction ends with are not written
    assert s.endswith("Z") and s[19] in ".Z", s
    return (s[:19], int(s[20:-1].ljust(9, "0")) if s[19] == "." else 0)
print(eval(sys.argv[2], {"k": k, "gone": gone, "of": of, "t": t, "before": before, "mine": mine, "first": first, "of_first": of_first}))' "$(C "$1")/audit-events.jsonl" "$2" "${NEXT:-}" 2>/dev/null; }
said() { [ "$(events "$1" "$2")" = True ]; }

LOST="$(cat "$EVIDENCE/lost-with-the-primary.txt" 2>/dev/null)"
LEFT=""; for i in 1 2 3; do case " $LOST " in *" $i "*) ;; *) LEFT="$LEFT $i" ;; esac; done
LEFT="${LEFT# }"; LEFT_LIST="$(echo "$LEFT" | tr ' ' ',')"; LAST_LEFT="${LEFT##* }"
# Who gave the key: the custodians that were left — but for the one that
# released nothing and followed the others, in the run that is of that.
FOLLOWER=""; MENDED=""; GAVE="$LEFT"
[ "$MODE" != follows ] || { FOLLOWER=2; MENDED=3; GAVE="1 3"; }
GAVE_LIST="$(echo "$GAVE" | tr ' ' ',')"
GATE="$(j "$O/failover.json" 'd.get("require_gate") or "none"')"
KIND="$(j "$O/failover.json" 'd["standby"]["kind"]')"
BMEAS="$(j "$B/destination-identity.json" 'd["measurement_hex"]')"
LAST=2; [ "$MODE" != behind ] || LAST=0; [ "$MODE" != quarantine ] || LAST=1
# In the acceptance the standby goes on by itself: the policy names its
# sentinel, and the custodians that are left hold one share more each.
GOES=False; case "$MODE" in quorum|follows|replace|replace-stranger) GOES=True ;; esac
# Under a policy that names a reserve of one machine (part two of the kit):
# that machine, and whether the run ends with a restore — every run but the
# one with one custodian left alone under the reserve does.
SPARES=""; case "$MODE" in replace|replace-alone|replace-stranger) SPARES=4 ;; esac
RESTORES=yes; [ "$MODE" != replace-alone ] || RESTORES=no
NEXT=$((LAST + 1))
# What the custodians decide on: a heartbeat that stops — or, where the
# sentinel alone is taken down, its report, or its word that it was
# stopped and no word after it that counts.
TRIGGER=heartbeat-timeout; SAW="the silence of the heartbeat"; REPORTS=False
[ "$MODE" != restart ] || { TRIGGER=compromise-report; SAW="the report of the sentinel"; REPORTS=True; }
[ "$MODE" != rearmed ] || { TRIGGER=stopped-overdue; SAW="a sentinel that said it was stopped and did not come back on the arming the policy names"; }
SENTINEL_ONLY=no; case "$MODE" in restart|rearmed) SENTINEL_ONLY=yes ;; esac
ARMING="$(j "$P/sentinel-arm.json" 'd["arming"]')"
LAYOUT="$(cat "$EVIDENCE/layout.txt" 2>/dev/null || echo one-cloud)"
# says <python expression over the argument files, as a list f of paths>: true when it is
says() { local e="$1"; shift; [ "$(python3 -c 'import json, re, sys
f = sys.argv[2:]
def load(p):
    return json.load(open(p))
print(eval(sys.argv[1], {"f": f, "load": load, "re": re}))' "$e" "$@" 2>/dev/null)" = True ]; }
# What custodian.sh reads of the store, by name: what the postman carries
# to a custodian, and nothing else. postman.sh names the same, in the same
# words: run.sh and dry-run.sh begin no run on two lists that differ.
READS='^(in/(sagvd|acp-compute|acpctl|keygen|amd-[a-z]+(-vlek)?-cert_chain\.pem)|handoff/[^/]+|handoff/operator/(operator\.pem|stop\.json|failover(-2)?\.json|anchors(-2)?\.json|word-cas(-2)?\.pem)|handoff/operator/transport/(client\.crt|client\.key|ca\.crt|xcc_token)|handoff/standby/destination\.json|outbox/records\.tgz|standby-outbox/records\.tgz)$'
# carried <what the postman says it carried to a custodian>: something, and every name of it one custodian.sh reads
carried() { READS="$READS" python3 -c 'import os, re, sys
names = [l.split()[1] for l in open(sys.argv[1]) if l.strip()]
sys.exit(0 if names and all(re.match(os.environ["READS"], n) for n in names) else 1)' "$1" 2>/dev/null; }
# admitted <a machine's record> <the family of its chip>: by the machine's
# own account the release's verifier took its chip's report before
# anything was asked of it — as that family or, for Compute Engine's
# family with a vTPM, as the family of the same chip without one (lib.sh,
# admit)
admitted() {
  local as="$2"; [ "$as" != gcp-sev-snp-vtpm ] || as=gcp-sev-snp
  [ -n "$as" ] && grep -q "^admitted: the verifier of the release took this chip's report, as $as — ." "$1/steps.txt" 2>/dev/null
}
# names_an_account: the files of the record, three at most, that carry what
# names a cloud account — an AWS account number where a message or an ARN
# gives one, an IAM unique ID (a user's, a role's, an access key's: the
# account number is read out of it), or the path of an Azure subscription.
# A machine's own agents print such things on its console, and a record
# names no account (clouds.sh takes the number out of the console EC2
# keeps).
names_an_account() {
  grep -rIlE '[Aa]ccount[^0-9]{0,24}[0-9]{12}([^0-9]|$)|arn:aws[a-z-]*:[a-z0-9-]*:[a-z0-9-]*:[0-9]{12}:|(^|[^A-Za-z0-9])(ABIA|ACCA|AGPA|AIDA|AIPA|AKIA|ANPA|ANVA|APKA|AROA|ASCA|ASIA)[A-Z0-9]{16,}([^A-Za-z0-9]|$)|/subscriptions/[0-9a-f]{8}-[0-9a-f]{4}-' "$EVIDENCE" 2>/dev/null \
    | sed "s|^$EVIDENCE/||" | head -3 | tr '\n' ' '
}
# runner_named: nor does a file of the record name an account of whoever
# runs the kit, by the names run.sh gives the check (VG_RUNNER_NAMES):
# this workstation's user — under whom gcloud puts keys in the project's
# metadata, and whom a machine's guest agent then names on its console —
# and its user under OS Login. A record held to the check with no names
# given, as a dry run's, is not held to them, and the check says so: a dry
# run's machines are processes of this workstation, under its user, and its
# record stays on it. The verdict names files, never a name.
runner_named() {
  local a by=""
  if [ -z "${VG_RUNNER_NAMES:-}" ]; then
    log "   (no names of whoever runs the kit were given: the record is not held to them here; run.sh gives them)"
    return 0
  fi
  for a in $VG_RUNNER_NAMES; do by="$by $(grep -rlIiF -- "$a" "$EVIDENCE" 2>/dev/null | sed "s|^$EVIDENCE/||" | head -3 | tr '\n' ' ')"; done
  by="$(printf '%s' "$by" | tr -s ' ' | sed 's/^ //; s/ $//')"
  [ -z "$by" ] && ok "no file of the record names an account of whoever runs the kit" || bad "a file of the record names an account of whoever runs the kit: $by"
}

if [ "$MODE" = preflight ]; then
  PM="$EVIDENCE/postman"
  grep -E '^(custodian [0-9]+:|rounds=)' "$PM/steps.txt" 2>/dev/null | sed 's/^/   postman      /' || true
  for i in 1 2 3; do grep -E '^(chip:|seal-keys|escrow-provision)' "$(C "$i")/steps.txt" 2>/dev/null | sed "s/^/   custodian $i  /" || true; done
  # shellcheck disable=SC2015  # ok and bad cannot fail, so `check && ok … || bad …` is if-then-else here
  {
  log "== the preflight of three clouds: the three custodians, each as far as its own keys on its own chip"
  [ "$LAYOUT" = three-clouds ] && ok "the record is of the layout of three clouds" || bad "a preflight is of the layout of three clouds; this record says $LAYOUT"
  NAMED="$(names_an_account)"
  [ -z "$NAMED" ] && ok "no file of the record names a cloud account" || bad "a file of the record names a cloud account: ${NAMED% }"
  runner_named
  [ "$(leg postman)" = DONE ] && ok "the postman finished, and sent its record" || bad "the postman did not finish ($(leg postman))"
  for i in 1 2 3; do
    # The family the chip said it is of, where a chip said so: on a workstation none does.
    FAM="$(j "$(C "$i")/identity.json" 'd["tee_provider"]')"
    admitted "$(C "$i")" "${FAM:-simulated}" \
      && ok "the chip of custodian $i was admitted by the verifier of the release before anything was asked of it: $(sed -n 's/^admitted: the verifier of the release took this chip.s report, //p' "$(C "$i")/steps.txt" | tail -1 | cut -c1-150)" || bad "the chip of custodian $i was not admitted by the verifier of the release"
  done
  [ "$(leg custodian-1)" = DONE ] && ok "custodian 1 was started, and finished its part" || bad "custodian 1 did not finish its part ($(leg custodian-1))"
  grep -q '^escrow-provision exit=0 ' "$(C 1)/steps.txt" 2>/dev/null && holds "$(C 1)/escrow-provision.json" 'bool(d["escrow_key"]) and bool(d["tee"])' \
    && ok "custodian 1 made its escrow key of the policy on itself, sealed to its chip ($(j "$(C 1)/escrow-provision.json" 'd["tee"]'))" || bad "custodian 1 did not make an escrow key sealed to its chip"
  for i in 2 3; do
    [ "$(leg "custodian-$i")" = DONE ] && ok "custodian $i was reached and started, and finished its part" || bad "custodian $i did not finish its part ($(leg "custodian-$i"))"
    grep -q '^store: directory$' "$(C "$i")/steps.txt" 2>/dev/null \
      && ok "custodian $i stood on a store of its own, not on the store of the run" || bad "custodian $i does not say that its store was a directory of its own"
    carried "$PM/to-custodian-$i.txt" && grep -q " out/custodian-$i\\.tgz$" "$PM/from-custodian-$i.txt" 2>/dev/null && grep -q " out/custodian-$i/DONE$" "$PM/from-custodian-$i.txt" 2>/dev/null \
      && ok "what the postman carried to custodian $i is what custodian.sh reads of the store and nothing else ($(wc -l < "$PM/to-custodian-$i.txt" | tr -d ' ') names), and it carried its record back" || bad "the postman carried to custodian $i something custodian.sh does not read, or did not carry its record back"
    grep -q '^escrow-provision exit=0 ' "$(C "$i")/steps.txt" 2>/dev/null && holds "$(C "$i")/escrow-provision.json" 'bool(d["escrow_key"]) and bool(d["tee"])' \
      && ok "custodian $i made its escrow key of the policy on itself, sealed to its chip ($(j "$(C "$i")/escrow-provision.json" 'd["tee"]'))" || bad "custodian $i did not make an escrow key sealed to its chip"
  done
  if [ -s "$(C 1)/metadata.txt" ] || [ -s "$(C 2)/metadata.txt" ] || [ -s "$(C 3)/metadata.txt" ]; then   # real machines: what each chip and each cloud said
    grep -q '^store: bucket$' "$(C 1)/steps.txt" 2>/dev/null \
      && holds "$(C 1)/identity.json" 'd["tee_provider"] == "gcp-sev-snp-vtpm" and len(d["tee_measurement_hex"]) == 96 and len(d["vtpm"]["pcr_digest_hex"]) == 64 and bool(d["sealer"])' \
      && grep -q '^cloud=gcp$' "$(C 1)/metadata.txt" 2>/dev/null && [ "$(cat "$(C 1)/product.txt" 2>/dev/null)" = milan ] \
      && ok "custodian 1, on Compute Engine ($(sed -n 's/^zone=//p' "$(C 1)/metadata.txt")), on the store of the run: sagvd attests as gcp-sev-snp-vtpm — the chip and the boot its vTPM measured — and seals with $(j "$(C 1)/identity.json" 'd["sealer"]')" || bad "custodian 1 is not on Compute Engine attesting as gcp-sev-snp-vtpm with the boot its vTPM measured"
    grep -q 'confidentialInstanceType: SEV_SNP' "$EVIDENCE/custodian-1-instance.txt" 2>/dev/null && grep -q 'enableVtpm: true' "$EVIDENCE/custodian-1-instance.txt" 2>/dev/null \
      && ok "the record Compute Engine holds of custodian 1: $(sed -n 's/^machineType: //p' "$EVIDENCE/custodian-1-instance.txt") in $(sed -n 's/^zone: //p' "$EVIDENCE/custodian-1-instance.txt"), SEV-SNP, with its vTPM" || bad "Compute Engine does not say that custodian 1 is an SEV-SNP machine with a vTPM"
    grep -q '^seal-keys exit=0 sealed=.' "$(C 1)/steps.txt" 2>/dev/null \
      && ok "custodian 1 sealed its key files to its chip: $(sed -n 's/^seal-keys exit=0 sealed=//p' "$(C 1)/steps.txt")" || bad "custodian 1 did not seal its key files"
    for i in 1 2 3; do
      says 'load(f[0])["tee_provider"] == load(f[1])["tee_provider"] and load(f[0])["tee_measurement_hex"] == load(f[1])["tee_measurement_hex"] and load(f[0]).get("vtpm") == load(f[1]).get("vtpm") and load(f[0])["authority_public_key_pem"] == load(f[1])["authority_public_key_pem"]' "$(C "$i")/identity.json" "$(C "$i")/identity-again.json" \
        && ok "custodian $i, asked again: the key files sealed to its chip open, and the chip says the same of itself" || bad "custodian $i, asked again, does not say the same of itself, or its sealed key files do not open"
    done
    holds "$(C 2)/identity.json" 'd["tee_provider"] == "aws-sev-snp" and len(d["tee_measurement_hex"]) == 96 and d["aws_sev_snp"]["csp_id"].startswith("CN=cc-") and d["aws_sev_snp"]["csp_id"].endswith(".amazonaws.com") and d["sealer"] == "sev-snp-derived-key"' \
      && grep -q '^cloud=aws$' "$(C 2)/metadata.txt" 2>/dev/null && [ "$(cat "$(C 2)/product.txt" 2>/dev/null)" = milan ] \
      && ok "custodian 2, on EC2 ($(sed -n 's/^zone=//p' "$(C 2)/metadata.txt")): sagvd attests as aws-sev-snp — the chip under the VLEK of $(j "$(C 2)/identity.json" 'd["aws_sev_snp"]["csp_id"]') — and seals with the derived key of the firmware" || bad "custodian 2 is not on EC2 attesting as aws-sev-snp under a VLEK and sealing with the derived key"
    holds "$(C 3)/identity.json" 'd["tee_provider"] == "azure-sev-snp" and len(d["tee_measurement_hex"]) == 96 and len(d["vtpm"]["pcr_digest_hex"]) == 64 and d["sealer"] == "tpm2"' \
      && grep -q '^cloud=azure$' "$(C 3)/metadata.txt" 2>/dev/null && grep -q '^\(milan\|genoa\|turin\)$' "$(C 3)/product.txt" 2>/dev/null \
      && ok "custodian 3, on Azure ($(sed -n 's/^zone=//p' "$(C 3)/metadata.txt")): sagvd attests as azure-sev-snp — the chip ($(cat "$(C 3)/product.txt")) and the boot its vTPM measured — and seals to the vTPM" || bad "custodian 3 is not on Azure attesting as azure-sev-snp with its vTPM and sealing to it"
    holds "$(C 3)/identity.json" 'd["vtpm"]["pcrs"] == ["sha256:0,1,2,3,4,5,6,7,8,9,11,12,13,14"]' \
      && ok "the boot custodian 3 quotes is the boot without PCR 10, which Azure's image extends as files are read: the digest pinned for it holds while the machine runs" || bad "custodian 3 quotes its boot over $(j "$(C 3)/identity.json" 'd["vtpm"]["pcrs"]'), not over the boot without PCR 10"
    for i in 2 3; do
      grep -q ' in/sagvd$' "$PM/to-custodian-$i.txt" 2>/dev/null && grep -q ' in/acp-compute$' "$PM/to-custodian-$i.txt" 2>/dev/null && grep -q ' in/acpctl$' "$PM/to-custodian-$i.txt" 2>/dev/null && grep -q ' in/keygen$' "$PM/to-custodian-$i.txt" 2>/dev/null \
        && ok "the programs custodian $i runs came to it through the postman" || bad "the postman did not carry sagvd, acp-compute, acpctl and keygen to custodian $i"
      grep -q '^seal-keys exit=0 sealed=.' "$(C "$i")/steps.txt" 2>/dev/null \
        && ok "custodian $i sealed its key files to its chip: $(sed -n 's/^seal-keys exit=0 sealed=//p' "$(C "$i")/steps.txt")" || bad "custodian $i did not seal its key files"
    done
    holds "$EVIDENCE/custodian-2-instance.txt" 'd["sevsnp"] == "enabled" and d["state"] == "running"' \
      && ok "the record EC2 holds of custodian 2: $(j "$EVIDENCE/custodian-2-instance.txt" 'd["type"]') in $(j "$EVIDENCE/custodian-2-instance.txt" 'd["zone"]'), AMD SEV-SNP enabled" || bad "EC2 does not say that custodian 2 runs with AMD SEV-SNP enabled"
    holds "$EVIDENCE/custodian-3-instance.txt" 'd["securityType"] == "ConfidentialVM" and d["vtpm"] is True' \
      && ok "the record Azure holds of custodian 3: $(j "$EVIDENCE/custodian-3-instance.txt" 'd["size"]') in $(j "$EVIDENCE/custodian-3-instance.txt" 'd["location"]'), a Confidential VM with its vTPM" || bad "Azure does not say that custodian 3 is a Confidential VM with a vTPM"
  fi
  }
  if [ "$fail" = 0 ]; then log "RESULT: PASS ($MODE)"; exit 0; else log "RESULT: FAIL ($MODE)"; exit 1; fi
fi

for i in 1 2 3 $SPARES; do grep -E '^(first word|armed at|to be lost|sagvd failover|at the end|escrow key of the policy|report:|trimmed|away at|its copy of the outbox stops here|back at|the sentinel.s last word in this custodian|alone at|killed at|started again at|key gone at|spoiled at|refused at|released at|found not decided lost at|decided again at|re-dealings kept)' "$(C "$i")/steps.txt" 2>/dev/null | sed "s/^/   custodian $i  /" || true; done
grep -E '^(generation [0-9]|answer from|sentinel running|armed|sentinel killed|sentinel started again|sentinel stopped)' "$P/steps.txt" 2>/dev/null | sed 's/^/   primary      /' || true
grep -E '^(restore|custody|receipt|restored|answer from|entries|behind|with one custodian|the path|with the path closed|the sentinel.s last word in this machine|training let go at)' "$B/steps.txt" 2>/dev/null | sed 's/^/   standby      /' || true

# shellcheck disable=SC2015  # ok and bad cannot fail, so `check && ok … || bad …` is if-then-else here
{
log "== the machines and the policy (mode: $MODE; lost with the primary: custodian(s) ${LOST:-none})"
if [ "$SENTINEL_ONLY" = yes ]; then
  [ "$(leg primary)" = DONE ] && ok "the primary sent its record: the machine was not lost, its sentinel was taken down" || bad "the primary did not finish its part ($(leg primary))"
else
  [ "$(leg primary)" = DONE ] && ok "the primary sent its record and was lost" || bad "the primary did not finish its part ($(leg primary))"
fi
for i in $LOST; do [ "$(leg "custodian-$i")" = LOST ] && ok "custodian $i was lost with the primary" || bad "custodian $i was to be lost with the primary ($(leg "custodian-$i"))"; done
# The order of the loss: the custodian's sagvd failover killed, its record
# in, and only then the primary's own part — by the primary's own record.
for i in $LOST; do
  grep -q '^sagvd failover killed (SIGKILL) at ' "$(C "$i")/steps.txt" 2>/dev/null \
    && ok "custodian $i: its sagvd failover was killed before its record left, so that it could decide nothing from there" \
    || bad "the record of custodian $i does not say that its sagvd failover was killed before its record left"
  GONE_AT="$(grep -n "^custodian $i is gone: its record is in at " "$P/steps.txt" 2>/dev/null | head -1 | cut -d: -f1)"
  PART_AT="$(grep -nE '^== [0-9:]+ THE (PRIMARY IS LOST|SENTINEL IS KILLED|SENTINEL IS STOPPED)' "$P/steps.txt" 2>/dev/null | head -1 | cut -d: -f1)"
  [ -n "$GONE_AT" ] && [ -n "$PART_AT" ] && [ "$GONE_AT" -lt "$PART_AT" ] \
    && ok "the primary did its part only after the record of custodian $i was in: what its sentinel said, or stopped saying, found that custodian gone" \
    || bad "the primary's record does not show the record of custodian $i in before the primary's own part (lines ${GONE_AT:-none} and ${PART_AT:-none})"
done
# Where the set was made whole again, the first of the two that stayed is
# lost with B at the second loss, under the operator’s next policy.
SECOND=""; [ "$MODE" != replace ] || SECOND="${LEFT%% *}"
for i in $LEFT; do
  if [ "$i" = "$SECOND" ]; then
    [ "$(leg "custodian-$i")" = LOST ] && ok "custodian $i was lost with B at the second loss, and its record left first" || bad "custodian $i was to be lost with B at the second loss ($(leg "custodian-$i"))"
  else
    [ "$(leg "custodian-$i")" = DONE ] && ok "custodian $i finished" || bad "custodian $i did not finish ($(leg "custodian-$i"))"
  fi
done
if [ "$MODE" = replace ]; then
  [ "$(leg standby)" = LOST ] && ok "the standby went on, was the primary of the next policy, and was lost with custodian $SECOND; its record left first" || bad "the standby was to be lost at the second loss ($(leg standby))"
  [ "$(leg standby-c)" = DONE ] && ok "the next standby, C, finished" || bad "the next standby, C, did not finish ($(leg standby-c))"
else
  [ "$(leg standby)" = DONE ] && ok "the standby finished" || bad "the standby did not finish ($(leg standby))"
fi
NOT=""
admitted "$P" "$(j "$O/failover.json" 'd["primary"]["kind"]')" || NOT="$NOT, the primary"
for i in 1 2 3 $SPARES; do admitted "$(C "$i")" "$(j "$(C "$i")/identity.json" 'd["tee_provider"]')" || NOT="$NOT, custodian $i"; done
admitted "$B" "$KIND" || NOT="$NOT, the standby"
[ -z "$NOT" ] && ok "each machine of the policy — the primary, custodians 1, 2, 3$(for i in $SPARES; do printf ', machine %s of the reserve' "$i"; done) and the standby — held its own chip to the verifier of the release before anything was asked of it, and was admitted" || bad "by its own account not admitted by the verifier of the release: ${NOT#, }"
NAMED="$(names_an_account)"
[ -z "$NAMED" ] && ok "no file of the record names a cloud account" || bad "a file of the record names a cloud account: ${NAMED% }"
runner_named
holds "$O/failover.json" 'd["schema"] == "vault-genome/failover-policy/v4" and d["custody"]["threshold"] == 2 and len(d["custody"]["custodians"]) == 3 and d["triggers"]["compromise_report"] is '"$REPORTS"' and bool(d["primary"]["kind"]) and ("sentinel" in d["standby"]) is '"$GOES" \
  && grep -q "any 2 of 3 custodians" "$O/failover-verify.txt" 2>/dev/null && grep -q ": stands" "$O/failover-verify.txt" 2>/dev/null \
  && ok "the policy of the operator is v4: three custodians, a threshold of two, the chip of the primary pinned; it stands" || bad "the policy is not three custodians at a threshold of two"
[ -n "$ARMING" ] && [ "$(j "$O/failover.json" 'd["sentinel_arming"]')" = "$ARMING" ] && grep -q "sentinel arming:  $ARMING" "$O/failover-verify.txt" 2>/dev/null \
  && ok "the policy names what the tripwire of the sentinel was armed with: the arming the primary made before the policy was signed" || bad "the policy does not name the arming the primary made"
holds "$P/arming.json" 'd["schema"] == "vault-genome/sentinel-arming/v1" and len(d["wires"]) == 1 and d["wires"][0]["wire"] == "path" and d["wires"][0]["target"].endswith("/canary") and len(d["wires"][0]["baseline"]) == 64 and bool(d["signature"]) and bool(d["attestation"]["evidence"]) and not d.get("replaces")' \
  && [ "$(j "$P/arming.json" 'd["attestation"]["kind"]')" = "$(j "$O/failover.json" 'd["primary"]["kind"]')" ] \
  && ok "the arming is on record in the outbox: the tripwire and the digest it had, under the key of the sentinel and the report of the primary chip" || bad "the outbox holds no arming record of the tripwire under the report of the chip"
holds "$P/heartbeat-last.json" 'd["schema"] == "vault-genome/heartbeat/v3" and d["arming"] == "'"$ARMING"'"' \
  && ok "the heartbeat of the sentinel names the arming it stands on, and it is the one the policy names" || bad "the heartbeat does not stand on the arming the policy names"
if [ "$GOES" = True ]; then
  holds "$O/failover.json" 'd["standby"]["sentinel"]["public_key"] != d["sentinel_public_key"] and len(d["standby"]["sentinel"]["measurements"]) >= 1' \
    && ok "the policy names the sentinel of the standby under a key of its own, pinned to the chip of the standby" || bad "the policy does not name the sentinel of the standby under a key of its own"
fi
holds "$O/failover.json" 'len({c["place"] for c in d["custody"]["custodians"]}) == 3 and len({c["signing_key_id"] for c in d["custody"]["custodians"]}) == 3' \
  && ok "the three custodians stand in three places, each under a signing key of its own" || bad "the custodians do not stand in three places under three keys"
says '[a["provider"] for a in load(f[1])["anchors"]][0] == load(f[0])["standby"]["kind"] and sorted(a["provider"] for a in load(f[1])["anchors"]) == sorted({load(f[0])["standby"]["kind"], load(f[0])["primary"]["kind"]} | {c["kind"] for c in load(f[0])["custody"]["custodians"]})' "$O/failover.json" "$O/anchors.json" \
  && ok "the operator said what verifies a report of each family of chip the policy names, and of no other: $(j "$O/anchors.json" '", ".join(a["provider"] for a in d["anchors"])')" || bad "the anchors of the operator are not those of the families the policy names"
VERIFY="primary custodian-1 custodian-2 custodian-3"
# The standby verifies the custodians too where it goes on — its sentinel
# their words — and where the policy names a reserve — its destination
# their chips, as the set changes; and so does the machine of the reserve.
{ [ "$GOES" != True ] && [ -z "$SPARES" ]; } || VERIFY="$VERIFY standby"
for i in $SPARES; do VERIFY="$VERIFY custodian-$i"; done
REGISTRIES=yes
for m in $VERIFY; do
  says '[a["provider"] for a in load(f[0])["anchors"]] == [v["provider"] for v in load(f[1])["verifiers"]] and load(f[0]) == load(f[2])' "$O/anchors.json" "$EVIDENCE/$m/verifiers.json" "$EVIDENCE/$m/anchors.json" || REGISTRIES=no
done
[ "$REGISTRIES" = yes ] && ok "every machine that verifies — ${VERIFY// /, } — holds those anchors as the operator said them, and a registry of verifiers with an entry of each family" || bad "a machine that verifies does not hold the anchors of the operator, or its registry is not of those families"

log "== between failovers: shares dealt, held and said; keys destroyed on the word of the standby"
for g in 0 1 2; do
  holds "$P/generation-$g.seal.json" 'd["custody"]["threshold"] == 2 and len(d["custody"]["custodians"]) == 3 and bool(d["attestation"]["evidence"])' \
    && [ "$(j "$P/generation-$g.seal.json" 'd["attestation"]["kind"]')" = "$(j "$O/failover.json" 'd["primary"]["kind"]')" ] \
    && ok "generation $g: its key dealt 2 of 3, the record under the report of the primary chip" || bad "generation $g is not dealt 2 of 3 under the report of the chip"
done
WORDKEYS=yes
for i in 1 2 3; do
  TAG="$(j "$(C "$i")/identity.json" 'd["key_escrow_tag"]')"
  for g in 0 1 2; do
    [ -n "$TAG" ] && [ "$(j "$P/generation-$g.seal.json" "d['custody']['custodians'][$((i - 1))]['escrow_key']")" != "$TAG" ] || WORDKEYS=no
  done
done
[ "$WORDKEYS" = yes ] && ok "every share of every generation went to a key its custodian named in a word, none to an escrow key of the policy" || bad "a share went to an escrow key of the policy"
[ "$(j "$P/generation-0.seal.json" 'd["custody"]["custodians"][1]["escrow_key"]')" != "$(j "$P/generation-1.seal.json" 'd["custody"]["custodians"][1]["escrow_key"]')" ] \
  && [ "$(j "$P/generation-1.seal.json" 'd["custody"]["custodians"][1]["escrow_key"]')" != "$(j "$P/generation-2.seal.json" 'd["custody"]["custodians"][1]["escrow_key"]')" ] \
  && ok "a key for each share: the shares of one custodian in three generations went to three keys" || bad "the shares of two generations went to one key"
for i in 1 2 3; do
  [ -n "$(j "$(C "$i")/word-first.json" 'd["attestation"]["kind"]')" ] \
    && [ "$(j "$(C "$i")/word-first.json" 'd["attestation"]["kind"]')" = "$(j "$O/failover.json" "d['custody']['custodians'][$((i - 1))]['kind']")" ] \
    && holds "$(C "$i")/word-first.json" 'bool(d["signature"]) and bool(d["attestation"]["evidence"])' \
    && ok "the word of custodian $i is signed and carries the report of its chip" || bad "the word of custodian $i carries no report of its chip"
done
if [ "$MODE" = word ]; then
  # The two that were left were away when generation 2 was sealed: by the
  # last word the sentinel had of each, they hold generation 1.
  holds "$P/heartbeat-last.json" 'len(d["custody"]["holders"]) == 3 and all(h.get("word", 0) > 0 and h.get("held") == (1 if h["index"] in ['"$LEFT_LIST"'] else 2) for h in d["custody"]["holders"])' \
    && ok "the last heartbeat of the sentinel says custodian(s) $LOST hold(s) generation 2, and custodians $LEFT_LIST — away when it was sealed — generation 1, by the last word of each" || bad "the last heartbeat does not say: custodian(s) $LOST hold(s) generation 2, and custodians $LEFT_LIST generation 1"
else
  holds "$P/heartbeat-last.json" 'len(d["custody"]["holders"]) == 3 and all(h.get("held") == 2 and h.get("word", 0) > 0 for h in d["custody"]["holders"])' \
    && ok "the last heartbeat of the sentinel says each of the three holds its share of generation 2" || bad "the last heartbeat does not say all three hold generation 2"
fi
# The heartbeat names the policy its sentinel deals under as the record of
# a generation does: whoever reads it holds it to a policy by the digest.
says '(lambda h, r: h.get("policy_serial") == r.get("policy_serial") and len(h.get("policy_sha256", "")) == 64 and h.get("policy_sha256") == r.get("policy_sha256"))(load(f[0])["custody"], load(f[1])["custody"])' "$P/heartbeat-last.json" "$P/generation-2.seal.json" \
  && ok "the last heartbeat of the sentinel names the policy it deals under as the record of generation 2 does: by its serial and by its digest" || bad "the last heartbeat of the sentinel does not name the policy of generation 2 by its serial and its digest"
for i in 1 2 3; do
  HELD=3; WHAT="three shares held"
  case " $LEFT " in *" $i "*)
    [ "$GOES" != True ] || { HELD=4; WHAT="three shares of generations of the primary held and one of the standby"; }
    # Where a custodian follows the others the standby's sentinel seals
    # its state twice: the two that gave the key hold a share of each, the
    # one that followed of the second alone.
    [ "$MODE" != follows ] || { HELD=5; WHAT="three shares of generations of the primary held and two of the standby"; }
    # Away when generation 2 was sealed: its share of that one it opened
    # at the failover, from the shares the standby gave it.
    [ "$MODE" != word ] || { HELD=2; WHAT="two shares held, of generations 0 and 1"; } ;;
  esac
  if [ "$i" = "$FOLLOWER" ]; then
    # Its faults are its own to say, and are looked at below: the share
    # dealt to a key that was gone from its keys, and the share dealt to a
    # key it had destroyed.
    holds "$(C "$i")/audit-verify.json" 'd["ok"] is True' && said "$i" 'k.count("KEY_SHARE_HELD") == 4 and k.count("CUSTODY_FAULT") == 2' \
      && ok "the audit log of custodian $i verifies offline; on it: three shares of generations of the primary held and one of the standby, and two faults" || bad "the audit log of custodian $i does not verify, or does not hold 4 shares and 2 faults"
    continue
  fi
  holds "$(C "$i")/audit-verify.json" 'd["ok"] is True' && said "$i" 'before.count("KEY_SHARE_HELD") == '"$HELD"' and k.count("CUSTODY_FAULT") == 0' \
    && ok "the audit log of custodian $i verifies offline; on it: $WHAT, no fault" || bad "the audit log of custodian $i does not verify, or does not hold $HELD shares without a fault"
done
for i in 1 2 3; do
  # Two clocks: the time of the destruction is that of the custodian, the
  # time of the word that of the standby (README.md, what it does not show).
  said "$i" 'all(t(g["destroyed_at"]) >= t(g["standby"]["at"]) for g in mine)' \
    && ok "custodian $i: no key is on its record as destroyed before the word of the standby it rests on" || bad "custodian $i has a key on its record as destroyed before the word of the standby it rests on"
done
for i in $LEFT; do
  if grep -q '\.genome$' "$(C "$i")/copy.txt" 2>/dev/null || [ ! -s "$(C "$i")/copy.txt" ]; then bad "a bundle is in the copy of the outbox of custodian $i, or the copy is not on the record"; else ok "no bundle travelled to custodian $i: its copy holds records and shares"; fi
  said "$i" 'len(mine) > 0 and all(g.get("standby") and len(g["standby"]["evidence_sha256"]) == 64 and g["standby"]["measurement_hex"] == "'"$BMEAS"'" for g in mine)' \
    && ok "custodian $i: every key it destroyed, it destroyed on the word of the standby, under the report of the chip of the standby" || bad "custodian $i destroyed a key without the word of the standby"
  TAG="$(j "$(C "$i")/identity.json" 'd["key_escrow_tag"]')"
  said "$i" 'any(g["escrow_key"] == "'"$TAG"'" and g["generations"] == [] for g in gone)' && holds "$(C "$i")/identity-after.json" 'd.get("key_escrow_storage") == "destroyed"' \
    && ok "custodian $i destroyed its escrow key of the policy, which no generation was dealt to; sagvd identity says so" || bad "custodian $i still holds its escrow key of the policy"
done

if [ "$MODE" = quorum ] || [ "$MODE" = quarantine ] || [ "$MODE" = follows ] || [ "$MODE" = replace ] || [ "$MODE" = replace-alone ] || [ "$MODE" = replace-stranger ]; then
  for i in $LEFT; do
    said "$i" 'len(mine) == 2 and any(g["generations"] == [0] and g["standby"]["generation"] >= 1 for g in mine)' \
      && ok "custodian $i destroyed the key of generation 0 once the standby held a later generation whole, and no other" || bad "custodian $i did not destroy exactly the key of generation 0 beside its escrow key"
    grep -q 'destroyed\.json$' "$(C "$i")/share-keys.txt" 2>/dev/null && ok "custodian $i: the destroyed key left its record in the directory of its keys" || bad "the directory of keys of custodian $i holds no record of a destroyed key"
  done
fi
if [ "$MODE" = behind ]; then
  log "== a standby that is behind, and a copy that lost its oldest record"
  grep -q '^gen-000000\.genome$' "$B/replica.txt" 2>/dev/null && ! grep -q '^gen-00000[12]\.' "$B/replica.txt" 2>/dev/null \
    && ok "the standby holds generation 0 and nothing of generations 1 and 2" || bad "the standby is not two generations behind"
  for i in $LEFT; do
    said "$i" 'len(gone) == 1 and gone[0]["generations"] == []' && grep -q '^key-000001\.json$' "$(C "$i")/share-keys.txt" 2>/dev/null \
      && ok "custodian $i destroyed nothing that opens a generation: the key of generation 0 is still its own" || bad "custodian $i destroyed a key of a generation with the standby behind"
  done
  grep -q '^trimmed at' "$(C 2)/steps.txt" 2>/dev/null && grep -q 'had lost its oldest records; a seal record came from the standby' "$(C 2)/failover.log" 2>/dev/null \
    && grep -q '^gen-000000\.seal\.json$' "$(C 2)/copy.txt" 2>/dev/null \
    && ok "the copy of custodian 2 had lost the record of generation 0; at the failover it took the record from the standby, held to its own chain" || bad "custodian 2 did not take the record it had lost from the standby"
fi

if [ "$MODE" = alone ]; then
  log "== one custodian alone gives no key, and is a custodian still; killed in the middle of a failover it goes on; with a second one back the two give the key"
  A=2; K=3   # the custodian that was away, and the one that was alone and was killed
  KEY="$(j "$(C "$A")/report.json" 'd["genome"]["key_id"]')"
  holds "$O/failover.json" 'd["custody"].get("decision_seconds", 0) > 0' \
    && ok "the policy gives a decision of a custodian a life of its own: $(j "$O/failover.json" 'd["custody"]["decision_seconds"]') s" || bad "the policy does not say how long a decision is open"
  grep -q '^away at .* exit=0;' "$(C "$A")/steps.txt" 2>/dev/null \
    && ok "custodian $A was away when the primary was lost: its sagvd failover had been stopped, and had left with 0" || bad "custodian $A was not away, or its sagvd failover did not leave with 0"
  holds "$(C "$K")/report-act-one.json" 'd["status"] == "not_completed" and "no confirmed restore within" in d["error"] and d["trigger"]["kind"] == "heartbeat-timeout" and d["decision"]["decision"] == "failover" and len(d["custody"]["released"]) == 1 and d["custody"].get("share_used") is None and d.get("restore") is None' \
    && ok "custodian $K, alone, decided on the silence of the heartbeat and released its share; its decision ran out its life with no restore confirmed, and its report says so" || bad "the report of custodian $K after its first decision does not say: released, and not completed"
  grep -q '^alone at .* sagvd failover running=yes$' "$(C "$K")/steps.txt" 2>/dev/null \
    && ok "sagvd failover went on running there: custodian $K is a custodian still" || bad "sagvd failover of custodian $K ended with its decision"
  holds "$B/act-one-custody-view.json" 'd["threshold"] == 2 and len(d["keys"]) == 1 and d["keys"][0]["state"] != "assembled" and not d["keys"][0].get("held")' \
    && holds "$B/act-one-restore-record.json" 'not any(r["state"] == "restored" for r in d.get("restores") or [])' \
    && [ "$(cat "$B/act-one-restored-entries.txt" 2>/dev/null)" = 0 ] && [ "$(cat "$B/act-one-receipt-status.txt" 2>/dev/null)" = 404 ] \
    && ok "with that decision run out the standby held no share — it was done with the share of custodian $K when its decision closed —, had restored nothing, and had no receipt to give" || bad "with one decision run out the standby still held a share, or had restored something"
  grep -q '^killed at .* its share at the standby and no receipt yet$' "$(C "$K")/steps.txt" 2>/dev/null && grep -q '^started again at' "$(C "$K")/steps.txt" 2>/dev/null \
    && ok "custodian $K was killed in the middle of a failover — a decision of its own just taken, its share at the standby, no receipt yet — and started again" || bad "custodian $K was not killed in the middle of a failover and started again"
  holds "$(C "$K")/report.json" 'd["status"] == "restored" and d["decision"]["decision"] == "failover" and d["custody"].get("taken_up") is True and d["custody"]["share_used"] is True and d["custody"]["index"] == '"$K"' and d["genome"]["generation"] == '"$LAST"' and d["genome"]["key_id"] == "'"$KEY"'"' \
    && ok "started again, custodian $K went on with the decision it found on its own log and saw the restore confirmed: its share was one of the two that gave the key" || bad "the report of custodian $K does not say: a decision taken up from its log, its share used, restored"
  said "$K" 'k.count("FAILOVER_DECIDED") >= 2 and k.count("FAILOVER_NOT_COMPLETED") == k.count("FAILOVER_DECIDED") - 1 and k.count("CROSS_CLOUD_RESTORE_COMPLETED") == 1 and k[-1] == "CROSS_CLOUD_RESTORE_COMPLETED"' \
    && ok "on the log of custodian $K: every decision but the last closed as not completed, the last confirmed by the restore, and nothing after it" || bad "the log of custodian $K is not: its decisions that ran out, each closed, and the last one confirmed"
  said "$K" 'of("CROSS_CLOUD_RESTORE_COMPLETED")[0]["decision_id"] == of("FAILOVER_DECIDED")[-1]["decision_id"] and of("FAILOVER_DECIDED")[-1]["decision_id"] not in [c["decision_id"] for c in of("FAILOVER_NOT_COMPLETED")]' \
    && ok "the restore is on its record under the decision it was killed in the middle of, and no other" || bad "the restore on the log of custodian $K is not under its last decision"
  holds "$(C "$A")/report.json" 'd["status"] == "restored" and d["trigger"]["kind"] == "heartbeat-timeout" and d["decision"]["decision"] == "failover" and d["genome"]["generation"] == '"$LAST"' and d["custody"]["index"] == '"$A"' and d["custody"]["share_used"] is True and d["custody"]["released"] == [d["genome"]["key_id"]] and not d["custody"].get("taken_up")' \
    && grep -q '^back at' "$(C "$A")/steps.txt" 2>/dev/null \
    && ok "custodian $A, back, decided by itself on the silence of the heartbeat, released its share of generation $LAST, and saw the restore confirmed" || bad "the report of custodian $A does not say: back, heartbeat-timeout, generation $LAST, its share released and used, restored"
  said "$A" 'k.count("FAILOVER_DECIDED") == 1 and "FAILOVER_NOT_COMPLETED" not in k and k[-5:] == ["FAILOVER_DECIDED", "CROSS_CLOUD_HANDSHAKE_INITIATED", "CROSS_CLOUD_ATTESTATION_VERIFIED", "KEY_RELEASE_AUTHORIZED", "CROSS_CLOUD_RESTORE_COMPLETED"]' \
    && ok "the log of custodian $A has one decision and ends with it: the chip of the standby verified, its release, and the restore confirmed" || bad "the log of custodian $A does not end with its one decision, its release and the confirmation"
  if [ "$GATE" != none ]; then
    for i in $LEFT; do
      holds "$(C "$i")/report.json" 'd["restore"]["gate"]["level"] == "'"$GATE"'"' \
        && ok "custodian $i: the gate the policy requires ($GATE) is on the restore it confirmed" || bad "custodian $i confirmed a restore without the gate $GATE"
    done
  fi
elif [ "$MODE" = replace-alone ]; then
  log "== one custodian left alone under a reserve: it gives no key, and brings no machine in"
  A=2; R=4   # the custodian left alone, and the machine of the reserve
  KID4="$(j "$(C "$R")/identity.json" 'd["authority_kid"]')"
  [ -n "$KID4" ] && holds "$O/failover.json" 'len(d["custody"].get("reserve") or []) == 1 and d["custody"]["reserve"][0]["signing_key_id"] == "'"$KID4"'" and d["custody"]["reserve"][0]["place"] not in [c["place"] for c in d["custody"]["custodians"]] and d["custody"].get("decision_seconds", 0) > 0 and d["custody"].get("lost_seconds", 0) > 0' \
    && grep -q "a reserve of 1" "$O/failover-verify.txt" 2>/dev/null \
    && ok "the policy names a reserve of one machine, machine $R, in a place of its own; a decision of a custodian lives $(j "$O/failover.json" 'd["custody"]["decision_seconds"]') s, and a custodian is held lost after $(j "$O/failover.json" 'd["custody"]["lost_seconds"]') s without an answer" || bad "the policy does not name a reserve of one machine, machine $R, with a life for a decision and a time to hold a custodian lost"
  [ "$(leg "custodian-$R")" = DONE ] && ok "machine $R, of the reserve, finished" || bad "machine $R, of the reserve, did not finish ($(leg "custodian-$R"))"
  holds "$(C "$A")/report-act-one.json" 'd["status"] == "not_completed" and "no confirmed restore within" in d["error"] and d["trigger"]["kind"] == "heartbeat-timeout" and d["decision"]["decision"] == "failover" and len(d["custody"]["released"]) == 1 and d["custody"].get("share_used") is None and d.get("restore") is None' \
    && ok "custodian $A, alone, decided on the silence of the heartbeat and released its share; its decision ran out its life with no restore confirmed, and its report says so" || bad "the report of custodian $A after its first decision does not say: released, and not completed"
  grep -q '^alone at .* sagvd failover running=yes$' "$(C "$A")/steps.txt" 2>/dev/null \
    && ok "sagvd failover went on running there: custodian $A is a custodian still" || bad "sagvd failover of custodian $A ended with its decision"
  holds "$B/released-custody-view.json" 'd["threshold"] == 2 and len(d["keys"]) == 1 and d["keys"][0]["state"] == "collecting" and [h["index"] for h in d["keys"][0].get("held") or []] == ['"$A"']' \
    && holds "$B/released-restore-record.json" 'not any(r["state"] == "restored" for r in d.get("restores") or [])' \
    && [ "$(cat "$B/released-restored-entries.txt" 2>/dev/null)" = 0 ] \
    && ok "with that decision open the standby held the share of custodian $A and no other, its key collecting: one share is no key, and nothing was restored" || bad "with the share of custodian $A released the standby did not hold that share alone, or assembled or restored something"
  holds "$B/act-one-custody-view.json" 'd["threshold"] == 2 and len(d["keys"]) == 1 and d["keys"][0]["state"] != "assembled" and not d["keys"][0].get("held")' \
    && holds "$B/act-one-restore-record.json" 'not any(r["state"] == "restored" for r in d.get("restores") or [])' \
    && [ "$(cat "$B/act-one-restored-entries.txt" 2>/dev/null)" = 0 ] && [ "$(cat "$B/act-one-receipt-status.txt" 2>/dev/null)" = 404 ] \
    && ok "with that decision run out the standby held no share — it was done with the share of custodian $A when the decision closed —, had restored nothing, and had no receipt to give" || bad "with the decision of custodian $A run out the standby still held a share, or had restored something"
  holds "$B/restore-record.json" 'not any(r["state"] == "restored" for r in d.get("restores") or [])' && [ "$(cat "$B/restored-entries.txt" 2>/dev/null)" = 0 ] \
    && ok "nor had the standby restored anything when the run ended" || bad "the standby had restored something when the run ended"
  said "$A" 'k.count("FAILOVER_DECIDED") >= 2 and k.count("FAILOVER_DECIDED") - 1 <= k.count("FAILOVER_NOT_COMPLETED") <= k.count("FAILOVER_DECIDED") and k.count("KEY_RELEASE_AUTHORIZED") >= 1 and "CROSS_CLOUD_RESTORE_COMPLETED" not in k' \
    && grep -q '^decided again at ' "$(C "$A")/steps.txt" 2>/dev/null \
    && ok "on the log of custodian $A: $(events "$A" 'k.count("FAILOVER_DECIDED")') decisions while the primary was silent, one of them after it found the two not decided lost; every one closed as not completed but one open when the run ended, and no restore" || bad "the log of custodian $A is not: a decision again after the first, each closed as not completed, and no restore"
  # What custodian A holds of the others and what its program said of them,
  # and what the machine of the reserve has. No apostrophe in the program
  # below: it is read inside a command substitution, and bash 3.2 counts
  # them there.
  VERDICTS="$(python3 - "$EVIDENCE" "$LOST" "$A" "$R" <<'PY'
import json, os, re, sys
E, lost, A, R = sys.argv[1], [int(x) for x in sys.argv[2].split()], int(sys.argv[3]), int(sys.argv[4])
def text(p):
    try:
        return open(os.path.join(E, p), "rb").read().decode("utf-8", "replace")
    except Exception:
        return ""
def load(p):
    try:
        return json.loads(text(p))
    except Exception:
        return {}
def events(i):
    out = []
    for l in text("custodian-%d/audit-events.jsonl" % i).splitlines():
        try:
            out.append(json.loads(l))
        except ValueError:
            pass
    return out
def kept(i):
    p = "custodian-%d/re-dealings.txt" % i
    return os.path.exists(os.path.join(E, p)), [l for l in text(p).splitlines() if l.strip()]
def say(good, yes, no):
    print(("ok|" + yes) if good else ("bad|" + no))
names = " and ".join(map(str, lost))
held = {}
for e in events(A):
    p = e.get("payload") or {}
    if e.get("kind") == "CUSTODIAN_LOST":
        held[p.get("subject")] = p
    elif e.get("kind") == "CUSTODIAN_HEARD":
        held.pop(p.get("subject"), None)
say(bool(lost) and sorted(held) == sorted(lost) and all(held[x].get("ground") == "silence" for x in lost),
    "custodian %d holds custodians %s lost at the end, by its own log: each on its silence, and neither holding ended" % (A, names),
    "custodian %d does not hold custodians %s lost at the end on their silence (it holds %s)" % (A, names, sorted(held) or "none"))
la = text("custodian-%d/failover.log" % A)
found = sorted({x for l in la.splitlines() if "\"msg\":\"a custodian held lost is not decided lost yet\"" in l
                for x in lost if ("the custodian in place %d is held lost by this custodian and 0 of the others, and the threshold is 2" % x) in l})
say(bool(lost) and found == sorted(lost),
    "its program found neither decided lost, and said why of each: held lost by this custodian and 0 of the others, and the threshold is 2",
    "the program of custodian %d did not say of each of %s that it is not decided lost, held lost by it and 0 of the others under a threshold of 2 (it said so of %s)" % (A, names, found or "none"))
say("opens its replacement" not in la and "the custodians decided a custodian lost" not in la and "has no replacement to open" not in la,
    "custodian %d never said that the custodians decided a custodian lost, nor that it opens a replacement" % A,
    "custodian %d said that the custodians decided a custodian lost, or that it opens a replacement, or that it has none to open" % A)
there, ka = kept(A)
kinds = [e.get("kind") for e in events(A)]
say(there and not ka and "KEY_SHARES_REDEALT" not in kinds and "CUSTODY_SET_CHANGED" not in kinds,
    "on the log of custodian %d no record of a re-dealing — none dealt, accepted or standing —, and it keeps none" % A,
    "custodian %d has a re-dealing on its log or keeps one (%s), or its record does not say what it keeps" % (A, ", ".join(ka) or ("nothing said" if not there else "none kept")))
s4, l4 = text("custodian-%d/steps.txt" % R), text("custodian-%d/failover.log" % R)
say(bool(re.search(r"(?m)^armed at [0-9:]+Z: .* of the reserve", s4)) and "\"msg\":\"failover armed\"" in l4
    and "a re-dealing stands for this machine of the reserve" not in l4 and "this machine of the reserve is asked into" not in l4
    and "\"msg\":\"the custodian answers for its word\"" not in l4 and not re.search(r"(?m)^came in at ", s4),
    "machine %d was armed as the reserve of the policy, and nothing asked it in: it never said that a re-dealing asked it into the set or stood for it, and answered for no word" % R,
    "machine %d was not armed as the reserve, or was asked into the set, or answered for a word" % R)
there4, k4 = kept(R)
kinds4 = [e.get("kind") for e in events(R)]
say(there4 and not k4 and not ({"KEY_SHARES_REDEALT", "CUSTODY_SET_CHANGED", "KEY_SHARE_HELD"} & set(kinds4)) and load("custodian-%d/audit-verify.json" % R).get("ok") is True,
    "machine %d has nothing of a re-dealing: no record on its log that one stood for it or put shares in force, no share held, none kept; its audit log verifies offline" % R,
    "machine %d has something of a re-dealing, or a share (%s), or its audit log does not verify" % (R, ", ".join(sorted({"KEY_SHARES_REDEALT", "CUSTODY_SET_CHANGED", "KEY_SHARE_HELD"} & set(kinds4))) or ", ".join(k4) or "nothing on record"))
PY
)"
  while IFS='|' read -r VERDICT WHAT; do
    case "$VERDICT" in ok) ok "$WHAT" ;; bad) bad "$WHAT" ;; esac
  done <<< "$VERDICTS"
  [ -n "$VERDICTS" ] || bad "the checks of custodian $A alone and of machine $R could not be made"
else
  if [ "$SENTINEL_ONLY" = yes ]; then
    log "== the failover: the sentinel of the primary taken down and custodian(s) $LOST lost at that moment; two decisions, two shares, one key"
  elif [ "$MODE" = follows ]; then
    log "== the failover: the primary lost, and no custodian with it; three decisions, two shares, one key"
  else
    log "== the failover: the primary and custodian(s) $LOST lost at once; two decisions, two shares, one key"
  fi
  KEY="$(j "$(C "$LAST_LEFT")/report.json" 'd["genome"]["key_id"]')"
  for i in $GAVE; do
    holds "$(C "$i")/report.json" 'd["status"] == "restored" and d["trigger"]["kind"] == "'"$TRIGGER"'" and d["decision"]["decision"] == "failover" and d["genome"]["generation"] == '"$LAST"' and d["custody"]["index"] == '"$i"' and d["custody"]["threshold"] == 2 and d["custody"]["custodians"] == 3 and d["custody"]["share_used"] is True and d["custody"]["released"] == [d["genome"]["key_id"]]' \
      && ok "custodian $i decided by itself on $SAW, released its share of generation $LAST, and saw the restore confirmed" || bad "the report of custodian $i does not say: $TRIGGER, generation $LAST, its share released and used, restored"
    if [ "$MODE" = follows ]; then
      said "$i" 'k[-8:-3] == ["FAILOVER_DECIDED", "CROSS_CLOUD_HANDSHAKE_INITIATED", "CROSS_CLOUD_ATTESTATION_VERIFIED", "KEY_RELEASE_AUTHORIZED", "CROSS_CLOUD_RESTORE_COMPLETED"] and sorted(k[-3:-1]) == ["CHAIN_CONTINUED", "KEY_SHARE_HELD"] and k[-1] == "KEY_SHARE_HELD"' \
        && ok "on the log of custodian $i: its decision, the chip of the standby verified, its release, the restore confirmed; and after them the chain the standby continues and one share of it, then its share of the same state sealed anew, and nothing else" || bad "the log of custodian $i is not: its decision, its release, the confirmation, then the chain continued and a share held, then a share of the state sealed anew"
    elif [ "$GOES" = True ]; then
      said "$i" 'before[-7:-2] == ["FAILOVER_DECIDED", "CROSS_CLOUD_HANDSHAKE_INITIATED", "CROSS_CLOUD_ATTESTATION_VERIFIED", "KEY_RELEASE_AUTHORIZED", "CROSS_CLOUD_RESTORE_COMPLETED"] and sorted(before[-2:]) == ["CHAIN_CONTINUED", "KEY_SHARE_HELD"]' \
        && ok "on the log of custodian $i: its decision, the chip of the standby verified, its release, the restore confirmed; and after them the chain the standby continues and one share of it, and nothing else" || bad "the log of custodian $i is not: its decision, its release, the confirmation, then the chain continued and a share held"
    elif [ "$MODE" != rearmed ] && [ "$MODE" != word ]; then   # what its log holds where the standby stepped back, or where it was kept from the sentinel's word, is looked at below
      said "$i" 'k[-5:] == ["FAILOVER_DECIDED", "CROSS_CLOUD_HANDSHAKE_INITIATED", "CROSS_CLOUD_ATTESTATION_VERIFIED", "KEY_RELEASE_AUTHORIZED", "CROSS_CLOUD_RESTORE_COMPLETED"]' \
        && ok "the log of custodian $i ends with its decision, the chip of the standby verified, its release, and the restore confirmed" || bad "the log of custodian $i does not end with its decision, its release and the confirmation"
    fi
    if [ "$GATE" != none ]; then
      holds "$(C "$i")/report.json" 'd["restore"]["gate"]["level"] == "'"$GATE"'"' \
        && ok "custodian $i: the gate the policy requires ($GATE) is on the restore it confirmed" || bad "custodian $i confirmed a restore without the gate $GATE"
    fi
  done
fi
for i in $LOST; do
  said "$i" '"FAILOVER_DECIDED" not in k and "KEY_RELEASE_AUTHORIZED" not in k' && ok "custodian $i, lost with the primary, decided nothing and released nothing" || bad "custodian $i released something before it was lost"
done
if [ "$RESTORES" = yes ]; then
holds "$B/restore-record.json" 'd["restores"][0]["state"] == "restored" and d["restores"][0]["key_id"] == "'"$KEY"'"' \
  && ok "the standby restored the generation the custodians released their shares of" || bad "the record of the standby shows no restore of $KEY"
holds "$B/receipt.json" 'd["schema"] == "vault-genome/restore-receipt/v2" and d["generation"] == '"$LAST"' and d["custody"]["threshold"] == 2 and d["destination_measurement"] == "'"$BMEAS"'" and [r["index"] for r in d["custody"]["releases"]] == ['"$GAVE_LIST"']' \
  && ok "the receipt, signed in the TEE of the standby, names the two releases the key was assembled from: custodians $GAVE_LIST" || bad "the receipt does not name two releases, by custodians $GAVE_LIST"
holds "$B/custody-view.json" 'd["threshold"] == 2 and d["keys"][0]["state"] == "assembled" and not d["keys"][0].get("held")' \
  && ok "the standby says the key was assembled, and keeps no share" || bad "the view of the standby of the key is not: assembled, no share kept"
[ -s "$P/generation-$LAST.sha256" ] && cmp -s "$P/generation-$LAST.sha256" "$B/restored.sha256" \
  && ok "what the standby restored is, file by file, what the primary sealed as generation $LAST ($(wc -l < "$B/restored.sha256" | tr -d ' ') file(s))" || bad "the restored files are not generation $LAST of the primary"
fi
# stepped_back <generation refused> <generation restored> <what a refusal says>:
# the two custodians each refused the newest generation the standby held
# whole, under their signatures; the standby stepped back; the one before
# came back, and every record says what was left out. Each line the
# script prints is a verdict and what it is of.
stepped_back() {
  VERDICTS="$(python3 - "$EVIDENCE" "$LEFT" "$1" "$2" "$3" "$MODE" <<'PY'
import calendar, json, os, re, sys, time
E, left = sys.argv[1], [int(x) for x in sys.argv[2].split()]
REFUSED, RESTORED, WHY, MODE = int(sys.argv[3]), int(sys.argv[4]), sys.argv[5], sys.argv[6]
def load(p):
    try:
        return json.load(open(os.path.join(E, p)))
    except Exception:
        return {}
def text(p):
    try:
        return open(os.path.join(E, p)).read()
    except Exception:
        return ""
def say(good, yes, no):
    print(("ok|" + yes) if good else ("bad|" + no))
def ts(s):  # the seconds of an RFC 3339 time in UTC, with its fraction
    m = re.match(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(\.\d+)?Z$", s)
    return calendar.timegm(time.strptime(m.group(1), "%Y-%m-%dT%H:%M:%S")) + float(m.group(2) or 0)
HS, AV = "CROSS_CLOUD_HANDSHAKE_INITIATED", "CROSS_CLOUD_ATTESTATION_VERIFIED"
names = ", ".join(map(str, left))
# g1 is the generation that came back, g2 the one refused.
g1, g2 = load("primary/generation-%d.seal.json" % RESTORED), load("primary/generation-%d.seal.json" % REFUSED)
given = {}  # custodian -> the IDs of the refusals on its log
for i in left:
    rep = load("custodian-%d/report.json" % i)
    try:
        events = [json.loads(l) for l in open(os.path.join(E, "custodian-%d/audit-events.jsonl" % i)) if l.strip()]
    except Exception:
        events = []
    events = [e for e in events if e["kind"] not in ("CUSTODIAN_LOST", "CUSTODIAN_HEARD")]  # what it heard of the others: looked at by itself
    kinds = [e["kind"] for e in events]
    tail = events[len(kinds) - 1 - kinds[::-1].index("FAILOVER_DECIDED"):] if "FAILOVER_DECIDED" in kinds else []
    k = [e["kind"] for e in tail]
    tries = k[1:-4]
    shape = (len(k) >= 8 and kinds.count("FAILOVER_DECIDED") == 1 and k[-4:] == [HS, AV, "KEY_RELEASE_AUTHORIZED", "CROSS_CLOUD_RESTORE_COMPLETED"]
             and len(tries) % 3 == 0 and all(tries[n:n + 3] == [HS, AV, "KEY_RELEASE_DENIED"] for n in range(0, len(tries), 3)))
    say(shape, "on the log of custodian %d, under one decision: the chip of the standby verified and generation %d refused (%d time(s)); the chip verified again, its share of generation %d released, and the restore confirmed" % (i, REFUSED, len(tries) // 3, RESTORED),
        "the log of custodian %d is not: one decision, generation %d refused, generation %d released, the restore confirmed (%s)" % (i, REFUSED, RESTORED, " ".join(k)))
    denied = [e["payload"] for e in tail if e["kind"] == "KEY_RELEASE_DENIED"]
    say(bool(denied) and all(d.get("refusal_id") and d.get("key_id") == g2.get("key_id") and d.get("stage") == "custody"
                             and WHY in d.get("refusal_reason", "") and d.get("decision_open_ms", 0) > 0 for d in denied),
        "every refusal on the log of custodian %d is of generation %d, with its ID, its reason — %s — and how long the decision stayed open" % (i, REFUSED, WHY),
        "a refusal on the log of custodian %d is not of generation %d, or has no ID, no reason or no life" % (i, REFUSED))
    given[i] = [d.get("refusal_id") for d in denied]
    released = [e["payload"] for e in tail if e["kind"] == "KEY_RELEASE_AUTHORIZED"]
    say(len(released) == 1 and released[0].get("key_ids") == [g1.get("key_id")],
        "custodian %d released its share of generation %d, and of no other" % (i, RESTORED), "custodian %d did not release exactly its share of generation %d" % (i, RESTORED))
    back = (rep.get("custody") or {}).get("stepped_back") or []
    say(len(back) == 1 and back[0].get("key_id") == g2.get("key_id") and back[0].get("generation") == REFUSED
        and [f.get("index") for f in back[0].get("refusals") or []] == left and all(WHY in f.get("reason", "") for f in back[0]["refusals"]),
        "the report of custodian %d says what is not in the restore: generation %d, refused by custodians %s" % (i, REFUSED, names),
        "the report of custodian %d does not say that the standby stepped back from generation %d" % (i, REFUSED))
    said = text("custodian-%d/failover.log" % i)
    say("this custodian refused the generation, and told the standby" in said and "the standby stepped back: the generation restored is not the newest it held whole" in said,
        "custodian %d says so in its own log: it refused and told the standby, and the generation restored is not the newest the standby held" % i,
        "the log of custodian %d does not say that it refused, or that the standby stepped back" % i)
back = (load("standby/receipt.json").get("custody") or {}).get("stepped_back") or []
named = len(back) == 1 and back[0].get("key_id") == g2.get("key_id") and back[0].get("generation") == REFUSED and [f.get("index") for f in back[0].get("refusals") or []] == left
say(named, "the receipt, signed in the TEE of the standby, names what it stepped back from: generation %d, on the refusals of custodians %s" % (REFUSED, names),
    "the receipt does not name generation %d as stepped back from on the refusals of the custodians that were left" % REFUSED)
say(named and all(f.get("refusal_id") in given.get(f["index"], []) for f in back[0]["refusals"]),
    "every refusal the receipt names is on the log of the custodian that gave it, under the same ID", "a refusal the receipt names is not on the log of its custodian")
refused = load("standby/custody-view.json").get("refused") or []
say(len(refused) == 1 and refused[0].get("key_id") == g2.get("key_id") and refused[0].get("stepped_back") is True and len(refused[0].get("refusals") or []) == len(left),
    "the standby says of itself that it stepped back from generation %d, on the refusals that stand" % REFUSED, "the view of the standby does not show generation %d as stepped back from" % REFUSED)
restores = load("standby/restore-record.json").get("restores") or []
say(len(restores) == 1 and restores[0].get("key_id") == g1.get("key_id"),
    "the standby restored generation %d and nothing else: the key of generation %d never came to be there" % (RESTORED, REFUSED), "the standby restored something other than generation %d alone" % RESTORED)
say("this destination steps back from the generation, and names the one before at its next handshake" in text("standby/acp-bootstrap.log"),
    "the log of the standby says the step back, at the refusal that made it", "the log of the standby does not say that it stepped back")
PY
)"
  while IFS='|' read -r VERDICT WHAT; do
    case "$VERDICT" in ok) ok "$WHAT" ;; bad) bad "$WHAT" ;; esac
  done <<< "$VERDICTS"
  [ -n "$VERDICTS" ] || bad "the checks of the step back could not be made"
}
if [ "$MODE" = quarantine ]; then
  log "== a quarantine: the standby named the first of the run of the newest generation sealed before it, and nothing was refused or stepped back from"
  VERDICTS="$(python3 - "$EVIDENCE" "$LEFT" <<'PY'
import calendar, json, os, re, sys, time
E, left = sys.argv[1], [int(x) for x in sys.argv[2].split()]
def load(p):
    try:
        return json.load(open(os.path.join(E, p)))
    except Exception:
        return {}
def say(good, yes, no):
    print(("ok|" + yes) if good else ("bad|" + no))
def ts(s):  # the seconds of an RFC 3339 time in UTC, with its fraction
    m = re.match(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(\.\d+)?Z$", s)
    return calendar.timegm(time.strptime(m.group(1), "%Y-%m-%dT%H:%M:%S")) + float(m.group(2) or 0)
pol = load("operator/failover.json")
q = pol.get("quarantine_seconds", 0)
say(q > 0, "the policy distrusts what was sealed in the %d s before the trigger" % q, "the policy sets no quarantine")
g0, g1, g2 = load("primary/generation-0.seal.json"), load("primary/generation-1.seal.json"), load("primary/generation-2.seal.json")
# Generation 1 is the first of its run, as the policy rule counts runs
# (sentinel.Retention): generation 0 sealed in another segment of time,
# the quarantine over 62 - 2 x retain_generations, rounded up to the
# nanosecond, counted from the Unix epoch. Were both in one segment, the
# standby would rightly name generation 0, and the run would show nothing.
def ns(s):  # the nanoseconds of an RFC 3339 time in UTC
    m = re.match(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(\.\d+)?Z$", s)
    frac = ((m.group(2) or ".")[1:] + "000000000")[:9]
    return calendar.timegm(time.strptime(m.group(1), "%Y-%m-%dT%H:%M:%S")) * 10**9 + int(frac)
try:
    retain = (pol.get("custody") or {}).get("retain_generations") or 2
    width = max(-(-q * 10**9 // max(62 - 2 * retain, 1)), 1)
    apart = ns(g0["sealed_at"]) // width != ns(g1["sealed_at"]) // width
    gap = (ns(g1["sealed_at"]) - ns(g0["sealed_at"])) / 1e9
except Exception:
    apart, gap, width = False, 0, 0
say(apart, "generation 1 is the first of its run: generation 0 was sealed %.1f s before it, in another segment of time (%.3f s each)" % (gap, width / 1e9),
    "generation 0 and generation 1 are in one segment of time, or their records do not say: the run shows nothing of generation 1")
for i in left:
    rep = load("custodian-%d/report.json" % i)
    try:
        at = ts(rep["trigger"]["at"])
        before2, before1 = at - ts(g2["sealed_at"]), at - ts(g1["sealed_at"])
        timing = before2 < q <= before1
    except Exception:
        timing, before2, before1 = False, 0, 0
    say(timing, "by the last word of the sentinel custodian %d saw, generation 2 was sealed %.0f s before it — within the quarantine — and generation 1 %.0f s before it, outside" % (i, before2, before1),
        "by the last word custodian %d saw, generation 2 is not within the quarantine with generation 1 outside it" % i)
    try:
        events = [json.loads(l) for l in open(os.path.join(E, "custodian-%d/audit-events.jsonl" % i)) if l.strip()]
    except Exception:
        events = []
    denied = [e for e in events if e.get("kind") == "KEY_RELEASE_DENIED"]
    back = (rep.get("custody") or {}).get("stepped_back") or []
    say(not denied and not back and (rep.get("genome") or {}).get("generation") == 1,
        "custodian %d refused nothing and stepped back from nothing: the standby named generation 1 at once" % i,
        "custodian %d refused %d time(s), or stepped back from %s, or released another generation than 1" % (i, len(denied), [b.get("generation") for b in back]))
rec = load("standby/receipt.json")
say(rec.get("generation") == 1 and not (rec.get("custody") or {}).get("stepped_back"),
    "the receipt names generation 1, and no generation stepped back from: generation 2, within the quarantine, was never named",
    "the receipt names a generation stepped back from, or another than 1")
PY
)"
  while IFS='|' read -r VERDICT WHAT; do
    case "$VERDICT" in ok) ok "$WHAT" ;; bad) bad "$WHAT" ;; esac
  done <<< "$VERDICTS"
  [ -n "$VERDICTS" ] || bad "the checks of the quarantine could not be made"
fi
if [ "$MODE" = word ]; then
  log "== the sentinel's last word: two custodians a generation behind it, the path to the standby closed for it for a time; nothing refused, and generation 2 restored"
  VERDICTS="$(python3 - "$EVIDENCE" "$LEFT" <<'PY'
import hashlib, json, os, re, sys
E, left = sys.argv[1], [int(x) for x in sys.argv[2].split()]
def load(p):
    try:
        return json.load(open(os.path.join(E, p)))
    except Exception:
        return {}
def text(p):
    try:
        return open(os.path.join(E, p)).read()
    except Exception:
        return ""
def lines(p):
    out = []
    for l in text(p).splitlines():
        try:
            out.append(json.loads(l))
        except Exception:
            out.append({"unreadable": l})
    return out
def say(good, yes, no):
    print(("ok|" + yes) if good else ("bad|" + no))
HS, AV, DENIED = "CROSS_CLOUD_HANDSHAKE_INITIATED", "CROSS_CLOUD_ATTESTATION_VERIFIED", "KEY_RELEASE_DENIED"
g1, g2 = load("primary/generation-1.seal.json"), load("primary/generation-2.seal.json")
key = g2.get("key_id")
# The last word of the sentinel as the copy of the standby holds it: the
# file, and its digest. (No apostrophe anywhere in this script: bash 3.2,
# which macOS has, reads the heredoc of a command substitution for quotes,
# and an odd number of them ends its parsing of check.sh.)
try:
    theirs = open(os.path.join(E, "standby/replica-heartbeat.json"), "rb").read()
except Exception:
    theirs = b""
digest = hashlib.sha256(theirs).hexdigest()
word = load("standby/replica-heartbeat.json")
say(bool(theirs) and (word.get("last") or {}).get("generation") == 2 and (word.get("last") or {}).get("bundle_sha256") == g2.get("bundle_sha256"),
    "the copy of the standby holds the later word of the sentinel: heartbeat %s, which names generation 2" % word.get("seq"),
    "the copy of the standby does not hold a heartbeat of the sentinel that names generation 2")
for i in left:
    c = "custodian-%d/" % i
    steps = text(c + "steps.txt")
    away, own = load(c + "heartbeat-when-away.json"), load(c + "heartbeat-own.json")
    held = text(c + "copy-when-away.txt").split()
    say(re.search(r"^away at .* exit=0;", steps, re.M) is not None and re.search(r"^back at ", steps, re.M) is not None
        and sorted(held) == ["gen-000000.genome.shares", "gen-000000.seal.json", "gen-000001.genome.shares", "gen-000001.seal.json", "heartbeat.json"]
        and (away.get("last") or {}).get("generation") == 1 and bool(away.get("at")) and bool(g2.get("sealed_at")) and away["at"] < g2["sealed_at"],
        "custodian %d was away when generation 2 was sealed: its copy of the outbox stopped at the records and shares of generations 0 and 1, and at heartbeat %s of the sentinel, which names generation 1" % (i, away.get("seq")),
        "custodian %d was not away with a copy that ends at generation 1 and at the word that names it" % i)
    say(bool(away) and away == own and 0 < (away.get("seq") or 0) < (word.get("seq") or 0),
        "custodian %d: the last word of the sentinel in its own copy is that heartbeat to the end of the run — an earlier one than the standby holds" % i,
        "the copy of custodian %d did not keep the earlier word to the end, or it is not earlier than the one the standby holds" % i)
    flog = text(c + "failover.log")
    say("was behind; a seal record came from the standby" in flog and "was behind; the shares came from the standby" in flog
        and {"gen-000002.genome.shares", "gen-000002.seal.json"} <= set(text(c + "copy.txt").split()),
        "custodian %d, back, took the record and the shares of generation 2 from the standby, held to its own chain" % i,
        "custodian %d did not take the record and the shares of generation 2 from the standby" % i)
    events = [e for e in lines(c + "audit-events.jsonl") if e.get("kind") not in ("CUSTODIAN_LOST", "CUSTODIAN_HEARD")]  # what it heard of the others: looked at by itself
    kinds = [e.get("kind") for e in events]
    decided = max([n for n, k in enumerate(kinds) if k == "FAILOVER_DECIDED"], default=-1)
    tail = events[decided + 1:] if decided >= 0 else []
    named = [e["payload"] for e in tail if e.get("kind") == AV]
    say(bool(named) and all(p.get("assembling") == key and {"name": "heartbeat.json", "sha256": digest} in (p.get("words") or []) for p in named),
        "custodian %d: in each of its %d handshakes the standby named, under the report of its chip, generation 2 and that word of the sentinel by its digest" % (i, len(named)),
        "custodian %d: a handshake of the standby did not name generation 2 and the later word of the sentinel under its report" % i)
    denied = [e["payload"] for e in events if e.get("kind") == DENIED]
    kept = [d for d in denied if "a word of the sentinel\x27s (heartbeat.json, sha256 %s), and it could not be read there" % digest in d.get("reason", "")]
    say(len(kept) >= 2 and len(kept) == len(denied) and all(not d.get("refusal_id") and d.get("stage") == "custody" for d in denied),
        "custodian %d could not read the word the standby named, %d times over, and came again each time: on its log each is a release it did not make, with that reason, and none is a refusal" % (i, len(kept)),
        "custodian %d: its log does not hold two or more releases not made for want of the word the standby named, and nothing else denied (%d denied, %d for want of the word, %d refusals)" % (i, len(denied), len(kept), sum(1 for d in denied if d.get("refusal_id"))))
    tk = [e.get("kind") for e in tail]
    n = len(kept)
    say(n >= 1 and tk == [HS, AV, DENIED] * n + [HS, AV, "KEY_RELEASE_AUTHORIZED", "CROSS_CLOUD_RESTORE_COMPLETED"],
        "the log of custodian %d from its decision on: %d times the chip of the standby verified and no share released, then its release, and the restore confirmed — and nothing else" % (i, n),
        "the log of custodian %d from its decision on is not: the releases not made, then its release and the confirmation" % i)
    say("no share released, and no word on the generation: this custodian comes again" in flog,
        "custodian %d said in its own log, each time, what it waited for" % i, "the log of sagvd failover on custodian %d does not say what it waited for" % i)
    rep = load(c + "report.json")
    say(rep.get("status") == "restored" and (rep.get("genome") or {}).get("generation") == 2 and not (rep.get("custody") or {}).get("stepped_back"),
        "the report of custodian %d: generation 2 restored, and no step back" % i, "the report of custodian %d does not say generation 2 restored with no step back" % i)
    rpo = (rep.get("timing") or {}).get("rpo_seconds")
    say(isinstance(rpo, (int, float)) and rpo >= 0,
        "the report of custodian %d counts what the restored state does not hold from the last word of the sentinel as it came to know it: sealed %.1f s before that word" % (i, rpo or 0),
        "the report of custodian %d does not count what the restored state does not hold from the word generation 2 was sealed before (rpo_seconds %s)" % (i, rpo))
# The path: what it kept, and when.
path = lines("standby/path.jsonl")
words = [e for e in path if e.get("a_word_by_digest")]
kept, given = [e for e in words if e.get("carried") is False], [e for e in words if e.get("carried") is True]
opened = text("standby/path-opened-at.txt").strip()
# The order is that of the path itself: it writes a line for each request as it
# answers it. Every word it kept, it kept before the first request it saw
# with the way open.
first_open = min([n for n, e in enumerate(path) if e.get("method") and e.get("closed") is False], default=len(path))
last_kept = max([n for n, e in enumerate(path) if e.get("a_word_by_digest") and e.get("carried") is False], default=-1)
say(len(kept) >= 2 * len(left) and all(e.get("closed") is True and e.get("status") == 503 and ("sha256=" + digest) in e.get("target", "") for e in kept)
    and bool(opened) and last_kept < first_open,
    "the path kept that word from whoever asked for it by its digest %d times, until it was opened at %s" % (len(kept), opened),
    "the path did not keep the word of the sentinel from the custodians until it was opened")
others = [e for e in path if e.get("method") and not e.get("a_word_by_digest")]
say(bool(others) and all(e.get("carried") is True for e in others) and any(e.get("target") == "/v1/crosscloud/handshake" and e.get("closed") is True and e.get("status") == 200 for e in others)
    and any(e.get("target", "").startswith("/v1/genome/outbox?name=gen-000002.seal.json") and e.get("closed") is True and e.get("status") == 200 for e in others),
    "everything else it carried while it was closed for the word: %d requests, the handshakes and the records of generation 2 among them" % sum(1 for e in others if e.get("closed") is True),
    "the path did not carry the handshakes and the records while it was closed for the word")
say(len(given) >= len(left) and all(e.get("closed") is False and e.get("status") == 200 for e in given),
    "once opened it carried the word: %d readings by digest answered by the standby" % len(given), "the word was not read through the path once it was opened")
# What the standby held with the path closed still.
view, was = load("standby/closed-custody-view.json"), load("standby/closed-restore-record.json")
say(view.get("assembling") == key and not view.get("refused") and not view.get("keys") and was.get("restores") == [] and text("standby/closed-restored-entries.txt").strip() == "0"
    and sum(1 for e in lines("standby/path-while-closed.jsonl") if e.get("carried") is False) >= len(left),
    "with the path closed still, the standby was assembling generation 2 and held no share of it, counted no refusal, and had restored nothing",
    "with the path closed the standby had taken a share, counted a refusal or restored something, or its view of that moment is not on the record")
final = load("standby/custody-view.json")
receipt = load("standby/receipt.json")
say(not final.get("refused") and not (receipt.get("custody") or {}).get("stepped_back") and receipt.get("generation") == 2
    and "steps back" not in text("standby/acp-bootstrap.log"),
    "at the end the standby counts no refusal, and its receipt of generation 2 names no generation it stepped back from", "the standby counted a refusal or stepped back")
PY
)"
  while IFS='|' read -r VERDICT WHAT; do
    case "$VERDICT" in ok) ok "$WHAT" ;; bad) bad "$WHAT" ;; esac
  done <<< "$VERDICTS"
  [ -n "$VERDICTS" ] || bad "the checks of the sentinel's last word could not be made"
fi
if [ "$MODE" = restart ]; then
  log "== the sentinel killed, its tripwire changed while it was down, and started again: it reports, and seals nothing"
  BASE="$(j "$P/arming.json" 'd["wires"][0]["baseline"]')"
  grep -q '^sentinel killed at ' "$P/steps.txt" 2>/dev/null && grep -q '^sentinel started again: exit=3 ' "$P/steps.txt" 2>/dev/null \
    && ok "the sentinel was killed — no heartbeat says it was stopped — and started again by the command of its service; it left with 3: compromised" || bad "the sentinel was not killed and started again, or did not leave with 3"
  holds "$P/sentinel-again.json" 'd["outcome"] == "compromised" and d["generations_sealed"] == 0 and d["arming"] == "'"$ARMING"'" and len(d["compromise"]["tripped"]) == 1 and d["compromise"]["tripped"][0]["wire"] == "path" and d["compromise"]["tripped"][0]["target"].endswith("/canary") and d["compromise"]["tripped"][0]["want"] == "'"$BASE"'" and d["compromise"]["tripped"][0]["got"] != "'"$BASE"'"' \
    && ok "started again, it held the tripwire to the digest it was armed with, not to what it found: its report names the tripwire, what it was and what it is" || bad "the sentinel started again did not report the tripwire against what it was armed with"
  holds "$P/compromise.json" 'd["schema"] == "vault-genome/compromise/v2" and d["arming"] == "'"$ARMING"'" and d["last"]["generation"] == 2 and bool(d["signature"]) and bool(d["attestation"]["evidence"])' \
    && [ "$(j "$P/compromise.json" 'd["attestation"]["kind"]')" = "$(j "$O/failover.json" 'd["primary"]["kind"]')" ] \
    && ok "the report stands on the arming the policy names, under the report of the primary chip, and names generation 2 as the last sealed" || bad "the compromise report is not on the arming the policy names, under the chip, with generation 2 as the last"
  [ -s "$P/outbox-after.txt" ] && ! grep -q '^gen-000003' "$P/outbox-after.txt" 2>/dev/null \
    && ok "what was changed while the sentinel was down was not sealed: the outbox holds no generation 3" || bad "the outbox holds a generation 3, or was not listed"
  for i in $LEFT; do
    holds "$(C "$i")/report.json" 'len(d["trigger"]["tripped"]) == 1 and d["trigger"]["tripped"][0]["target"].endswith("/canary")' \
      && ok "the trigger of custodian $i names the tripwire the sentinel reported" || bad "the trigger of custodian $i does not name the tripwire"
  done
fi
if [ "$MODE" = rearmed ]; then
  log "== the tripwire armed again without a policy: what the sentinel sealed from then on refused by the two custodians, the standby stepped back, the generation before restored"
  NEW="$(j "$P/sentinel-rearm.json" 'd["arming"]')"
  holds "$P/heartbeat-stopped.json" 'd["status"] == "stopped" and d["arming"] == "'"$ARMING"'" and d["last"]["generation"] == 2' \
    && grep -q '^sentinel stopped at .* exit=0;' "$P/steps.txt" 2>/dev/null \
    && ok "the sentinel was stopped and left with 0; its last word on the arming the policy names: stopped, with generation 2 the last sealed" || bad "the last heartbeat before the arming was changed does not say: stopped, on the arming of the policy, generation 2"
  [ -n "$NEW" ] && [ "$NEW" != "$ARMING" ] && [ "$(j "$P/sentinel-rearm.json" 'd["replaces"]')" = "$ARMING" ] \
    && ok "the tripwire was armed again with the key of the sentinel: a new arming, which names the one it replaces; no policy names it" || bad "the tripwire was not armed again, or the new arming does not name the one it replaces"
  holds "$P/heartbeat-rearmed.json" 'd["status"] == "watching" and d["arming"] == "'"$NEW"'" and d["last"]["generation"] == 3 and bool(d["attestation"]["evidence"])' \
    && ok "the sentinel watched on, and said so on the new arming, under the report of the primary chip" || bad "the heartbeat after the arming was changed is not: watching, on the new arming, generation 3"
  holds "$P/generation-3.seal.json" 'd["generation"] == 3 and bool(d["signature"]) and bool(d["attestation"]["evidence"]) and d["custody"]["threshold"] == 2' \
    && grep -q '^gen-000003\.genome$' "$B/replica.txt" 2>/dev/null \
    && ok "what was planted was sealed as generation 3, under the key of the sentinel and the report of the primary chip, and the standby held it whole" || bad "generation 3 was not sealed under the key and the chip, or did not reach the standby"
  for i in $LEFT; do
    holds "$(C "$i")/report.json" 'any("it stands on the arming '"$NEW"'; the policy names '"$ARMING"'" in n for n in d.get("ignored") or [])' \
      && ok "the report of custodian $i says whose words it did not count: the heartbeat on the arming the policy does not name" || bad "the report of custodian $i does not say that it left the words on the other arming out"
  done
  stepped_back 3 2 "the last the sentinel names"
fi
# What each custodian that was left kept of the sentinel beside its audit
# log (ADR 0042, step 9g): the last heartbeat it counted, as the sentinel
# signed it — the one its trigger stands on. And where a custodian was
# started again, that it went on from that heartbeat. No apostrophe in the
# program below: it is read inside a command substitution, and bash 3.2
# counts them there.
log "== the sentinel's last word, as each custodian that was left kept it beside its audit log"
VERDICTS="$(python3 - "$EVIDENCE" "$LEFT" "$MODE" <<'PY'
import calendar, hashlib, json, os, re, sys, time
E, left, MODE = sys.argv[1], [int(x) for x in sys.argv[2].split()], sys.argv[3]
def raw(p):
    try:
        return open(os.path.join(E, p), "rb").read()
    except Exception:
        return b""
def load(p):
    try:
        return json.loads(raw(p))
    except Exception:
        return {}
def text(p):
    return raw(p).decode("utf-8", "replace")
def sha(b):
    return hashlib.sha256(b).hexdigest() if b else ""
def say(good, yes, no):
    print(("ok|" + yes) if good else ("bad|" + no))
def ts(s):  # the seconds of an RFC 3339 time in UTC, with its fraction
    m = re.match(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(\.\d+)?Z$", s)
    return calendar.timegm(time.strptime(m.group(1), "%Y-%m-%dT%H:%M:%S")) + float(m.group(2) or 0)
def took_up(lines):  # what sagvd failover said, each time, that it took up from its record
    out = []
    for l in lines:
        if "last word is taken up from this authority" in l and l.startswith("{"):
            try:
                out.append(json.loads(l))
            except ValueError:
                pass
    return out
sid = load("primary/sentinel-identity.json").get("sentinel", "")
pol = load("operator/failover.json")
arming = pol.get("sentinel_arming", "")
for i in left:
    c = "custodian-%d/" % i
    kept = raw(c + "last-word/%s/heartbeat.json" % sid)
    hb = load(c + "last-word/%s/heartbeat.json" % sid)
    trig = load(c + "report.json").get("trigger") or {}
    if trig.get("kind") in ("heartbeat-timeout", "stopped-overdue"):
        say(bool(kept) and bool(sid) and sha(kept) == trig.get("evidence_sha256"),
            "custodian %d kept the last heartbeat of the sentinel that it counted: heartbeat %s, the one its trigger stands on" % (i, hb.get("seq")),
            "what custodian %d kept beside its audit log is not the heartbeat its trigger stands on" % i)
    else:
        say(bool(sid) and bool(arming) and hb.get("sentinel") == sid and hb.get("arming") == arming,
            "custodian %d kept the last heartbeat of the sentinel that it counted: heartbeat %s, on the arming the policy names" % (i, hb.get("seq")),
            "custodian %d kept no heartbeat of the sentinel on the arming the policy names" % i)
    if MODE in ("quorum", "follows", "replace", "replace-stranger"):
        # After the failover it watches the sentinel of the standby, and keeps
        # the last word of that one the same way, beside the first.
        bsid = load("standby/standby-sentinel-identity.json").get("sentinel", "")
        b = load(c + "last-word/%s/heartbeat.json" % bsid)
        say(bool(bsid) and bsid != sid and b.get("sentinel") == bsid and b.get("seq", 0) > 0,
            "custodian %d kept the last heartbeat it counted of the sentinel of the standby too, under the name of that sentinel: heartbeat %s" % (i, b.get("seq")),
            "custodian %d kept no heartbeat of the sentinel of the standby" % i)
    lines = text(c + "failover.log").splitlines()
    if MODE == "word":
        away = load(c + "heartbeat-when-away.json")
        took = took_up(lines)
        say(trig.get("kept") is True and bool(away) and bool(took) and took[-1].get("seq") == away.get("seq"),
            "custodian %d, back, went on from the heartbeat it had kept when it went away (heartbeat %s), and its report says that its trigger stands on a heartbeat it kept" % (i, away.get("seq")),
            "custodian %d, back, did not go on from the heartbeat it had kept when it went away (the report says kept: %s)" % (i, trig.get("kept")))
    if MODE == "rearmed":
        stopped = raw("primary/heartbeat-stopped.json")
        st = load("primary/heartbeat-stopped.json")
        new = load("primary/sentinel-rearm.json").get("arming", "")
        when = load(c + "heartbeat-when-killed.json")
        seen = text(c + "triggers-when-killed.txt").strip()
        noted = re.search(r"^killed at \S+: sagvd failover \(SIGKILL\), with heartbeat \d+ of the sentinel in its copy of the outbox, on the arming %s, which the policy does not name; it had seen 0 trigger\(s\); started again at \S+$" % re.escape(new or "?"),
                          text(c + "steps.txt"), re.M)
        say(bool(new) and when.get("arming") == new and seen == "0" and bool(noted),
            "custodian %d was killed (SIGKILL) while its copy of the outbox held heartbeat %s of the sentinel, on the arming no policy names, and before it had seen a trigger; and it was started again" % (i, when.get("seq")),
            "custodian %d was not killed and started again while its copy held the word on the other arming and before any trigger (triggers it had seen: %s)" % (i, seen or "not said"))
        say(bool(stopped) and raw(c + "last-word-when-killed/%s/heartbeat.json" % sid) == stopped,
            "what custodian %d had kept by then is the word of the sentinel that it was stopped (heartbeat %s), and not the word on the other arming" % (i, st.get("seq")),
            "what custodian %d had kept when it was killed is not the heartbeat of the sentinel that says stopped" % i)
        try:
            after = lines[int(text(c + "log-lines-when-killed.txt")):]
        except Exception:
            after = []
        took = took_up(after)
        waited = [l for l in after if "waiting for the primary" in l and "first heartbeat" in l]
        say(bool(took) and took[0].get("status") == "stopped" and took[0].get("seq") == st.get("seq") and bool(st) and not waited,
            "started again, custodian %d said in its log that it took up the last word of the sentinel from its own record — heartbeat %s, stopped — and never that it waited for a first heartbeat" % (i, st.get("seq")),
            "started again, custodian %d did not go on from the stopped heartbeat it had kept" % i)
        grace = (pol.get("triggers") or {}).get("stopped_grace_seconds", 0)
        try:
            since = ts(trig["observed_at"]) - int(text(c + "started-again-at.txt"))
        except Exception:
            since = -1.0
        say(trig.get("kind") == "stopped-overdue" and trig.get("kept") is True and bool(stopped) and trig.get("evidence_sha256") == sha(stopped) and grace > 0 and since >= grace,
            "the report of custodian %d: its trigger stands on that heartbeat, which it kept; it gave the sentinel the whole grace of the policy again from its own start (%d s: the trigger came %.1f s after the start)" % (i, grace, since),
            "the report of custodian %d does not say: stopped-overdue on the heartbeat it kept, and no sooner than the grace of the policy after its start (%.1f s after it; the grace is %s s)" % (i, since, grace))
PY
)"
while IFS='|' read -r VERDICT WHAT; do
  case "$VERDICT" in ok) ok "$WHAT" ;; bad) bad "$WHAT" ;; esac
done <<< "$VERDICTS"
[ -n "$VERDICTS" ] || bad "the checks of what the custodians kept could not be made"

# What the custodians heard of each other (ADR 0042, decision 8). Each asks
# the two others, at the endpoints the policy names, and says in its log
# when it first has an answer of one: that custodian's signature, its
# chip's report, the asker's own number. A custodian that goes without an
# answer of another for longer than the policy says records that it holds
# it lost, and records the end of that when the other answers again, or
# when it is itself started again. So, of every custodian's own log: it
# heard both the others; it held lost nobody that was there all along — a
# custodian this run lost with the primary, kept away, or killed and
# started again may have been silent that long, and no other; every
# holding is of the policy, on silence, and ended once at the most; and no
# custodian that was lost for good answered again. And where the standby
# goes on, so that the custodians that are left are there long enough:
# each of them holds lost the custodian that was lost with the primary,
# recorded after the failover that loss fell into — a failover has the log
# to itself — on questions that span more than the policy's time. No
# apostrophe in the program below: it is read inside a command
# substitution, and bash 3.2 counts them there.
log "== what the custodians heard of each other"
VERDICTS="$(python3 - "$EVIDENCE" "$LEFT" "$MODE" "$LOST" <<'PY'
import calendar, json, os, re, sys, time
E, left, MODE = sys.argv[1], [int(x) for x in sys.argv[2].split()], sys.argv[3]
lost = [int(x) for x in sys.argv[4].split()]
def text(p):
    try:
        return open(os.path.join(E, p), "rb").read().decode("utf-8", "replace")
    except Exception:
        return ""
def load(p):
    try:
        return json.loads(text(p))
    except Exception:
        return {}
def say(good, yes, no):
    print(("ok|" + yes) if good else ("bad|" + no))
def ts(s):  # the seconds of an RFC 3339 time in UTC, with its fraction
    m = re.match(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(\.\d+)?Z$", s or "")
    return calendar.timegm(time.strptime(m.group(1), "%Y-%m-%dT%H:%M:%S")) + float(m.group(2) or 0) if m else 0.0
pol = load("operator/failover.json")
after = ((pol.get("custody") or {}).get("lost_seconds") or 300) * 1000
named = dict((m.get("index"), m.get("signing_key_id")) for m in (pol.get("custody") or {}).get("custodians") or [])
# Who was not there at some time of this run, by the run itself: lost with
# the primary; away, and back; killed, and started again; stopped for the
# key it loses, and started again once the primary is lost.
away = {"alone": [2], "word": [2, 3], "follows": [2]}.get(MODE, [])
again = {"alone": [2, 3], "word": [2, 3], "rearmed": left, "follows": [2]}.get(MODE, [])
down = set(lost) | set(away) | set(again)
goes = MODE in ("quorum", "follows", "replace", "replace-stranger")
for i in (1, 2, 3):
    c = "custodian-%d/" % i
    others = [n for n in (1, 2, 3) if n != i]
    flog = text(c + "failover.log")
    heard = set()
    for l in flog.splitlines():
        if "\"msg\":\"this custodian hears a custodian\"" in l:
            m = re.search(r"\"of\":(\d+)", l)
            if m:
                heard.add(int(m.group(1)))
    say(heard == set(others) and "could not record what it hears" not in flog,
        "custodian %d heard the two others: it says so in its log of each, at the first answer it had of it under the key the policy names and the report of its chip, to a number of its own" % i,
        "custodian %d does not say in its log that it heard each of the two others (it says so of %s), or it could not record what it heard" % (i, sorted(heard) or "none"))
    events = []
    for l in text(c + "audit-events.jsonl").splitlines():
        try:
            events.append(json.loads(l))
        except ValueError:
            pass
    kinds = [e.get("kind") for e in events]
    hearing = [(n, e.get("kind"), e.get("payload") or {}) for n, e in enumerate(events) if e.get("kind") in ("CUSTODIAN_LOST", "CUSTODIAN_HEARD")
               and (e.get("payload") or {}).get("policy_serial", pol.get("serial")) == pol.get("serial")]
    wrong, held, ever, said = [], {}, [], []
    for n, kind, p in hearing:
        subject = p.get("subject")
        if p.get("index") != i or p.get("policy_serial") != pol.get("serial") or subject not in others or p.get("subject_key") != named.get(subject):
            wrong.append("%s of custodian %s is not a record of this custodian about another, as the policy names it" % (kind, subject))
            continue
        if kind == "CUSTODIAN_LOST":
            if subject in held:
                wrong.append("custodian %s is held lost twice with no end between" % subject)
            if p.get("ground") != "silence" or p.get("lost_after_ms") != after or p.get("questions", 0) < 2 or ts(p.get("unanswered_to")) - ts(p.get("unanswered_from")) <= after / 1000.0:
                wrong.append("the holding of custodian %s does not stand on questions unanswered for longer than the policy says" % subject)
            if subject not in down:
                wrong.append("custodian %s was there all along, and is held lost" % subject)
            held[subject] = (n, p)
            ever.append(subject)
            said.append("held custodian %s lost (%d questions unanswered over %.0f s)" % (subject, p.get("questions", 0), ts(p.get("unanswered_to")) - ts(p.get("unanswered_from"))))
        else:
            if subject not in held:
                wrong.append("the end of a holding of custodian %s that was not there" % subject)
            ground = p.get("ground")
            if ground not in ("answered", "restarted", "replaced") or (ground == "restarted" and i not in again) or (ground == "answered" and subject in lost) \
                    or (ground == "replaced" and (MODE not in ("replace", "replace-stranger") or subject not in lost)):
                wrong.append("the holding of custodian %s ended as %s, which this run does not have" % (subject, ground))
            held.pop(subject, None)
            said.append("held it lost no longer (%s)" % ground)
    say(not wrong,
        "on the log of custodian %d: %s" % (i, "; ".join(said) if said else "it held no custodian lost"),
        "the log of custodian %d: %s" % (i, "; ".join(wrong)))
    if goes and lost and i in left:
        steps = text(c + "steps.txt")
        # The restore of the failover under the policy: under a next one
        # (vg-mode=replace) a later failover confirms a restore of its own.
        cut2 = next((n for n, x in enumerate(events) if (x.get("payload") or {}).get("policy_serial") == 2), len(events))
        confirmed = max([n for n, k in enumerate(kinds[:cut2]) if k == "CROSS_CLOUD_RESTORE_COMPLETED"], default=-1)
        noted = bool(re.search(r"(?m)^holds custodian\(s\) %s lost at " % " ".join(map(str, lost)), steps))
        if MODE in ("replace", "replace-stranger"):
            # Held lost after the failover, and the holding ended once, as
            # replaced: the machine of the reserve stands in that place.
            losts = dict((p.get("subject"), n) for n, kind, p in hearing if kind == "CUSTODIAN_LOST")
            ends = dict((p.get("subject"), n) for n, kind, p in hearing if kind == "CUSTODIAN_HEARD" and p.get("ground") == "replaced")
            good = noted and all(x in losts and x in ends and ends[x] > losts[x] > confirmed >= 0 and x not in held for x in lost)
            say(good,
                "custodian %d held custodian(s) %s lost after its failover was over, by its own log, and ended that holding as replaced" % (i, ", ".join(map(str, lost))),
                "custodian %d did not hold custodian(s) %s lost after its failover and end the holding as replaced" % (i, ", ".join(map(str, lost))))
        else:
            good = all(x in held and held[x][0] > confirmed >= 0 for x in lost) and noted
            say(good,
                "custodian %d holds custodian(s) %s lost at the end, by its own log, and recorded it after its failover was over: the loss fell into the failover, and a failover has the log to itself" % (i, ", ".join(map(str, lost))),
                "custodian %d does not hold custodian(s) %s lost at the end, or recorded the loss before its restore was confirmed" % (i, ", ".join(map(str, lost))))
PY
)"
while IFS='|' read -r VERDICT WHAT; do
  case "$VERDICT" in ok) ok "$WHAT" ;; bad) bad "$WHAT" ;; esac
done <<< "$VERDICTS"
[ -n "$VERDICTS" ] || bad "the checks of what the custodians heard of each other could not be made"
if [ "$KIND" != simulated ] && { [ "$MODE" = quorum ] || [ "$MODE" = word ] || [ "$MODE" = follows ] || [ "$MODE" = replace ] || [ "$MODE" = replace-stranger ]; }; then
  holds "$P/replay-2.json" 'd.get("exact") is True and d.get("losses_equal") is True and d.get("max_abs_diff") == 0' \
    && ok "on the primary, replay held generation 2 to the whole recipe: exact" || bad "the replay of generation 2 on the primary is not exact"
  [ -n "$(j "$P/answer.json" 'd["token_ids"]')" ] && [ "$(j "$P/answer.json" 'd["token_ids"]')" = "$(j "$B/answer-restored.json" 'd["token_ids"]')" ] \
    && ok "the model answers the question from the restored genome with the tokens it gave on the primary" || bad "the answer from the restored genome is not the answer of the primary"
fi
if [ "$GOES" = True ]; then
  log "== after the failover: the standby goes on by itself, and the custodians with it"
  G="$B/generation-$NEXT.seal.json"
  holds "$B/restore-record.json" 'd["restores"][0]["after_restore"]["exit_code"] == 0' \
    && ok "the standby ran its one command after the gate had passed, and it ended well" || bad "the record of the restore shows no command run after it, or one that failed"
  holds "$G" 'd["generation"] == '"$NEXT"' and d["custody"]["threshold"] == 2 and len(d["custody"]["custodians"]) == 3 and bool(d["attestation"]["evidence"])' \
    && [ "$(j "$G" 'd["attestation"]["kind"]')" = "$KIND" ] && [ -n "$(j "$G" 'd["sentinel"]')" ] \
    && [ "$(j "$G" 'd["sentinel"]')" = "$(j "$B/standby-sentinel-identity.json" 'd["sentinel"]')" ] && [ "$(j "$G" 'd["sentinel"]')" != "$(j "$P/generation-$LAST.seal.json" 'd["sentinel"]')" ] \
    && ok "generation $NEXT was sealed on the standby by its own sentinel, under the report of the chip of the standby, its key dealt 2 of 3" || bad "generation $NEXT is not sealed by the sentinel of the standby under its chip, 2 of 3"
  [ -n "$(j "$G" 'd["parent_bundle_sha256"]')" ] && [ "$(j "$G" 'd["parent_bundle_sha256"]')" = "$(j "$(C "$LAST_LEFT")/report.json" 'd["genome"]["bundle_sha256"]')" ] \
    && ok "its parent is the bundle of generation $LAST, which the custodians released their shares of" || bad "the parent of generation $NEXT is not the bundle the failover restored"
  DEALT=yes
  for i in $GAVE; do [ "$(j "$G" "d['custody']['custodians'][$((i - 1))]['escrow_key']")" != "$(j "$(C "$i")/identity.json" 'd["key_escrow_tag"]')" ] || DEALT=no; done
  # Of part two, a re-dealing may stand before the standby seals its first
  # generation — on servers the standby trains for minutes —: its sentinel
  # deals that one to the set in force, the place of the custodian lost to
  # the machine of the reserve that came into it (ADR 0042, decision 8).
  # The share of that place went to the key that machine took it with, by
  # its own log.
  FIRST_ANEW=no
  [ -n "$SPARES" ] && [ -n "$(j "$G" 'd["custody"].get("in_force") or ""')" ] && FIRST_ANEW=yes
  if [ "$FIRST_ANEW" = yes ]; then
    for i in $LOST; do
      K="$(j "$G" "d['custody']['custodians'][$((i - 1))]['escrow_key']")"
      H="$(python3 -c 'import json, sys
for l in open(sys.argv[1]):
    try:
        x = json.loads(l)
    except ValueError:
        continue
    p = x.get("payload") or {}
    if x.get("kind") == "KEY_SHARE_HELD" and p.get("generation") == int(sys.argv[2]) and p.get("index") == int(sys.argv[3]):
        print(p.get("escrow_key", ""))' "$(C "$SPARES")/audit-events.jsonl" "$NEXT" "$i" 2>/dev/null | tail -1)"
      [ -n "$K" ] && [ "$K" = "$H" ] || DEALT=no
    done
  else
    for i in $LOST $FOLLOWER; do [ "$(j "$G" "d['custody']['custodians'][$((i - 1))]['escrow_key']")" = "$(j "$(C "$i")/identity.json" 'd["key_escrow_tag"]')" ] || DEALT=no; done
  fi
  # Which order a run of part two shows, its mode pins (standby.sh): in
  # replace training is let go once machine SPARE has seen the restore of its
  # own decision confirmed and the standby's sentinel deals to the set the
  # re-dealing brought in force; in replace-stranger the path leads to the
  # reserve only once the standby has gone on.
  if [ "$MODE" = replace ]; then
    [ "$FIRST_ANEW" = yes ] && [ -s "$B/training-let-go-at.txt" ] && [ -n "$(j "$B/heartbeat-b-let-go.json" 'd["custody"].get("in_force") or ""')" ] \
      && [ "$(j "$B/heartbeat-b-let-go.json" 'd["custody"]["in_force"]')" = "$(j "$G" 'd["custody"]["in_force"]')" ] \
      && ok "training on the standby was let go at $(cat "$B/training-let-go-at.txt"), once machine $SPARES had seen the restore of its own decision confirmed and its sentinel dealt to the set re-dealing $(j "$G" 'd["custody"]["in_force"][:12]') brought in force: generation $NEXT was sealed under it" \
      || bad "the run of replace is to seal generation $NEXT under the re-dealing in force, training let go once machine $SPARES saw its restore confirmed: the record does not show that order"
  elif [ "$MODE" = replace-stranger ]; then
    [ "$FIRST_ANEW" = no ] && [ ! -e "$B/training-let-go-at.txt" ] \
      && ok "generation $NEXT was sealed before the re-dealing stood, its shares dealt to the set the policy names: the path led to the reserve only once the standby had gone on" \
      || bad "the run of replace-stranger is to seal generation $NEXT before the re-dealing stands: the record does not show that order"
  fi
  if [ "$MODE" = follows ]; then
    [ "$DEALT" = yes ] && ok "its shares went to keys custodians $GAVE_LIST, which had confirmed the restore, named to the sentinel of the standby; the share of custodian $FOLLOWER, which had confirmed nothing, to its escrow key of the policy" || bad "the shares of generation $NEXT did not go to the keys of the words of custodians $GAVE_LIST and to the escrow key of the policy of custodian $FOLLOWER"
  else
    if [ "$FIRST_ANEW" = yes ]; then
      [ "$DEALT" = yes ] && ok "its shares went to keys the custodians that are left named to the sentinel of the standby; it was sealed under the re-dealing in force, which stood first: the share of place $LOST to the key machine $SPARES took it with, which came into that place" || bad "the shares of generation $NEXT did not go to the keys of the words of the custodians that are left, and of the machine that came into place $LOST"
    else
      [ "$DEALT" = yes ] && ok "its shares went to keys the custodians that are left named to the sentinel of the standby; the share of custodian(s) $LOST, lost, to the escrow key of the policy" || bad "the shares of generation $NEXT did not go to the keys of the words of the custodians that are left"
    fi
    if [ "$MODE" = replace ]; then
      # Dealt to the set in force: the standby waits until the three hold it
      # (standby.sh), machine SPARE under its own key in the place it came into.
      KID4="$(j "$O/failover.json" 'd["custody"]["reserve"][0]["signing_key_id"]')"
      holds "$B/heartbeat-b.json" 'len(d["custody"]["holders"]) == 3 and all(h.get("held") == '"$NEXT"' and h.get("word", 0) > 0 for h in d["custody"]["holders"]) and [h.get("custodian") for h in d["custody"]["holders"] if str(h["index"]) in "'"$LOST"'".split()] == ["'"$KID4"'"] * len("'"$LOST"'".split())' \
        && ok "the heartbeat of the sentinel of the standby says the three of the set in force hold their shares of generation $NEXT, each under its word: custodians $LEFT_LIST, and machine $SPARES in place $LOST" || bad "the heartbeat of the sentinel of the standby does not say the three of the set in force hold generation $NEXT, machine $SPARES in place $LOST"
    else
      holds "$B/heartbeat-b.json" 'len(d["custody"]["holders"]) == 3 and all((h.get("held") == '"$NEXT"' and h.get("word", 0) > 0) if str(h["index"]) in "'"$LEFT"'".split() else (h.get("held") is None and not h.get("word")) for h in d["custody"]["holders"])' \
        && ok "the heartbeat of the sentinel of the standby says custodians $LEFT_LIST hold their shares of generation $NEXT, and that it holds no word of custodian(s) $LOST" || bad "the heartbeat of the sentinel of the standby does not say the custodians that are left hold generation $NEXT"
    fi
  fi
  [ -s "$B/generation-$NEXT.sha256" ] && ! cmp -s "$P/generation-$LAST.sha256" "$B/generation-$NEXT.sha256" \
    && ok "what was sealed as generation $NEXT is not what was restored: training went on there" || bad "generation $NEXT is the restored state over again"
  for i in $LEFT; do
    holds "$(C "$i")/report.json" 'd["continued"]["generation"] == '"$NEXT"' and d["continued"]["parent_generation"] == '"$LAST"' and d["continued"]["parent_bundle_sha256"] == d["genome"]["bundle_sha256"] and d["continued"]["bundle_sha256"] == "'"$(j "$G" 'd["bundle_sha256"]')"'" and d["continued"]["sentinel"] == "'"$(j "$G" 'd["sentinel"]')"'"' \
      && said "$i" 'k.count("CHAIN_CONTINUED") == 1' \
      && ok "custodian $i recorded, by itself and once, generation $NEXT as the one that continues the chain from the bundle it released its share of" || bad "custodian $i did not record generation $NEXT as the chain continued"
    if [ "$MODE" = replace ] || [ "$MODE" = replace-stranger ]; then
      said "$i" 'all(p.get("replaced") for p in of_first("KEY_SHARE_DESTROYED")[first[:first.index("FAILOVER_DECIDED")].count("KEY_SHARE_DESTROYED"):])' \
        && ok "custodian $i destroyed no key after the failover, under the first policy, but as replaced: each such record names the re-dealing whose shares are in force in its place" || bad "custodian $i destroyed a key after the failover that no re-dealing replaced"
    else
      said "$i" '"KEY_SHARE_DESTROYED" not in k[k.index("FAILOVER_DECIDED"):]' \
        && ok "custodian $i destroyed no key after the failover" || bad "custodian $i destroyed a key after the failover"
    fi
    if [ "$MODE" = replace ]; then
      grep -q '^under the next policy at ' "$(C "$i")/steps.txt" 2>/dev/null \
        && ok "custodian $i went on until the operator’s next policy, and was started again under it" || bad "custodian $i did not go on until the next policy"
    else
      grep -q '^told that the run is over' "$(C "$i")/steps.txt" 2>/dev/null && grep -q '^sagvd failover exit=0$' "$(C "$i")/steps.txt" 2>/dev/null \
        && ok "custodian $i went on until it was told that the run is over, and left with 0" || bad "custodian $i did not go on to the end of the run, or did not leave with 0"
    fi
    if grep -q '\.genome$' "$(C "$i")/standby-copy.txt" 2>/dev/null || [ ! -s "$(C "$i")/standby-copy.txt" ]; then bad "a bundle of the standby is in the copy custodian $i keeps of its outbox, or the copy is not on the record"; else ok "no bundle of the standby travelled to custodian $i"; fi
  done
  if [ "$KIND" != simulated ]; then
    holds "$B/replay-$NEXT.json" 'd.get("exact") is True and d.get("losses_equal") is True and d.get("max_abs_diff") == 0' \
      && ok "on the standby, replay held generation $NEXT to the whole recipe: exact" || bad "the replay of generation $NEXT on the standby is not exact"
    [ -n "$(j "$B/answer-continued.json" 'd["genome"]["step"]')" ] && [ "$(j "$B/answer-continued.json" 'd["genome"]["step"]')" -gt "$(j "$P/answer.json" 'd["genome"]["step"]')" ] \
      && ok "the model answers from what training made on the standby: step $(j "$B/answer-continued.json" 'd["genome"]["step"]'), after step $(j "$P/answer.json" 'd["genome"]["step"]') on the primary" || bad "the answer on the standby is not from a later step than the primary reached"
  fi
fi
if [ "$MODE" = follows ]; then
  # No apostrophe in the program below: it is read inside a command
  # substitution, and bash 3.2 counts them there.
  log "== a custodian that released nothing follows the others: the key of its share gone, the key given by two — one of them from a copy it mended from the standby —, the chain taken on their words, the state sealed anew for it"
  VERDICTS="$(python3 - "$EVIDENCE" "$FOLLOWER" "$GAVE" "$LAST" "$MENDED" <<'PY'
import base64, calendar, hashlib, json, os, re, sys, time
E, F, gave, LAST, M = sys.argv[1], int(sys.argv[2]), [int(x) for x in sys.argv[3].split()], int(sys.argv[4]), int(sys.argv[5])
NEXT, ANEW = LAST + 1, LAST + 2
def raw(p):
    try:
        return open(os.path.join(E, p), "rb").read()
    except Exception:
        return b""
def load(p):
    try:
        return json.loads(raw(p))
    except Exception:
        return {}
def text(p):
    return raw(p).decode("utf-8", "replace")
def say(good, yes, no):
    print(("ok|" + yes) if good else ("bad|" + no))
def ts(s):  # the seconds of an RFC 3339 time in UTC, with its fraction
    m = re.match(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(\.\d+)?Z$", s or "")
    return calendar.timegm(time.strptime(m.group(1), "%Y-%m-%dT%H:%M:%S")) + float(m.group(2) or 0)
def said(lines, what):  # what a daemon said in its log, each time, as the JSON it wrote
    out = []
    for l in lines:
        i = l.find("{")
        if i >= 0 and what in l:
            try:
                out.append(json.loads(l[i:]))
            except ValueError:
                pass
    return out
names = ", ".join(map(str, gave))
c = "custodian-%d/" % F
tag = load(c + "identity.json").get("key_escrow_tag", "")
g2 = load("primary/generation-%d.seal.json" % LAST)
def logged(c):  # the audit log of a custodian, without what it heard of the others: that is looked at by itself
    out = []
    for l in text(c + "audit-events.jsonl").splitlines():
        if l.strip():
            try:
                out.append(json.loads(l))
            except ValueError:
                pass
    return [e for e in out if e.get("kind") not in ("CUSTODIAN_LOST", "CUSTODIAN_HEARD")]
def sha(b):
    return hashlib.sha256(b).hexdigest() if b else ""

# The key its share of that generation was dealt to, gone from its keys.
tag2 = (((g2.get("custody") or {}).get("custodians") or [{}, {}, {}])[F - 1]).get("escrow_key", "")
before, after = text(c + "share-keys-before.txt").split(), text(c + "share-keys-after.txt").split()
gone = sorted(set(before) - set(after))
taken = re.search(r"^key gone at \S+ \(exit=0\): (key-\d+\.json), the key (\S+) that ", text(c + "steps.txt"), re.M)
say(bool(tag2) and tag2 != tag and len(gone) == 1 and not set(after) - set(before) and bool(taken) and taken.group(1) == gone[0] and taken.group(2) == tag2,
    "before the primary was lost one file went from the keys of custodian %d: that of the key its share of generation %d was dealt to, as the record of the sentinel names it; nothing else of its keys was changed" % (F, LAST),
    "the keys of custodian %d did not lose the one file of the key its share of generation %d was dealt to" % (F, LAST))

# The custodian whose share was spoiled in its copy: as it was dealt, as
# it stood in its copy from then on, and what its copy held at the end.
cm = "custodian-%d/" % M
dealt, spoiled = load(cm + "shares-2-as-dealt.json"), load(cm + "shares-2-as-spoiled.json")
ds, ss = dealt.get("shares") or [], spoiled.get("shares") or []
same_but = len(ds) == 3 and len(ss) == 3 and all(ds[n] == ss[n] for n in range(3) if n != M - 1) and {k: v for k, v in dealt.items() if k != "shares"} == {k: v for k, v in spoiled.items() if k != "shares"}
swapped = same_but and ss[M - 1].get("ciphertext") != ds[M - 1].get("ciphertext") and ss[M - 1].get("ciphertext") in [ds[n].get("ciphertext") for n in range(3) if n != M - 1] \
    and {k: v for k, v in ss[M - 1].items() if k != "ciphertext"} == {k: v for k, v in ds[M - 1].items() if k != "ciphertext"}
say(swapped and bool(re.search(r"^spoiled at \S+ \(exit=0\): ", text(cm + "steps.txt"), re.M)),
    "in the copy custodian %d keeps of the outbox, the envelope of its share of generation %d was put out by that of another share before the primary was lost; nothing else of the shares was changed" % (M, LAST),
    "the shares of generation %d in the copy of custodian %d were not spoiled in its own envelope alone" % (LAST, M))
named = (g2.get("custody") or {}).get("shares_sha256", "")
say(len(named) == 64 and sha(raw(cm + "shares-2-as-dealt.json")) == named and sha(raw(cm + "shares-2-as-spoiled.json")) != named and sha(raw(cm + "shares-2-at-the-end.json")) == named,
    "the record of the sentinel names the shares of generation %d by their digest: the file as it was dealt is that file, the file with the other envelope is not, and at the end the copy of custodian %d holds the file the record names" % (LAST, M),
    "the copy of custodian %d does not hold, at the end, the shares file that the record of generation %d names by its digest" % (M, LAST))
ms = logged(cm)
mk = [e.get("kind") for e in ms]
mended = said(text(cm + "failover.log").splitlines(), "held another shares file than the one its record names; the one it names came from the standby")
say(len(mended) == 1 and mended[0].get("named_sha256") == named and mended[0].get("held_sha256") == sha(raw(cm + "shares-2-as-spoiled.json"))
    and not [e for e in ms if e.get("kind") == "CUSTODY_FAULT" and (e.get("payload") or {}).get("generation") == LAST]
    and mk.count("KEY_RELEASE_AUTHORIZED") == 1 and "KEY_RELEASE_DENIED" not in mk and "CROSS_CLOUD_RESTORE_COMPLETED" in mk,
    "custodian %d found no fault by a file its record does not name: its log says, once, that its copy held another shares file and that the one the record names came from the standby, by both digests; it released its share and saw the restore confirmed" % M,
    "custodian %d did not mend its copy from the standby and release its share with no fault of generation %d on its record" % (M, LAST))

# What the custodian that lost its key did at the failover, by its own log.
es = logged(c)
k = [e.get("kind") for e in es]
def of(kind):
    return [(n, e.get("payload") or {}) for n, e in enumerate(es) if e.get("kind") == kind]
decided, faults, denied, closed, chain = of("FAILOVER_DECIDED"), of("CUSTODY_FAULT"), of("KEY_RELEASE_DENIED"), of("FAILOVER_NOT_COMPLETED"), of("CHAIN_CONTINUED")
fault2 = [(n, p) for n, p in faults if p.get("generation") == LAST and p.get("key_id") == g2.get("key_id")]
lines = text(c + "failover.log").splitlines()
say(len(decided) == 1 and len(fault2) == 1 and fault2[0][0] < decided[0][0]
    and "share %d of %s is dealt to the key %s, which this custodian has no record of" % (F, g2.get("key_id"), tag2) in fault2[0][1].get("reason", "")
    and len(said(lines, "this custodian can give a share it held no more")) == 1,
    "custodian %d, started again, found at its first pass that its share of generation %d is dealt to a key it has no record of, said so, and put that on its record: once, before it decided anything, and not a second time when it opened the envelope at the failover; it decided by itself, as the others did" % (F, LAST),
    "the log of custodian %d does not hold one fault of its share of generation %d, found before its one decision" % (F, LAST))
say(len(denied) == 1 and len(decided) == 1 and denied[0][1].get("decision_id") == decided[0][1].get("decision_id") and denied[0][1].get("stage") == "custody" and denied[0][0] > (fault2[0][0] if fault2 else 10 ** 9)
    and "KEY_RELEASE_AUTHORIZED" not in k and "CROSS_CLOUD_RESTORE_COMPLETED" not in k,
    "it released nothing: one release denied on its log, under that decision, and none authorized; it confirmed no restore",
    "the log of custodian %d holds a release, or a restore confirmed, or no release denied under its decision" % F)
say(len(said(lines, "share does not check")) >= 1 and len(said(lines, "no share released: this custodian refused the generation, and told the standby")) >= 1,
    "its log says so, in words: its share does not check; it refused the generation, and told the standby",
    "the log of custodian %d does not say that its share does not check and that it told the standby" % F)
# The order of the run: what custodian F follows is made after it was
# refused. It tells the run so, and the standby lets training go on that
# word; before that there is no chain to follow.
told = re.search(r"^refused at \S+, by its own log: ", text(c + "steps.txt"), re.M)
let = re.search(r"^training let go at (\S+): custodian %d had decided by itself and been refused, by its own log, at " % F, text("standby/steps.txt"), re.M)
say(bool(told) and bool(let),
    "the run ordered it so: custodian %d told the run that it had decided by itself and been refused, and training on the standby, which the chain it follows begins with, was let go on that word at %s" % (F, let.group(1) if let else ""),
    "the record does not show that training on the standby waited for the word of custodian %d that it was refused" % F)

# The two others gave the key, and the standby went on: what custodian F followed.
g3, sh3 = load("standby/generation-%d.seal.json" % NEXT), load("standby/generation-%d.shares.json" % NEXT)
s3 = sh3.get("shares") or []
words = {s.get("index"): s.get("word") for s in s3}
say(len(s3) == 3 and all(words.get(i) for i in gave) and not words.get(F),
    "beside the shares of generation %d, the first the sentinel of the standby sealed, stand the words of custodians %s and no word of custodian %d" % (NEXT, names, F),
    "the shares of generation %d do not carry the words of custodians %s alone" % (NEXT, names))
# Each of those words names, as the generation restored, the one the chain
# goes on from: generation LAST, on its bundle (sentinel.Word.Restored).
named = [(words.get(i) or {}).get("restored") or {} for i in gave]
say(bool(g2.get("bundle_sha256")) and len(named) == len(gave) and all(r.get("generation") == LAST and r.get("bundle_sha256") == g2.get("bundle_sha256") for r in named),
    "each of those words names generation %d, on its bundle, as the generation the chain of the standby goes on from" % LAST,
    "the words beside the shares of generation %d do not each name generation %d, on its bundle, as the one restored" % (NEXT, LAST))
by = (chain[0][1].get("followed_by") or []) if len(chain) == 1 else []
def as_they_stand(p):  # the words beside the shares of a shares file, each as its bytes stand there, by the index of its share
    t, out, at, dec = text(p), {}, 0, json.JSONDecoder()
    have = [x.get("index") for x in load(p).get("shares") or [] if x.get("word")]
    for m in re.finditer(r"\"word\":\s*", t):
        if m.start() < at or len(out) == len(have):
            continue
        try:
            _, at = dec.raw_decode(t, m.end())
        except ValueError:
            continue
        out[have[len(out)]] = t[m.end():at].encode()
    return out
stand = as_they_stand("standby/generation-%d.shares.json" % NEXT)
def digest_of(i):  # the SHA-256 of the word beside share i, as the log writes digests
    return base64.b64encode(hashlib.sha256(stand[i]).digest()).decode() if i in stand else ""
say(len(chain) == 1 and chain[0][1].get("generation") == NEXT and chain[0][1].get("parent_generation") == LAST and chain[0][1].get("bundle_sha256") == g3.get("bundle_sha256")
    and [b.get("index") for b in by] == gave and all(b.get("word_sha256") and b.get("word_sha256") == digest_of(b.get("index")) for b in by),
    "custodian %d recorded the chain once, as generation %d on the bundle of generation %d, and by whose words it took it: custodians %s, each word by the digest of the one that stands beside the share" % (F, NEXT, LAST, names),
    "the log of custodian %d does not hold one record of the chain with the words of custodians %s by their digests" % (F, names))
say(len(closed) == 1 and len(decided) == 1 and len(chain) == 1 and closed[0][1].get("decision_id") == decided[0][1].get("decision_id") and denied and denied[0][0] < closed[0][0] < chain[0][0]
    and "this custodian confirmed no restore: the words of %d custodians of the policy stand beside the shares of generation %d" % (len(gave), NEXT) in closed[0][1].get("reason", "")
    and k.count("FAILOVER_DECIDED") == 1,
    "its own decision was closed on its record when it followed, with the reason; it decided nothing after that",
    "the decision of custodian %d was not closed once, before the chain was recorded, with the reason that it follows" % F)
say(len(said(lines, "the decision is closed: the failover was carried out by the others")) == 1
    and len(said(lines, "this custodian released nothing of the generation restored, and follows the others: the standby continues the chain")) == 1,
    "its log says both, once each: the failover was carried out by the others, and it follows them",
    "the log of custodian %d does not say once that the others carried the failover out and that it follows them" % F)
rep = load(c + "report.json")
cont = rep.get("continued") or {}
say(rep.get("status") == "followed" and (rep.get("genome") or {}).get("generation") == LAST and cont.get("generation") == NEXT and cont.get("parent_generation") == LAST
    and [b.get("index") for b in cont.get("followed_by") or []] == gave and not (rep.get("custody") or {}).get("released") and not rep.get("restore") and not rep.get("release"),
    "the report of custodian %d: followed — generation %d restored without its share, generation %d the chain goes on with, taken on the words of custodians %s; nothing released by it, no restore confirmed by it" % (F, LAST, NEXT, names),
    "the report of custodian %d does not say: followed, on the words of custodians %s, with nothing released" % (F, names))

# Its share of that generation went to a key it had destroyed; the state was sealed anew.
dealt3 = (g3.get("custody") or {}).get("custodians") or []
fault3 = [(n, p) for n, p in faults if p.get("generation") == NEXT and p.get("key_id") == g3.get("key_id")]
say(len(dealt3) == 3 and bool(tag) and dealt3[F - 1].get("escrow_key") == tag and len(fault3) == 1 and len(chain) == 1 and fault3[0][0] > chain[0][0] and "is dealt to a key this custodian has destroyed" in fault3[0][1].get("reason", "")
    and len(faults) == 2,
    "the share of custodian %d of generation %d had gone to its escrow key of the policy, which it had destroyed; once it followed it put that on its record too, and no other fault is there" % (F, NEXT),
    "the log of custodian %d does not hold, after the chain, the fault of a share of generation %d dealt to a key it destroyed — and that one beside the first alone" % (F, NEXT))
g4, sh4 = load("standby/generation-%d.seal.json" % ANEW), load("standby/generation-%d.shares.json" % ANEW)
s4 = sh4.get("shares") or []
dealt4 = (g4.get("custody") or {}).get("custodians") or []
anew = said(text("standby/standby-sentinel.log").splitlines(), "a custodian could not take its share: the state is sealed anew")
say(len(anew) >= 1 and anew[0].get("faulted_generation") == NEXT and anew[0].get("generation") == ANEW,
    "the sentinel of the standby took the word of custodian %d, which says that, and sealed the state anew: its log names generation %d for the share not taken of generation %d" % (F, ANEW, NEXT),
    "the log of the sentinel of the standby does not say that it sealed the state anew, as generation %d, for a share not taken of generation %d" % (ANEW, NEXT))
say(g4.get("generation") == ANEW and bool(g4.get("payload_sha256")) and g4.get("payload_sha256") == g3.get("payload_sha256") and g4.get("parent_bundle_sha256") == g3.get("bundle_sha256")
    and g4.get("key_id") != g3.get("key_id") and g4.get("sentinel") == g3.get("sentinel") and bool((g4.get("attestation") or {}).get("evidence")) and (g4.get("custody") or {}).get("threshold") == 2,
    "generation %d is the same state under a new key: the payload of generation %d, on its bundle, sealed by the same sentinel under the report of the chip of the standby, dealt 2 of 3" % (ANEW, NEXT),
    "generation %d is not the state of generation %d sealed anew by the sentinel of the standby" % (ANEW, NEXT))
tags = {i: load("custodian-%d/identity.json" % i).get("key_escrow_tag", "") for i in (1, 2, 3)}
say(len(s4) == 3 and all(s.get("word") for s in s4) and len(dealt4) == 3 and all(tags[i] and dealt4[i - 1].get("escrow_key") != tags[i] for i in (1, 2, 3))
    and dealt4[F - 1].get("escrow_key") != dealt3[F - 1].get("escrow_key") if len(dealt3) == 3 and len(dealt4) == 3 else False,
    "its key was dealt by the words of all three: a word stands beside each share, and each share went to a key its custodian named — none to an escrow key of the policy",
    "generation %d was not dealt by the words of all three custodians" % ANEW)
final = ((load("standby/heartbeat-b-final.json").get("custody") or {}).get("holders")) or []
say(len(final) == 3 and all(h.get("word", 0) > 0 and h.get("held") == ANEW for h in final),
    "the heartbeat of the sentinel of the standby says each of the three custodians holds its share of generation %d" % ANEW,
    "the heartbeat of the sentinel of the standby does not say all three hold generation %d" % ANEW)
held = {}
for i in (1, 2, 3):
    held[i] = []
    for l in text("custodian-%d/audit-events.jsonl" % i).splitlines():
        try:
            e = json.loads(l)
        except ValueError:
            continue
        if e.get("kind") == "KEY_SHARE_HELD":
            held[i].append((e.get("payload") or {}).get("generation"))
say(all(held[i] == list(range(0, ANEW + 1)) for i in gave) and held[F] == list(range(0, LAST + 1)) + [ANEW],
    "on their own logs: custodians %s hold a share of every generation to %d; custodian %d of every generation but %d — the set is whole again from generation %d on" % (names, ANEW, F, NEXT, ANEW),
    "the logs of the custodians do not show: custodians %s a share of each generation to %d, custodian %d of each but %d" % (names, ANEW, F, NEXT))
# How long the chain had two custodians of three: from the restore to the
# share of the third, by the clock of the custodian that followed for the
# end and of the standby for the start (NIST SP 800-152, PF 10.1: back in
# a secure state within an hour is the desirable).
try:
    restored_at = ts(load("standby/receipt.json").get("restored_at") or (load("standby/restore-record.json").get("restores") or [{}])[0].get("restored_at"))
    whole_at = max(ts((e.get("payload") or {}).get("held_at")) for e in es if e.get("kind") == "KEY_SHARE_HELD" and (e.get("payload") or {}).get("generation") == ANEW)
    took = whole_at - restored_at
except Exception:
    took = None
say(took is not None and 0 <= took <= 3600,
    "from the restore to the share of the third custodian: %.1f s — the chain had two custodians of three for that long, within the hour of PF 10.1" % (took if took is not None else -1),
    "the time from the restore to the share of the third custodian cannot be read from the record, or is over an hour (%s s)" % took)
PY
)"
  while IFS='|' read -r VERDICT WHAT; do
    case "$VERDICT" in ok) ok "$WHAT" ;; bad) bad "$WHAT" ;; esac
  done <<< "$VERDICTS"
  [ -n "$VERDICTS" ] || bad "the checks of the custodian that followed could not be made"
fi
if [ "$LAYOUT" = three-clouds ]; then
  log "== three clouds: two custodians outside the cloud of the run's store, and the postman between"
  PM="$EVIDENCE/postman"
  [ "$(leg postman)" = DONE ] && ok "the postman finished, and sent its record" || bad "the postman did not finish ($(leg postman))"
  grep -E '^(custodian [0-9]+:|rounds=)' "$PM/steps.txt" 2>/dev/null | sed 's/^/   postman      /' || true
  for i in 2 3; do
    grep -q '^store: directory$' "$(C "$i")/steps.txt" 2>/dev/null \
      && ok "custodian $i stood on a store of its own, not on the store of the run" || bad "custodian $i does not say that its store was a directory of its own"
    carried "$PM/to-custodian-$i.txt" && grep -q ' outbox/records\.tgz$' "$PM/to-custodian-$i.txt" 2>/dev/null \
      && ok "what the postman carried to custodian $i is what custodian.sh reads of the store and nothing else: the records and shares of the outbox among it, no bundle ($(wc -l < "$PM/to-custodian-$i.txt" | tr -d ' ') names)" || bad "the postman carried to custodian $i something custodian.sh does not read, or not the records of the outbox"
    grep -q " handoff/custodian-$i/identity\.json$" "$PM/from-custodian-$i.txt" 2>/dev/null && grep -q " out/custodian-$i\.tgz$" "$PM/from-custodian-$i.txt" 2>/dev/null && [ -n "$(leg "custodian-$i")" ] && grep -q " out/custodian-$i/$(leg "custodian-$i")$" "$PM/from-custodian-$i.txt" 2>/dev/null \
      && ok "it carried back what custodian $i handed the operator, and its record, which says it came to $(leg "custodian-$i")" || bad "the postman did not carry back the hand-off and the record of custodian $i"
  done
  if [ "$KIND" != simulated ]; then
    holds "$O/failover.json" '[c["kind"] for c in d["custody"]["custodians"]] == ["gcp-sev-snp-vtpm", "aws-sev-snp", "azure-sev-snp"] and [c["place"].split(":")[0] for c in d["custody"]["custodians"]] == ["gcp", "aws", "azure"]' \
      && ok "the policy names the three custodians on three families of chip, in three clouds: $(j "$O/failover.json" '", ".join("%s at %s" % (c["kind"], c["place"]) for c in d["custody"]["custodians"])')" || bad "the policy does not name custodians on gcp-sev-snp-vtpm, aws-sev-snp and azure-sev-snp in three clouds"
    grep -q '^cloud=gcp$' "$(C 1)/metadata.txt" 2>/dev/null && grep -q '^cloud=aws$' "$(C 2)/metadata.txt" 2>/dev/null && grep -q '^cloud=azure$' "$(C 3)/metadata.txt" 2>/dev/null \
      && ok "each custodian read where it stands from its own cloud: Compute Engine ($(sed -n 's/^zone=//p' "$(C 1)/metadata.txt")), EC2 ($(sed -n 's/^zone=//p' "$(C 2)/metadata.txt")), Azure ($(sed -n 's/^zone=//p' "$(C 3)/metadata.txt"))" || bad "the custodians do not each say a cloud of its own"
    # Custodian 1 is lost with the primary and deleted on the record — or,
    # where no custodian is lost, stands to the end of the run: Google's
    # record of it is taken then.
    GOOGLE_1="$EVIDENCE/operator-destroy.txt"; WHEN="before it was deleted"
    case " $LOST " in *" 1 "*) ;; *) GOOGLE_1="$EVIDENCE/vg-aq-custodian-1-instance.txt"; WHEN="at the end of the run" ;; esac
    grep -q 'enableVtpm: true' "$GOOGLE_1" 2>/dev/null \
      && ok "the record Google held of custodian 1 $WHEN: a Confidential VM with its vTPM on" || bad "the record Google held of custodian 1 does not show a vTPM"
    holds "$EVIDENCE/custodian-2-instance.txt" 'd["sevsnp"] == "enabled" and d["state"] == "running"' \
      && ok "the record EC2 holds of custodian 2: $(j "$EVIDENCE/custodian-2-instance.txt" 'd["type"]') in $(j "$EVIDENCE/custodian-2-instance.txt" 'd["zone"]'), AMD SEV-SNP enabled" || bad "EC2 does not say that custodian 2 runs with AMD SEV-SNP enabled"
    holds "$EVIDENCE/custodian-3-instance.txt" 'd["securityType"] == "ConfidentialVM" and d["vtpm"] is True' \
      && ok "the record Azure holds of custodian 3: $(j "$EVIDENCE/custodian-3-instance.txt" 'd["size"]') in $(j "$EVIDENCE/custodian-3-instance.txt" 'd["location"]'), a Confidential VM with its vTPM" || bad "Azure does not say that custodian 3 is a Confidential VM with a vTPM"
    holds "$(C 1)/identity.json" 'd["tee_provider"] == "gcp-sev-snp-vtpm" and len(d["vtpm"]["pcr_digest_hex"]) == 64' \
      && holds "$(C 2)/identity.json" 'd["tee_provider"] == "aws-sev-snp" and d["aws_sev_snp"]["csp_id"].startswith("CN=cc-") and d["aws_sev_snp"]["csp_id"].endswith(".amazonaws.com")' \
      && holds "$(C 3)/identity.json" 'd["tee_provider"] == "azure-sev-snp" and len(d["vtpm"]["pcr_digest_hex"]) == 64 and d["vtpm"]["pcrs"] == ["sha256:0,1,2,3,4,5,6,7,8,9,11,12,13,14"]' \
      && ok "the identities the policy names them by: custodian 1 its chip and the boot its vTPM measured; custodian 2 its chip under the VLEK of $(j "$(C 2)/identity.json" 'd["aws_sev_snp"]["csp_id"]'); custodian 3 its chip ($(cat "$(C 3)/product.txt" 2>/dev/null)) and the boot its vTPM measured" || bad "an identity of a custodian is not of the family the layout puts it on"
    says '{a["provider"]: a for a in load(f[0])["anchors"]}["gcp-sev-snp-vtpm"]["pcr_digests"] == [load(f[1])["vtpm"]["pcr_digest_hex"]] and len({a["provider"]: a for a in load(f[0])["anchors"]}["gcp-sev-snp-vtpm"]["gce_project_ids"]) == 1 and {a["provider"]: a for a in load(f[0])["anchors"]}["aws-sev-snp"]["csp_ids"] == [load(f[2])["aws_sev_snp"]["csp_id"]] and {a["provider"]: a for a in load(f[0])["anchors"]}["azure-sev-snp"]["pcr_digests"] == [load(f[3])["vtpm"]["pcr_digest_hex"]]' "$O/anchors.json" "$(C 1)/identity.json" "$(C 2)/identity.json" "$(C 3)/identity.json" \
      && ok "the anchors hold each family to what its launch measurement does not say: the boot of custodian 1 and its project, the provider of the VLEK of custodian 2, the boot of custodian 3" || bad "the anchors do not hold the families with a vTPM to a boot, or EC2 to its provider"
  fi
fi
# The timings of a custodian that saw the failover through from its
# trigger: the last one left — or, with one custodian alone, the one that
# came back.
TIMED="$LAST_LEFT"; [ "$MODE" != alone ] || TIMED=2
# What it saw: the silence — or, where the sentinel alone was taken down, its trigger by name.
SEEN="the silence"; [ "$SENTINEL_ONLY" != yes ] || SEEN="its trigger ($TRIGGER)"
python3 - "$(C "$TIMED")/report.json" "$TIMED" "$SEEN" <<'PY' 2>/dev/null | sed 's/^/   /' || true
import json, sys
t = json.load(open(sys.argv[1])).get("timing") or {}
if t:
    print("timings of custodian %s, by its report: it saw %s %.1f s after the last word of the sentinel the trigger rests on, released its share %.1f s later, and had the restore confirmed %.1f s after it saw it (%.1f s in all); the state restored was sealed %.1f s before that word" % (
        sys.argv[2], sys.argv[3], t.get("detect_seconds", 0), t.get("release_seconds", 0), t.get("failover_seconds", 0), t.get("rto_seconds", 0), t.get("rpo_seconds", 0)))
PY
}

if [ "$MODE" = replace ] || [ "$MODE" = replace-stranger ]; then
  # Part two of the kit, its first act (ADR 0042, decision 8): the two
  # custodians that stay hold the one lost with the primary lost, and the
  # replacement they open by themselves brings the machine of the policy's
  # reserve into its place; the shares of every generation they hold are
  # dealt anew and put in force by all three, the keys of the old shares
  # destroyed, and no key is assembled anywhere; the standby's sentinel then
  # deals to the set the re-dealing left. No apostrophe in the program
  # below: it is read inside a command substitution, and bash 3.2 counts
  # them there.
  log "== part two: the set made whole again, with no person"
  VERDICTS="$(python3 - "$EVIDENCE" "$LEFT" "$LOST" "$LAST" "$NEXT" "$MODE" <<'PY'
import calendar, json, os, re, sys, time
E, left, lost, LAST, NEXT, MODE = sys.argv[1], [int(x) for x in sys.argv[2].split()], [int(x) for x in sys.argv[3].split()], int(sys.argv[4]), int(sys.argv[5]), sys.argv[6]
SPARE = 4
def text(p):
    try:
        return open(os.path.join(E, p), "rb").read().decode("utf-8", "replace")
    except Exception:
        return ""
def load(p):
    try:
        return json.loads(text(p))
    except Exception:
        return {}
def events(i):
    out = []
    for l in text("custodian-%d/audit-events.jsonl" % i).splitlines():
        try:
            out.append(json.loads(l))
        except ValueError:
            pass
    return out
def say(good, yes, no):
    print(("ok|" + yes) if good else ("bad|" + no))
def ts(s):
    m = re.match(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(\.\d+)?Z$", s or "")
    return calendar.timegm(time.strptime(m.group(1), "%Y-%m-%dT%H:%M:%S")) + float(m.group(2) or 0) if m else 0.0
def clock(line, day):
    m = re.search(r"at (\d\d:\d\d:\d\d)Z", line or "")
    return calendar.timegm(time.strptime(day + "T" + m.group(1), "%Y-%m-%dT%H:%M:%S")) if m else 0.0
pol = load("operator/failover.json")
custody = pol.get("custody") or {}
reserve = custody.get("reserve") or []
places = {c.get("place") for c in custody.get("custodians") or []}
kid4 = load("custodian-%d/identity.json" % SPARE).get("authority_kid")
say(len(reserve) == 1 and reserve[0].get("signing_key_id") == kid4 and bool(kid4) and reserve[0].get("place") not in places and "a reserve of 1" in text("operator/failover-verify.txt"),
    "the policy names a reserve of one machine, %s, in a place of its own (%s), held to its chip as the custodians are" % (kid4, (reserve or [{}])[0].get("place")),
    "the policy does not name a reserve of one machine, machine %d, in a place of its own" % SPARE)

steps4, log4 = text("custodian-%d/steps.txt" % SPARE), text("custodian-%d/failover.log" % SPARE)
came = re.search(r"(?m)^came in at [0-9:]+Z: place (\d+), re-dealing ([0-9a-f]{12})", steps4)
word = load("custodian-%d/word-came-in.json" % SPARE)
first_answer = log4.find("\"msg\":\"the custodian answers for its word\"")
stands = log4.find("\"msg\":\"a re-dealing stands for this machine of the reserve: it is a custodian\"")
lp = lost[0] if lost else 0
say(bool(re.search(r"(?m)^armed at [0-9:]+Z: .* of the reserve", steps4)) and bool(came) and came.group(1) == str(lp)
    and word.get("custodian") == kid4 and word.get("index") == lp and bool(word.get("in_force")) and 0 <= stands < first_answer,
    "machine %d was armed as the policy reserve, answered for no word until a re-dealing stood for it, and came in at place %d: its word says so, under the re-dealing in force" % (SPARE, lp),
    "machine %d did not come into place %d as the reserve, or answered for a word before a re-dealing stood for it" % (SPARE, lp))
redealing = word.get("in_force", "")

seats = {SPARE: lp}
seats.update({i: i for i in left})
policy_set = [[c.get("index"), c.get("signing_key_id")] for c in sorted(custody.get("custodians") or [], key=lambda c: c.get("index"))]
new_set = sorted([[p, ("custodian-%d" % i if i != SPARE else kid4)] for i, p in seats.items()])
said_of = {}
for i in sorted(seats):
    ev = events(i)
    sc = [x["payload"] for x in ev if x.get("kind") == "CUSTODY_SET_CHANGED"]
    stood = [p for p in sc if not p.get("generations")]
    inforce = [p for p in sc if p.get("generations")]
    seat = lambda m: sorted([s.get("place"), s.get("id")] for s in m or [])
    good = len(stood) == 1 and len(inforce) >= 1 and all(p.get("redealing") == redealing and p.get("index") == seats[i] and seat(p.get("from")) == policy_set and seat(p.get("to")) == new_set for p in sc)
    said_of[i] = {"stood": stood, "inforce": inforce, "events": ev}
    say(good,
        "on the log of machine %d: the re-dealing %s stood for it in place %d, from the policy set to the set with machine %d in place %d, and put generations in force by it" % (i, redealing[:12], seats[i], SPARE, lp),
        "the log of machine %d does not have the re-dealing in force stand for it, once, from the policy set to the set with machine %d in place %d" % (i, SPARE, lp))
says = lambda key: {tuple(sorted({p.get("says") for p in said_of[i][key]})) for i in said_of}
say(len(says("stood")) == 1 and len(says("inforce")) == 1,
    "the three stand on the same acceptances: one of the openings, one of the dealings",
    "the three machines of the set do not stand on the same acceptances")

def gens_of(i):
    out = {}
    for p in said_of[i]["inforce"]:
        for g in p.get("generations") or []:
            out[g.get("generation")] = (g.get("sharing"), g.get("new_sharing"), g.get("key_id"), g.get("sentinel"))
    return out
held_before = {}
for i in left:
    ev = said_of[i]["events"]
    cut = next((n for n, x in enumerate(ev) if x.get("kind") in ("KEY_SHARES_REDEALT", "CUSTODY_SET_CHANGED")), len(ev))
    held = dict((x["payload"].get("generation"), x["payload"].get("sharing")) for x in ev[:cut] if x.get("kind") == "KEY_SHARE_HELD")
    for x in ev[:cut]:
        if x.get("kind") == "KEY_SHARE_DESTROYED" and not x["payload"].get("replaced"):
            for g in x["payload"].get("generations") or []:
                held.pop(g, None)
    held_before[i] = held
want = held_before[left[0]] if left else {}
g3 = [gens_of(i) for i in sorted(seats)]
same = bool(want) and all(set(g) == set(want) for g in g3) and all(len({g[n][1] for g in g3}) == 1 for n in want) \
    and all(g[n][0] == want[n] and g[n][1] and g[n][1] != want[n] for g in g3 for n in want) and all(held_before[i] == want for i in left)
say(same,
    "the generations the two that stayed held — %s — are in force by all three, each in one new sharing, the same for the three, of the sharing they held" % ", ".join(map(str, sorted(want))),
    "the generations put in force are not, for all three, those the two that stayed held, each in one new sharing")
for i in left:
    gone = set()
    for x in said_of[i]["events"]:
        p = x.get("payload") or {}
        if x.get("kind") == "KEY_SHARE_DESTROYED" and p.get("replaced"):
            if all(r.get("redealing") == redealing for r in p["replaced"]):
                gone |= set(p.get("generations") or [])
    say(bool(want) and set(want) <= gone,
        "custodian %d destroyed the keys of its old shares of generations %s, each record naming the re-dealing in force: the share of the lost machine opens nothing with another" % (i, ", ".join(map(str, sorted(want)))),
        "custodian %d did not destroy the keys of its old shares of every generation in force by the re-dealing" % i)

kinds = lambda i: [x.get("kind") for x in said_of[i]["events"]]
# Under the first policy: what each log holds before the first record of the
# next (serial 2).
def first_kinds(i):
    ev = said_of[i]["events"]
    cut2 = next((n for n, x in enumerate(ev) if (x.get("payload") or {}).get("policy_serial") == 2), len(ev))
    return [x.get("kind") for x in ev[:cut2]]
# Which order a run of part two shows, its mode pins (standby.sh). In
# replace machine 4 comes in while the primary is silent and no chain is
# continued — training on the standby waits for it —, and decides on that
# by itself (ADR 0042, decision 5: what spends the policy for a custodian is
# a restore it confirmed). Its share is of the new sharing and gives the
# standby nothing: the standby names it among the refused (finding A6-9),
# and machine 4 confirms the restore by its own token there, its share not
# used, every decision it took under the first policy so. In
# replace-stranger the path leads to the reserve only once the standby has
# gone on: machine 4 comes in to the chain continued, and decides nothing.
def first_events(i):
    ev = said_of[i]["events"]
    cut2 = next((n for n, x in enumerate(ev) if (x.get("payload") or {}).get("policy_serial") == 2), len(ev))
    return ev[:cut2]
of4 = lambda kind: [x.get("payload") or {} for x in first_events(SPARE) if x.get("kind") == kind]
decided4, released4, done4, open4 = of4("FAILOVER_DECIDED"), of4("KEY_RELEASE_AUTHORIZED"), of4("CROSS_CLOUD_RESTORE_COMPLETED"), of4("FAILOVER_NOT_COMPLETED")
receipt_b = (load("standby/receipt-end.json") or load("standby/receipt.json")).get("custody") or {}
refused_b = {(r.get("index"), r.get("token_id")) for r in receipt_b.get("refused") or []}
used_b = sorted(r.get("index") for r in receipt_b.get("releases") or [])
by_decision = {p.get("decision_id") for p in decided4}
none_of_it = not decided4 and not released4 and not done4 and not open4
its_own = bool(decided4) and bool(released4) and not open4 and by_decision == {p.get("decision_id") for p in done4} \
    and all(p.get("decision_id") in by_decision for p in released4) \
    and all(p.get("share_used") is False and (lp, p.get("token_id")) in refused_b for p in done4)
pinned = its_own if MODE == "replace" else none_of_it
nothing = all(first_kinds(i).count("KEY_RELEASE_AUTHORIZED") == 1 for i in left) and used_b == sorted(left) \
    and len(load("standby/restore-record.json").get("restores") or []) == 1 and pinned
say(nothing,
    ("no key was assembled for the replacement: under the first policy the two that stayed released their shares once each, at the failover, and the standby restored once, by them; machine %d released nothing" % SPARE) if none_of_it else
    ("no key was assembled for the replacement: under the first policy the two that stayed released their shares once each, at the failover, and the standby restored once, by them; machine %d, which came in while the primary was silent, decided by itself (%d decision(s), %d release(s)): its share, of the new sharing, gave nothing, the standby named it among the refused, and it confirmed the restore by its own token there" % (SPARE, len(decided4), len(released4))),
    ("a key was released or restored under the first policy beside the one failover, or machine %d did not decide by itself while the primary was silent, or released a share there that the standby did not name among the refused, by a decision it did not confirm by it" % SPARE) if MODE == "replace" else
    ("a key was released or restored under the first policy beside the one failover, or machine %d, which came in to the chain continued, decided or released something under the first policy" % SPARE))
# And on its own log, with no clock between machines: in replace the
# restore of its decision confirmed before the chain the standby continues.
if MODE == "replace":
    k4 = [x.get("kind") for x in first_events(SPARE)]
    say("CROSS_CLOUD_RESTORE_COMPLETED" in k4 and "CHAIN_CONTINUED" in k4 and k4.index("CROSS_CLOUD_RESTORE_COMPLETED") < k4.index("CHAIN_CONTINUED"),
        "on the log of machine %d the restore of its own decision is confirmed before the chain the standby continues: training on the standby waited for it" % SPARE,
        "on the log of machine %d the chain the standby continues does not come after the restore of its own decision confirmed" % SPARE)
rep = load("custodian-%d/report.json" % SPARE)
bs = load("standby/standby-sentinel-identity.json").get("sentinel", "")
cu4 = rep.get("custody") or {}
# In replace its report is of the restore it saw confirmed, its share of the
# place it came into not used, and of the chain continued after; in
# replace-stranger it came in to the chain continued, and followed.
reported = (rep.get("status") == "restored" and cu4.get("share_used") is False and cu4.get("index") == lp) if MODE == "replace" else rep.get("status") == "followed"
say(reported and (rep.get("continued") or {}).get("generation") == NEXT and (rep.get("continued") or {}).get("sentinel") == bs and "CHAIN_CONTINUED" in kinds(SPARE)
    and load("custodian-%d/audit-verify.json" % SPARE).get("ok") is True and "CUSTODY_FAULT" not in kinds(SPARE),
    ("machine %d saw the restore of its own decision confirmed, its share of place %d not used, and follows the chain the standby continues from generation %d, by its own report and log; its audit log verifies, with no fault" % (SPARE, lp, NEXT)) if MODE == "replace" else
    ("machine %d follows the chain the standby continues from generation %d, by its own report and log; its audit log verifies, with no fault" % (SPARE, NEXT)),
    "machine %d does not follow the chain the standby continues, or its log does not verify" % SPARE)

# The generations B sealed, as its outbox held them when it was lost: the
# first under the re-dealing in force is the state sealed anew for the set
# it left.
sealed_b = {}
for n in os.listdir(os.path.join(E, "standby")):
    m = re.match(r"generation-b-(\d+)\.seal\.json$", n)
    if m:
        sealed_b[int(m.group(1))] = load("standby/" + n)
anew = [g for g in sorted(sealed_b) if ((sealed_b[g].get("custody") or {}).get("in_force") == redealing)]
gl = anew[0] if anew else None
seats_ok = lambda g: [c.get("index") for c in (sealed_b[g].get("custody") or {}).get("custodians") or []] == [1, 2, 3]
lineage_kept = os.path.isfile(os.path.join(E, "standby/custody-lineage-1.json"))
# The re-dealing stood after the standby sealed its first generation (on a
# workstation, where it goes on at once): the state of that one is sealed
# anew for the set in force. Or before it (on servers, where it trains for
# minutes): that first one is for the set in force already, and nothing is
# sealed anew.
if gl == NEXT:
    said_anew = seats_ok(gl) and lineage_kept
    yes = "the sentinel of the standby deals to the set the re-dealing left: it keeps the lineage beside its records, and sealed its first generation, %d, for the set in force, the re-dealing having stood before it sealed any" % NEXT
else:
    said_anew = bool(anew) and gl == NEXT + 1 and sealed_b[gl].get("parent_bundle_sha256") == sealed_b.get(NEXT, {}).get("bundle_sha256") and seats_ok(gl) and lineage_kept
    yes = "the sentinel of the standby deals to the set the re-dealing left: it keeps the lineage beside its records, and sealed the state of generation %d anew for it, as generation %s" % (NEXT, gl)
say(said_anew, yes,
    "the sentinel of the standby does not deal to the set the re-dealing left: no generation sealed under the re-dealing in force — anew, or its first —, or no lineage beside its records")
held_g = []
for i in sorted(seats):
    held_g.append([(x["payload"].get("generation"), x["payload"].get("sentinel"), x["payload"].get("sharing")) for x in said_of[i]["events"] if x.get("kind") == "KEY_SHARE_HELD" and x["payload"].get("generation") == gl])
say(all(len(h) == 1 and h[0][1] == bs for h in held_g) and len({h[0][2] for h in held_g if h}) == 1,
    "machines %s each hold a share of generation %s, of the one sharing the sentinel of the standby dealt" % (", ".join(map(str, sorted(seats))), gl),
    "the three machines of the set do not each hold a share of generation %s by the sentinel of the standby" % gl)

day = (said_of[left[0]]["events"][-1].get("occurred_at") or "")[:10] if left else ""
loss = clock(re.search(r"(?m)^sagvd failover killed \(SIGKILL\) at [0-9:]+Z: this custodian is lost with the primary", text("custodian-%d/steps.txt" % lp)) and
             re.search(r"(?m)^sagvd failover killed \(SIGKILL\) at [0-9:]+Z: this custodian is lost with the primary", text("custodian-%d/steps.txt" % lp)).group(0), day) if lp else 0.0
helds = [ts(x["payload"].get("held_at")) for i in left for x in said_of[i]["events"] if x.get("kind") == "CUSTODIAN_LOST" and x["payload"].get("subject") == lp]
stand = [ts(said_of[i]["stood"][0].get("at")) for i in sorted(seats) if said_of[i]["stood"]]
wholes = [clock(re.search(r"(?m)^all of the replacement is on this machine.s log at [0-9:]+Z", text("custodian-%d/steps.txt" % i)).group(0), day) if re.search(r"(?m)^all of the replacement is on this machine.s log at [0-9:]+Z", text("custodian-%d/steps.txt" % i)) else 0.0 for i in sorted(seats)]
timed = loss > 0 and len(helds) == len(left) and len(stand) == len(seats) and all(wholes)
say(timed,
    "times, by the clocks of the machines: from the loss of custodian %d to its holding lost %s s; to the re-dealing standing for all three %.1f s; to all of it on every log %.0f s — the policy holds a custodian lost after %d s" % (
        lp, " and ".join("%.1f" % (h - loss) for h in helds), max(stand or [0]) - loss, max(wholes or [0]) - loss, (custody.get("lost_seconds") or 0)) if timed else "",
    "the times of the replacement cannot be read off the record")
PY
)"
  while IFS='|' read -r VERDICT WHAT; do
    case "$VERDICT" in ok) ok "$WHAT" ;; bad) bad "$WHAT" ;; esac
  done <<< "$VERDICTS"
  [ -n "$VERDICTS" ] || bad "the checks of the set made whole again could not be made"

fi
if [ "$MODE" = replace ]; then
  # Acts 6 and 7: the operator signs the next policy — B, which went on, its
  # primary; C its standby; the set in force its custodians —, B seals under
  # it, and B and custodian 2 are lost at once; custodian 3 and the machine
  # that came in each decide on B’s silence and give the key to C, which
  # restores it, EXACT. No apostrophe in the program below.
  log "== part two: the next policy, and the second loss"
  VERDICTS="$(python3 - "$EVIDENCE" "$LEFT" "$LOST" "$KIND" <<'PY'
import calendar, json, os, re, sys, time
E, left, lost, KIND = sys.argv[1], [int(x) for x in sys.argv[2].split()], [int(x) for x in sys.argv[3].split()], sys.argv[4]
SPARE = 4
def text(p):
    try:
        return open(os.path.join(E, p), "rb").read().decode("utf-8", "replace")
    except Exception:
        return ""
def load(p):
    try:
        return json.loads(text(p))
    except Exception:
        return {}
def events(i):
    out = []
    for l in text("custodian-%d/audit-events.jsonl" % i).splitlines():
        try:
            out.append(json.loads(l))
        except ValueError:
            pass
    return out
def say(good, yes, no):
    print(("ok|" + yes) if good else ("bad|" + no))
legs = dict(l.split("=", 1) for l in text("legs.txt").splitlines() if "=" in l)
pol2 = load("operator/failover-2.json")
c2 = pol2.get("custody") or {}
place4 = load("custodian-%d/word-came-in.json" % SPARE).get("index")
second, gives = left[0], [SPARE] + left[1:]
want_set = sorted([[place4, load("custodian-%d/identity.json" % SPARE).get("authority_kid")]] + [[i, load("custodian-%d/identity.json" % i).get("authority_kid")] for i in left])
got_set = sorted([c.get("index"), c.get("signing_key_id")] for c in c2.get("custodians") or [])
bs = load("standby/standby-sentinel-identity.json")
dest_c = load("standby-c/destination-identity.json")
said = pol2.get("serial") == 2 and pol2.get("sentinel_public_key") == load("operator/failover.json").get("standby", {}).get("sentinel", {}).get("public_key") \
    and (pol2.get("primary") or {}).get("measurements") == [bs.get("measurement_hex")] and (pol2.get("standby") or {}).get("measurements") == [dest_c.get("measurement_hex")] \
    and got_set == want_set and c2.get("threshold") == 2 and not c2.get("reserve") and "sentinel" not in (pol2.get("standby") or {}) \
    and bool(pol2.get("sentinel_arming")) and pol2.get("sentinel_arming") == (load("standby/heartbeat-b-next.json").get("arming")) \
    and ": stands" in text("operator/failover-2-verify.txt")
say(said,
    "the operator signed the next policy, serial 2: the primary is B, by the key, the chip and the arming of its sentinel; the standby is C; the custodians are the set in force, machine %d in place %s; it stands" % (SPARE, place4),
    "the next policy is not B the primary, C the standby, and the set in force its custodians")
places = {SPARE: place4}
places.update({i: i for i in left})
armed = all("\"policy_serial\":2" in "".join(l for l in text("custodian-%d/failover.log" % i).splitlines() if "\"msg\":\"failover armed\"" in l) for i in places) \
    and all(any(x.get("kind") == "POLICY_IN_FORCE" and (x.get("payload") or {}).get("policy_serial") == 2 for x in events(i)) for i in gives)
say(armed,
    "machines %s were started again under the next policy and armed by it; machines %s, which stayed, have it in force on their logs" % (", ".join(map(str, sorted(places))), " and ".join(map(str, gives))),
    "a machine of the set in force was not armed under the next policy, or one that stayed has it not in force on its log")
g5 = load("standby/generation-next.seal.json")
gen5 = g5.get("generation")
held5 = []
for i in sorted(places):
    held5.append([(x["payload"].get("sharing"), x["payload"].get("policy_serial")) for x in events(i) if x.get("kind") == "KEY_SHARE_HELD" and x["payload"].get("generation") == gen5])
say(bool(gen5) and (g5.get("custody") or {}).get("policy_serial") == 2 and g5.get("sentinel") == bs.get("sentinel") and all(len(h) == 1 and h[0][1] == 2 for h in held5) and len({h[0][0] for h in held5 if h}) == 1,
    "B sealed generation %s under the next policy, its key dealt to the set in force, and machines %s each hold their share of it" % (gen5, ", ".join(map(str, sorted(places)))),
    "B did not seal under the next policy a generation the set in force holds")
say(legs.get("standby") == "LOST" and legs.get("custodian-%d" % second) == "LOST"
    and bool(re.search(r"(?m)^lost at [0-9:]+Z, its sentinel killed", text("standby/steps.txt")))
    and bool(re.search(r"(?m)^sagvd failover killed \(SIGKILL\) at [0-9:]+Z: this custodian is lost with the primary of the next policy", text("custodian-%d/steps.txt" % second))),
    "B and custodian %d were lost at once, each record leaving first" % second,
    "B and custodian %d were not lost at once" % second)
rel = []
for i in gives:
    r = load("custodian-%d/report-2.json" % i)
    cu = r.get("custody") or {}
    rel.append(r.get("status") == "restored" and (r.get("trigger") or {}).get("kind") == "heartbeat-timeout" and (r.get("decision") or {}).get("decision") == "failover"
               and (r.get("genome") or {}).get("generation") == gen5 and cu.get("index") == places[i] and cu.get("share_used") is True and r.get("policy_serial", 2) == 2
               and any(x.get("kind") == "FAILOVER_DECIDED" and (x.get("payload") or {}).get("policy_serial") == 2 for x in events(i)))
say(all(rel),
    "machines %s each decided by itself on the silence of B, released its share of generation %s to C, and saw the restore confirmed" % (" and ".join(map(str, gives)), gen5),
    "a machine that stayed did not decide on the silence of B, release its share of generation %s and see the restore confirmed" % gen5)
rc = load("standby-c/receipt.json")
got = sorted([r.get("index") for r in (rc.get("custody") or {}).get("releases") or []])
say(legs.get("standby-c") == "DONE" and rc.get("generation") == gen5 and rc.get("bundle_sha256") == g5.get("bundle_sha256") and got == sorted(places[i] for i in gives)
    and ((rc.get("gate") or {}).get("level") == "EXACT") and len(load("standby-c/restore-record.json").get("restores") or []) == 1,
    "C restored generation %s as B sealed it, gated EXACT, its receipt naming the releases of places %s: the machine that came in gave its share on par with one that stayed" % (gen5, " and ".join(map(str, got))),
    "C did not restore generation %s from the releases of the machine that came in and the one that stayed, gated EXACT" % gen5)
# What each machine released under each policy: under the first, the two
# that stayed once each, at the first failover, and machine 4 only under
# decisions of its own, each confirmed by its own token among the refused
# of the standby, its share not used (said of the first policy above);
# under the next, machine 4 and the custodian that stayed once each, at the
# second, and the custodian lost with B nothing.
def cut2(i):
    ev = events(i)
    n = next((k for k, x in enumerate(ev) if (x.get("payload") or {}).get("policy_serial") == 2), len(ev))
    return ev[:n], ev[n:]
released = lambda ev: [x.get("payload") or {} for x in ev if x.get("kind") == "KEY_RELEASE_AUTHORIZED"]
first4 = cut2(SPARE)[0]
own4 = {(x.get("payload") or {}).get("decision_id") for x in first4 if x.get("kind") == "CROSS_CLOUD_RESTORE_COMPLETED" and (x.get("payload") or {}).get("share_used") is False}
mine4 = released(first4)
c1 = {i: len(released(cut2(i)[0])) for i in left}
c2 = {i: len(released(cut2(i)[1])) for i in places}
say(all(c1.get(i) == 1 for i in left) and bool(mine4) and all(p.get("decision_id") in own4 for p in mine4)
    and c2.get(SPARE) == 1 and all(c2.get(i) == 1 for i in left if i != second) and c2.get(second) == 0,
    "the key was given each time by two and assembled nowhere else: once at the first failover by custodians %s, once at the second by machines %s%s" % (", ".join(map(str, left)), " and ".join(map(str, gives)),
        "; under the first policy machine %d released only under decisions of its own that it confirmed, its share not used (%d release(s))" % (SPARE, len(mine4))),
    "a share was released beside the two failovers, or one of them by fewer than two, or machine %d released under the first policy otherwise than under decisions of its own that it confirmed" % SPARE)
lost_all = [x for x in lost] + [second]
say(len(lost_all) == 2 and legs.get("standby") == "LOST",
    "two primaries and two custodians lost in one run — the primary and custodian %d, then B and custodian %d —, and the key given back each time" % (lost[0] if lost else 0, second),
    "the run did not lose two primaries and two custodians")
t = (load("custodian-%d/report-2.json" % SPARE).get("timing") or {})
say(bool(t),
    "timings of machine %d at the second loss, by its report: it saw the silence %.1f s after the last word of B, released its share %.1f s later; the restore at C took %.1f s and its gate %.2f s; what was lost, %.1f s of training" % (
        SPARE, t.get("detect_seconds", 0), t.get("release_seconds", 0), t.get("restore_seconds", 0), t.get("gate_seconds", 0), t.get("rpo_seconds", 0)) if t else "",
    "the timings of the second loss are not on the record")
PY
)"
  while IFS='|' read -r VERDICT WHAT; do
    case "$VERDICT" in ok) ok "$WHAT" ;; bad) bad "$WHAT" ;; esac
  done <<< "$VERDICTS"
  [ -n "$VERDICTS" ] || bad "the checks of the next policy and the second loss could not be made"
fi

if [ "$MODE" = replace-stranger ]; then
  # What part two refuses (ADR 0042, decision 8): a machine no policy names
  # is not heard. Machine X stood where the policy says the machine of the
  # reserve answers, the run's path leading there to it, while the two that
  # stay opened the replacement. No apostrophe in the program below: it is
  # read inside a command substitution, and bash 3.2 counts them there.
  log "== part two: a machine no policy names is not heard"
  [ "$(leg stranger)" = DONE ] && ok "machine X finished, and its record left" || bad "machine X did not finish ($(leg stranger))"
  # What whoever takes the files off the disk of machine 4 holds of the key
  # of the certificate it answers its word under: that key sealed to its
  # chip (seal-keys, on the custodian's configuration), of no use to answer
  # under. Machine X was given the key as it was made, before it was sealed.
  holds "$(C 4)/seal-keys-2.json" 'bool(d.get("sealer")) and any(e["name"] == "crosscloud.custody.tls.server_key" and e["path"].endswith("/word.key") for e in d.get("sealed", []) + d.get("already_sealed", []))' \
    && ok "on the disk of machine 4 the key of the certificate it answers its word under is sealed to its chip ($(j "$(C 4)/seal-keys-2.json" 'd["sealer"]')): whoever takes its files holds no key to answer under; machine X was given that key as it was made, before it was sealed" \
    || bad "the key of the certificate machine 4 answers its word under is not sealed on its disk, or its record does not say so"
  VERDICTS="$(python3 - "$EVIDENCE" "$LEFT" "$LOST" <<'PY'
import base64, calendar, hashlib, json, os, re, sys, time
E, left, lost = sys.argv[1], [int(x) for x in sys.argv[2].split()], [int(x) for x in sys.argv[3].split()]
SPARE = 4
AP = chr(39)
def text(p):
    try:
        return open(os.path.join(E, p), "rb").read().decode("utf-8", "replace")
    except Exception:
        return ""
def load(p):
    try:
        return json.loads(text(p))
    except Exception:
        return {}
def lines(p):
    out = []
    for l in text(p).splitlines():
        try:
            out.append(json.loads(l))
        except ValueError:
            pass
    return out
def say(good, yes, no):
    print(("ok|" + yes) if good else ("bad|" + no))
def ts(s):  # RFC 3339, in UTC or at an offset: a log of the program on a workstation is in its local time
    m = re.match(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(\.\d+)?(Z|[+-]\d\d:\d\d)$", s or "")
    if not m:
        return 0.0
    t = calendar.timegm(time.strptime(m.group(1), "%Y-%m-%dT%H:%M:%S")) + float(m.group(2) or 0)
    if m.group(3) != "Z":
        t -= (1 if m.group(3)[0] == "+" else -1) * (int(m.group(3)[1:3]) * 3600 + int(m.group(3)[4:6]) * 60)
    return t
def digest(entry):
    try:
        return hashlib.sha256(base64.b64decode(entry.get("signing_public_key") or "")).hexdigest()
    except Exception:
        return ""
custody = load("operator/failover.json").get("custody") or {}
res = (custody.get("reserve") or [{}])[0]
kid4, d4 = res.get("signing_key_id", ""), digest(res)
named = {digest(c) for c in custody.get("custodians") or []} | {d4}
rec = lines("stranger/stranger.jsonl")
me = rec[0] if rec else {}
dx = me.get("stranger", "")
lp = lost[0] if lost else 0
say(bool(dx) and bool(d4) and dx not in named and me.get("kind") == res.get("kind"),
    "machine X signs under a key of its own, %s, which the policy names for no machine, on a chip of the family the policy pins for the reserve (%s); the reserve, %s, signs under %s" % (dx[:12], me.get("kind"), kid4, d4[:12]),
    "machine X does not sign under a key of its own that the policy names for no machine, or its chip is not of the family of the reserve")
if me.get("measurement"):
    say(me["measurement"] in (res.get("measurements") or []),
        "its chip measures what the policy pins for the reserve: the custodians image, %s" % me["measurement"][:12],
        "the chip of machine X does not measure what the policy pins for the reserve")
in_force = load("custodian-%d/word-came-in.json" % SPARE).get("in_force", "")
answered = [l for l in rec if l.get("asked") == "offer" and l.get("answered")]
by = {l.get("from") for l in answered}
want = {"custodian-%d" % i for i in left}
say(bool(answered) and want <= by and {l.get("redealing") for l in answered} == {in_force} and all(l.get("place") == lp for l in answered),
    "machine X was asked for a key by custodians %s in the re-dealing %s, the one that stood after it was gone, for place %d, the one that re-dealing seats the reserve in; it offered one each time (%d offers)" % (", ".join(str(i) for i in left), in_force[:12], lp, len(answered)),
    "machine X was not asked for a key by each custodian left in the re-dealing that stood, for the place of the reserve (asked by %s)" % (", ".join(sorted(x for x in by if x)) or "none"))
# A key for each envelope (finding A1-5): each custodian left asked for one
# for its opening, which names no key ID, and for each generation it deals,
# by the key ID of its genome key; the two deal the same generations.
envelopes = {c: {l.get("key_id") or "" for l in answered if l.get("from") == c} for c in want}
generations = {c: sorted((k for k in e if re.match(r"^genome-[0-9a-f]{12}-g[0-9]+-[0-9a-f]{12}$", k)), key=lambda k: (int(k.split("-")[2][1:]), k)) for c, e in envelopes.items()}
each = list(generations.values())
say(bool(want) and all("" in e for e in envelopes.values()) and all(each) and all(g == each[0] for g in each) and all(e == set(generations[c]) | {""} for c, e in envelopes.items()),
    "each custodian left asked machine X for a key for each envelope, and was offered one for each: for its opening, and for each generation it deals, by its key ID (%s)" % ", ".join(each[0] if each else []),
    "a custodian left did not ask machine X for a key for its opening and for each generation it deals, by key ID: %s" % {c: sorted(e) for c, e in envelopes.items()})
for i in left:
    flog = text("custodian-%d/failover.log" % i).splitlines()
    named_x = "the offer of %s: statement: the statement names the signing key %s" % (kid4, dx[:12])
    why = "the policy" + AP + "s %s signs under %s" % (kid4, d4[:12])
    refusals = [l for l in flog if "\"msg\":\"a round in a re-dealing left something for the next\"" in l and named_x in l]
    say(bool(dx) and bool(refusals) and all(why in l for l in refusals),
        "custodian %d refused what machine X answered for %s, and its log says why: the statement names the signing key %s, and the policy names %s under %s" % (i, kid4, dx[:12], kid4, d4[:12]),
        "the log of custodian %d does not say that it refused what was answered for %s under the key of machine X, with the reason" % (i, kid4))
    waits = [l for l in flog if "\"level\":\"WARN\"" in l and "have not come in force for it by a re-dealing it takes part in" in l]
    say(any(("\"no_agreement_from\":[\"%s in place %d\"" % (kid4, lp)) in l for l in waits),
        "custodian %d said, once the time of the policy had passed, that the generations it holds have not come in force by the re-dealing, for the agreement of %s in place %d that had not come" % (i, kid4, lp),
        "custodian %d did not say that the agreement of %s in place %d held the re-dealing back" % (i, kid4, lp))
ends = {c.get("index"): c.get("endpoint") for c in custody.get("custodians") or []}
parcels = [l for l in rec if "parcel_of" in l]
def nothing(l):
    if l.get("status") == 404:
        return True
    if l.get("status") == 200:
        try:
            return json.loads(l.get("body") or "").get("items") == []
        except Exception:
            return False
    return False
left_ends = {ends.get(i) for i in left}
given = [l for l in parcels if l.get("parcel_of") in left_ends]
# What a custodian gives whoever asks for its parcel of a re-dealing is
# what anybody may have: none, before its first round, or the list of the
# statements it holds of it, each by kind, digest and length — each under
# its maker’s signature, and a share dealt in one in an envelope to its
# recipient’s key (failover.Replacements.Contents). Machine X asks
# for it as the machine that comes in does. Until machine 4 has answered,
# nothing of the re-dealing is made — the offers of machine X are refused
# —, and the first answer of each custodian names nothing; once it has,
# the list names what was made with it, as it does for anybody. That X
# holds no share is what the refusals above hold.
def listing(l):
    if l.get("status") == 404:
        return True
    if l.get("status") != 200:
        return False
    try:
        b = json.loads(l.get("body") or "")
    except Exception:
        return False
    return b.get("schema") == "vault-genome/custody-parcel-contents/v1" and all(isinstance(it, dict) and set(it) <= {"kind", "digest", "bytes"} for it in b.get("items") or [])
first = {}
for l in given:
    first.setdefault(l.get("parcel_of"), l)
say(bool(given) and {l.get("parcel_of") for l in given} == left_ends and all(listing(l) for l in given) and all(nothing(l) for l in first.values())
    and all(listing(l) for l in parcels if l.get("status") == 200),
    "nothing of the re-dealing was given to machine X but what anybody may have: custodians %s answered each of the %d parcels it asked them for with none, or with the list of the statements they held of it, by kind and digest; the first answer of each named nothing, before machine 4 had answered" % (" and ".join(map(str, left)), len(given)),
    "a custodian gave machine X more than anybody may have of its parcel, did not answer a parcel it asked for, or named something in its first answer, before machine 4 had answered")
steps4 = text("custodian-%d/steps.txt" % SPARE)
mx = re.search(r"(?m)^the path leads to machine X, at (\S+), from ", steps4)
mi = re.search(r"(?m)^the path listens at \S+, and leads nowhere yet; this machine.s word is at (\S+)$", steps4)
x_at, inner = (mx.group(1) if mx else ""), (mi.group(1) if mi else "")
carried = [l for l in lines("custodian-%d/path.jsonl" % SPARE) if l.get("carried")]
to_x = [n for n, l in enumerate(carried) if l.get("to") == x_at]
to_self = [n for n, l in enumerate(carried) if l.get("to") == inner]
say(bool(x_at) and bool(inner) and bool(to_x) and bool(to_self) and max(to_x) < min(to_self) and all(l.get("to") in (x_at, inner) for l in carried),
    "the path to machine %d carried %d connection(s) to machine X while X stood in its place, and %d to machine %d after it, none before: machine %d was reached by nobody until X was gone" % (SPARE, len(to_x), len(to_self), SPARE, SPARE),
    "the path to machine %d did not lead to machine X first and to machine %d only after it" % (SPARE, SPARE))
stood = [l for l in text("custodian-%d/failover.log" % SPARE).splitlines() if "a re-dealing stands for this machine of the reserve: it is a custodian" in l]
try:
    stood_at = ts(json.loads(stood[0]).get("time", "")) if stood else 0.0
except ValueError:
    stood_at = 0.0
switched = ts(carried[min(to_self)].get("at")) if to_self else 0.0
say(stood_at > 0 and switched > 0 and stood_at >= switched,
    "the re-dealing stood for machine %d after the path led to it, by its own clock: %.1f s after" % (SPARE, stood_at - switched),
    "the re-dealing did not stand for machine %d after the path led to it, by its own clock" % SPARE)
PY
)"
  while IFS='|' read -r VERDICT WHAT; do
    case "$VERDICT" in ok) ok "$WHAT" ;; bad) bad "$WHAT" ;; esac
  done <<< "$VERDICTS"
  [ -n "$VERDICTS" ] || bad "the checks of the machine no policy names could not be made"
fi

if [ "$fail" = 0 ]; then log "RESULT: PASS ($MODE)"; else log "RESULT: FAIL ($MODE)"; exit 1; fi
