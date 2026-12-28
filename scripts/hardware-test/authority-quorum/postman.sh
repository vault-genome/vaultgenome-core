#!/bin/bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# The authority-quorum kit's POSTMAN: the hand that carries the run's store
# to the custodians that stand in another cloud than its bucket, and what
# they put there back.
#
# In a deployment a custodian's copy of the sentinel's outbox reaches it by
# whatever replication the operator runs. The kit's machines on Compute
# Engine read the run's private bucket. A custodian on EC2 or on Azure does
# not: its store is a directory of its own (lib.sh, VG_STORE), and this
# script, on a plain machine beside the bucket, keeps the two in step:
#
#   to a custodian     what custodian.sh reads of the store, and nothing
#                      else of it: the programs it runs and the AMD chains
#                      (in/); the operator's key, stop list, policy and
#                      anchors, the certificates the custodians answer
#                      under, and the client side of the transport to the
#                      standby (handoff/operator/); the standby's hand-off;
#                      the run's signals (the files of handoff/ itself);
#                      the records and shares of the primary's outbox and
#                      of the standby's (outbox/records.tgz,
#                      standby-outbox/records.tgz). No bundle: a custodian
#                      needs none, and is sent none.
#   from a custodian   what it hands the operator (handoff/custodian-N/),
#                      what it says of its record (progress/custodian-N*),
#                      and its record (out/custodian-N*).
#
# Both ways in the order the things were written (postbox.sh).
#
# It also starts the custodian: it puts the kit's scripts on the machine
# and runs custodian.sh there, as root, with what the machine is in its
# environment. The workstation the kit is run from speaks to those
# machines through their clouds' APIs alone — to create and to delete them
# — and never over ssh: the primary's heartbeat is on this path, and a
# network that drops for half a minute would look, to the custodians, like
# a primary lost.
#
# It reaches a custodian over ssh under the host key the machine was
# created with (run.sh), and takes no other. It holds no key of the
# deployment and verifies nothing. It is part of the run's hand-off, as the
# bucket is: the operator's public key and the policy reach those
# custodians through it. Everything else it carries is signed, or sealed
# to a key a custodian named under its chip's report, and is verified
# where it arrives; of that it can do what whoever carries a custodian's
# copy always can: delay it, or withhold it.
#
# On a workstation (dry-run.sh) the custodians' stores are directories of
# the same machine, and nothing is started here: the dry run starts them.
set -u
if [ -z "${VG_WHERE:-}" ]; then
  # A plain machine of the run on Compute Engine: what it carries for is in
  # its metadata.
  attr() { curl -s -H "Metadata-Flavor: Google" "http://metadata.google.internal/computeMetadata/v1/instance/attributes/$1"; }
  export VG_WHERE=cloud VG_H=/root
  # shellcheck disable=SC2034  # BUCKET is read by common.sh's gcs_get and gcs_put
  BUCKET=$(attr vg-bucket); VG_MODE=$(attr vg-mode)
  attr vg-common > /root/common.sh
  # shellcheck source=/dev/null
  . /root/common.sh
  KIT=/root/kit; mkdir -p "$KIT"
  attr vg-lib > "$KIT/lib.sh"; attr vg-custodian > "$KIT/custodian.sh"; attr vg-postbox > "$KIT/postbox.sh"
  # One line a custodian: <index> <user>@<address> <cloud> <family of its chip>
  VG_REMOTES=$(attr vg-remotes)
  ( umask 077; attr vg-ssh-key > /root/postman.key )
  attr vg-known-hosts > /root/known_hosts
else
  KIT="$(cd "$(dirname "$0")" && pwd)"
  # here, one line a custodian: <index> local <its store>
fi
LEG=postman; OUT="$VG_H/out"; M="$VG_H/carry"
mkdir -p "$OUT" "$M/down"; cd "$VG_H" || exit 1
exec > >(tee -a "$VG_H/console.log") 2>&1
# shellcheck source=lib.sh
. "$KIT/lib.sh"
# Its record as it stands, beside the one it sends when it is done
# (lib.sh, so_far): started before the trap below, so that nothing of it
# is ever said as the machine's own failure.
so_far & SO_FAR=$!
export COPYFILE_DISABLE=1
if [ "$VG_WHERE" = cloud ]; then PACE=1; else PACE=0.2; fi
SSH=(-i /root/postman.key -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile=/root/known_hosts
     -o ConnectTimeout=10 -o ServerAliveInterval=10 -o ServerAliveCountMax=3
     -o ControlMaster=auto -o ControlPath=/root/ssh-%C -o ControlPersist=120)
printf '%s\n' "$VG_REMOTES" | awk 'NF >= 3' > "$M/remotes"
INDICES="$(awk '{ print $1 }' "$M/remotes" | tr '\n' ' ')"
for i in $INDICES; do : > "$M/delivered-$i"; : > "$M/taken-$i"; done
: > "$M/mirrored"; : > "$OUT/postman.err"

# where <index>: that custodian's line, after its index
where() { awk -v i="$1" '$1 == i { $1 = ""; sub(/^ /, ""); print }' "$M/remotes"; }

# at <index> <take|list|give> [<argument>...]: postbox.sh at that custodian, on its store
at() {
  local i="$1" cmd="$2" w; shift 2
  w="$(where "$i")"
  # shellcheck disable=SC2029  # the command and its arguments are this side's to say
  case "$w" in
    "local "*) bash "$KIT/postbox.sh" "$cmd" "${w#local }" "$@" ;;
    *) ssh "${SSH[@]}" "${w%% *}" sudo bash /root/kit/postbox.sh "$cmd" /root/share "$@" ;;
  esac
}

# --- what the store holds, and what of it a custodian is sent
#
# listing: the store's objects, one line each — a signature that changes
# when the object does and grows with the time it was written, and its
# name. In a bucket the signature is the object's generation; in a
# directory, the time the file was last written and its size.
listing() {
  if [ "$VG_STORE" = bucket ]; then
    local page="" out
    while :; do
      out="$(curl -sSf -H "Authorization: Bearer $(token)" \
        "https://storage.googleapis.com/storage/v1/b/$BUCKET/o?maxResults=1000&fields=items(name%2Cgeneration)%2CnextPageToken${page:+&pageToken=$page}")" || return 1
      printf '%s' "$out" | python3 -c 'import json, sys
for o in json.load(sys.stdin).get("items") or []:
    print(o["generation"], o["name"])' || return 1
      page="$(printf '%s' "$out" | python3 -c 'import json, sys; print(json.load(sys.stdin).get("nextPageToken") or "")')" || return 1
      [ -n "$page" ] || break
    done
  else
    python3 - "$VG_SHARE" <<'PY'
import os, sys
store = sys.argv[1]
for d, _, files in os.walk(store):
    for f in files:
        try:
            st = os.stat(os.path.join(d, f))
        except OSError:
            continue
        print("%019d-%d" % (st.st_mtime_ns, st.st_size), os.path.relpath(os.path.join(d, f), store))
PY
  fi
}
# What custodian.sh reads of the store, by name. check.sh names the same,
# in the same words, and holds a record to it: run.sh and dry-run.sh begin
# no run on two lists that differ.
READS='^(in/(sagvd|acp-compute|acpctl|keygen|amd-[a-z]+(-vlek)?-cert_chain\.pem)|handoff/[^/]+|handoff/operator/(operator\.pem|stop\.json|failover(-2)?\.json|anchors(-2)?\.json|word-cas(-2)?\.pem)|handoff/operator/transport/(client\.crt|client\.key|ca\.crt|xcc_token)|handoff/standby/destination\.json|outbox/records\.tgz|standby-outbox/records\.tgz)$'
# sent <listing>: of a listing, what a custodian is sent — what
# custodian.sh reads, by name — and nothing whose name begins with a dot.
# A name is held to READS as check.sh holds it: by the same reader.
sent() { READS="$READS" python3 -c 'import os, re, sys
for line in open(sys.argv[1]):
    f = line.split()
    if len(f) > 1 and not re.search(r"(^|/)\.", f[1]) and re.match(os.environ["READS"], f[1]):
        sys.stdout.write(line)' "$1"; }
# news <these> <those>: the lines of the first that the second does not
# have, in order — the order of their signatures, which is that of time
news() { LC_ALL=C comm -23 <(LC_ALL=C sort "$1") <(LC_ALL=C sort "$2"); }
# keep <record> <lines>: the record, with every name of the lines at its new line
keep() { awk 'NR == FNR { n[$2] = $0; next } !($2 in n) { print } END { for (k in n) print n[k] }' "$2" "$1" > "$1.next" && mv "$1.next" "$1"; }

# mirror: what the store holds for the custodians and this machine does
# not hold yet comes to be under $M/down, each object whole.
mirror() {
  listing > "$M/listing" 2>> "$OUT/postman.err" || return 1
  sent "$M/listing" > "$M/wanted"
  news "$M/wanted" "$M/mirrored" > "$M/fetch"
  : > "$M/fetched"
  local sig name
  while read -r sig name; do
    mkdir -p "$(dirname "$M/down/$name")"
    if get "$name" "$M/fetch.one" 2>> "$OUT/postman.err" && mv "$M/fetch.one" "$M/down/$name"; then echo "$sig $name" >> "$M/fetched"; fi
  done < "$M/fetch"
  keep "$M/mirrored" "$M/fetched"
}

# deliver <index>: what is mirrored and that custodian has not been given
# yet, in one sending.
deliver() {
  local i="$1"
  news "$M/mirrored" "$M/delivered-$i" > "$M/send-$i"
  [ -s "$M/send-$i" ] || return 0
  cut -d' ' -f2- "$M/send-$i" > "$M/send-$i.names"
  tar --no-xattrs -C "$M/down" -cf "$M/send-$i.tar" -T "$M/send-$i.names" 2>> "$OUT/postman.err" || return 1
  at "$i" take < "$M/send-$i.tar" 2>> "$OUT/postman.err" || return 1
  keep "$M/delivered-$i" "$M/send-$i"
  cat "$M/send-$i" >> "$M/delivered-$i.all"
}

# collect <index>: what that custodian has put in its store for the run
# and the run's store does not hold yet, in the order it was written.
collect() {
  local i="$1" sha name
  at "$i" list "$i" < /dev/null > "$M/has-$i" 2>> "$OUT/postman.err" || return 1
  news "$M/has-$i" "$M/taken-$i" > "$M/new-$i"
  [ -s "$M/new-$i" ] || return 0
  # In the custodian's order, not in that of the digests.
  awk 'NR == FNR { n[$0] = 1; next } ($0 in n)' "$M/new-$i" "$M/has-$i" > "$M/take-$i"
  rm -rf "$M/up-$i" && mkdir -p "$M/up-$i"
  # shellcheck disable=SC2046  # the names are the kit's own, without spaces: they are split into words on purpose
  at "$i" give $(cut -d' ' -f2- "$M/take-$i") < /dev/null > "$M/take-$i.tar" 2>> "$OUT/postman.err" || return 1
  tar -C "$M/up-$i" -xf "$M/take-$i.tar" 2>> "$OUT/postman.err" || return 1
  : > "$M/took-$i"
  while read -r sha name; do
    [ -f "$M/up-$i/$name" ] || continue
    if put "$M/up-$i/$name" "$name" 2>> "$OUT/postman.err"; then echo "$sha $name" >> "$M/took-$i"; fi
  done < "$M/take-$i"
  keep "$M/taken-$i" "$M/took-$i"
  cat "$M/took-$i" >> "$M/taken-$i.all"
}

# start_custodian <index> <user>@<address> <cloud> <family of its chip>
#                 [<the AMD bulletins its chip is accepted without>]:
# the kit's scripts onto that machine, and custodian.sh run there as root —
# as a service of its own, so that it outlives this connection.
start_custodian() {
  local i="$1" to="$2" addr="${2#*@}" n=0 wrong=0
  until ssh "${SSH[@]}" "$to" true < /dev/null 2> "$M/ssh.err"; do
    cat "$M/ssh.err" >> "$OUT/ssh-$i.err"
    # A machine that is not up yet is waited for. One that answers under
    # another host key than the one it was created with is not spoken to.
    if grep -q 'Host key verification failed\|HOST IDENTIFICATION HAS CHANGED' "$M/ssh.err"; then
      wrong=$((wrong + 1))
      [ "$wrong" -lt 6 ] || { echo "custodian $i at $addr answers under a host key that is not the one it was created with"; return 1; }
    fi
    n=$((n + 1))
    [ "$n" -lt 90 ] || { echo "no ssh to custodian $i at $addr after $((n * 10)) s: $(tail -1 "$OUT/ssh-$i.err")"; return 1; }
    sleep 10
  done
  note "custodian $i: reached over ssh after $((n * 10)) s, under the host key it was created with"
  tar -C "$KIT" -cf - custodian.sh lib.sh postbox.sh | ssh "${SSH[@]}" "$to" 'sudo mkdir -p /root/kit /root/share && sudo tar -C /root/kit -xf -' || return 1
  # shellcheck disable=SC2029  # what the machine is, is this side's to say
  ssh "${SSH[@]}" "$to" "sudo systemd-run --quiet --collect --unit vg-custodian \
    --setenv=HOME=/root --setenv=VG_WHERE=cloud --setenv=VG_STORE=directory --setenv=VG_SHARE=/root/share --setenv=VG_CARRIED=yes --setenv=VG_H=/root --setenv=VG_BIN=/usr/local/bin \
    --setenv=VG_CLOUD=$3 --setenv=VG_TEE=$4 --setenv=VG_MODE=$VG_MODE --setenv=VG_INDEX=$i --setenv=VG_ADDR=$addr '--setenv=VG_PORTS=9443 9080 9081 8444' ${5:+--setenv=VG_AZURE_WITHOUT=$5} \
    /bin/bash /root/kit/custodian.sh" < /dev/null || return 1
  note "custodian $i: custodian.sh started there ($3, $4), its store a directory of its own"
}

step "the custodians this postman carries for (mode: $VG_MODE): $INDICES"
[ -n "$INDICES" ] || { echo "no custodian to carry for"; finish FAILED; exit 1; }
if [ "$VG_WHERE" = cloud ]; then
  { echo "instance=$(md name)"; echo "zone=$(md zone | awk -F/ '{print $NF}')"; echo "machine=$(md machine-type | awk -F/ '{print $NF}')"; } > "$OUT/metadata.txt"
  awk '{ print "custodian " $1 ": " $3 ", " $4 }' "$M/remotes" >> "$OUT/steps.txt"
  step "start each custodian: the kit's scripts onto its machine, and custodian.sh run there"
  for i in $INDICES; do
    # shellcheck disable=SC2046  # the line is split into words on purpose
    start_custodian "$i" $(where "$i") || { finish FAILED; exit 1; }
  done
fi
put_str progress/postman-carries "for custodians $INDICES"

step "carry, both ways, until told to stop"
ROUNDS=0; MISSED=0; STOP=no
while :; do
  ROUNDS=$((ROUNDS + 1))
  mirror || MISSED=$((MISSED + 1))
  for i in $INDICES; do
    deliver "$i" || MISSED=$((MISSED + 1))
    collect "$i" || MISSED=$((MISSED + 1))
  done
  # Told to stop: one round more, so that what was written last is carried.
  [ "$STOP" = no ] || break
  ! get handoff/postman-stop "$M/stop" 2>/dev/null || STOP=yes
  sleep "$PACE"
done

step "what was carried"
for i in $INDICES; do
  note "custodian $i: $(sort -u -k2 "$M/delivered-$i.all" 2>/dev/null | wc -l | tr -d ' ') objects in $(wc -l < "$M/delivered-$i.all" 2>/dev/null | tr -d ' ') versions to it; $(sort -u -k2 "$M/taken-$i.all" 2>/dev/null | wc -l | tr -d ' ') files in $(wc -l < "$M/taken-$i.all" 2>/dev/null | tr -d ' ') versions from it"
  cut -d' ' -f2- "$M/delivered-$i.all" 2>/dev/null | LC_ALL=C sort | uniq -c > "$OUT/to-custodian-$i.txt"
  cut -d' ' -f2- "$M/taken-$i.all" 2>/dev/null | LC_ALL=C sort | uniq -c > "$OUT/from-custodian-$i.txt"
done
note "rounds=$ROUNDS; steps that did not go through and were taken again the next round: $MISSED"
finish DONE
