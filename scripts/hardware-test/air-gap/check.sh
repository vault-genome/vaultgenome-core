#!/usr/bin/env bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# The judge of the air-gap kit: a host with no route out verifies its peer from
# what it holds and gates a model; with nothing to verify from it refuses.
#
# Usage: check.sh <record>
# shellcheck source-path=SCRIPTDIR source=../judge.sh
. "$(dirname "$0")/../judge.sh"

# The chip the run was made on, and whose word on it the caches hold and the refusal must name.
case "$(value run.txt tee)" in
  sev-snp) FAMILY=gcp-sev-snp CHIP="AMD SEV-SNP" VENDOR="AMD's key service" HOST='kdsintf\.amd\.com' ;;
  tdx) FAMILY=gcp-tdx CHIP="Intel TDX" VENDOR="Intel's certification service" HOST='api\.trustedservices\.intel\.com' ;;
  *) FAMILY=none CHIP="which run.txt does not name" VENDOR="the chip's maker" HOST='no tee line in run\.txt' ;;
esac

ask "a firewall rule in force denied this machine every way out" \
  holds 'a["direction"] == "EGRESS" and a["disabled"] is False and a["denied"] == [{"IPProtocol": "all"}] and a["destinationRanges"] == ["0.0.0.0/0"] and bool(set(a["targetTags"]) & set(b.split()))' firewall-rule.json instance-tags.txt

cut_off() { says egress.txt '^vendor: unreachable' && says egress.txt '^bucket: unreachable' && never egress.txt '^(vendor|bucket) http=[1-9]'; }
ask "with the rule on it, neither $VENDOR nor the bucket could be reached" cut_off

filled() { says steps.txt '^prefetch sagvd exit=0$' && says steps.txt '^prefetch worker exit=0$' && says cache-files.txt '^cache-sagvd/' && says cache-files.txt '^cache-worker/'; }
ask "before the cut, each daemon's cache was filled from $VENDOR" filled

ask "cut off, both daemons took their measurement from the chip they run on, $CHIP" \
  holds "all(from_chip(i, '$FAMILY') for i in every)" sagvd-identity.json acp-compute-identity.json
ask "all 7 key files were sealed to that machine" \
  holds "all(r['tee'] == '$FAMILY' for r in every) and [len(r['sealed']) for r in every] == [5, 2]" seal-keys-sagvd.json seal-keys-worker.json
ask "the daemons verified each other from their caches, and the model was gated: EXACT on its 6 prompts" gated job-airgap.json seal.json sagvd-airgap.log

ask "the caches were then wiped" says cache-status-wiped.txt '^the caches are empty$'
ask "without them the handshake was refused, and the reason names $VENDOR" turned_away sagvd-wiped.log "$HOST"
ask "the audit log has the refusal between the two jobs, and no job between them" \
  holds 'admissions(a) == "allow" + " deny" * b.count("handshake failed") + " allow"' audit-events.jsonl sagvd-wiped.log

ask "with the caches back from their copy the model was gated again: EXACT on its 6 prompts" gated job-restored.json seal.json sagvd-restored.log
ask "the audit log verifies under the authority's public key, and holds the two releases" audit_log 2

RELEASE="$(value run.txt release)" # none, unless the run was given one
[ "$RELEASE" = none ] || ask "the 12 signed files of the release ${RELEASE:-(run.txt names none)} verified with no way out" lines 12 release-offline.txt ': Verified OK '

verdict "with no way out the host gated a model from what it held, and refused when it held nothing"
