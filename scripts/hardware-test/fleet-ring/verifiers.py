#!/usr/bin/env python3
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
"""A machine's registry of verifiers and its allow list, from the ring's
anchors (anchors.py), with this machine's own paths.

  verifiers.py <anchors> <home> <registry out> [<allow list out>]

The registry is what a custodian verifies the servers' reports with
(crosscloud.verifier_registry_path) and what a server of the fleet verifies
the other servers and the custodians with (custody.custodian_verifiers): one
entry a family — the AMD chains its machines' reports are signed under, which
the operator gave the machine beside the anchors, in one file; the policy's pin
narrows the entry to each machine. The allow list, a custodian's, names every
measurement a server of the fleet was printed at, by family: what the custodian
releases a share to. As authority-quorum's lib.sh (verifiers_file) builds the
registry.
"""
import json
import sys

anchors, home, registry = sys.argv[1], sys.argv[2], sys.argv[3]
allow = sys.argv[4] if len(sys.argv) > 4 else ""
verifiers, allowed = [], {}
for a in json.load(open(anchors))["anchors"]:
    v = {"provider": a["provider"], "expected_measurement_hex": a["expected_measurement_hex"]}
    if a["provider"] == "simulated":
        open(home + "/anchor-attestor.pem", "w").write(a["attestor_public_key_pem"])
        v["attestor_pubkey_path"] = home + "/anchor-attestor.pem"
    else:
        v["amd_cert_chain_path"] = home + "/chains-of-" + a["provider"] + ".pem"
        with open(v["amd_cert_chain_path"], "w") as f:
            f.writelines(open(home + "/" + name).read() for name in a["chains"])
        if a["provider"] != "aws-sev-snp":  # no VCEK under a VLEK: the VLEK travels with the report
            v["vcek_cache_dir"] = home + "/vcek-cache"
        for key in ("csp_ids", "pcr_digests", "gce_project_ids"):
            if a.get(key):
                v[key] = a[key]
        if a.get("accept_without"):  # the bulletins the family's chips are accepted without
            v["sev_snp"] = {"accept_without": a["accept_without"]}
    verifiers.append(v)
    if a.get("servers"):
        allowed[a["provider"]] = a["servers"]
json.dump({"verifiers": verifiers}, open(registry, "w"), indent=2)
if allow:
    json.dump({"version": "fleet-ring-v1", "allowed": allowed}, open(allow, "w"), indent=2)
