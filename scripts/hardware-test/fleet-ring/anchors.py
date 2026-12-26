#!/usr/bin/env python3
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
"""The anchors of the ring's machines: by family of chip, what verifies a
report of that family whatever it measures, and every measurement a machine
of the ring was printed at.

  anchors.py <out> <machine directory>...

A directory is the operator's copy of what a machine printed of itself:
identity.json — a server's (`acp-bootstrap identity -fleet`: tee,
measurement_hex) or a custodian's (`sagvd identity`: tee_provider,
tee_measurement_hex) —, boot.json for a server whose family measures the boot
in a vTPM (`acp-bootstrap identity`: vtpm.pcr_digest_hex), and product, the
AMD product the machine's chip is of (milan, genoa, turin), where the host
chooses it. A family's entry carries the measurement of its first machine;
a policy pins each machine at its own (ADR 0044, decision 1), and a
custodian's allow list names every measurement a server of the family was
printed at. One registry holds one entry of a family, and the entry the AMD
chain of every product its machines' chips are of. Azure's entry names the
AMD bulletins its chips are accepted without, where the operator accepts any
(VG_AZURE_WITHOUT, separated by commas). As authority-quorum's lib.sh
(anchors_file) builds them.
"""
import json
import os
import sys

out, machines = sys.argv[1], sys.argv[2:]
anchors = []


def entry(kind):
    for a in anchors:
        if a["provider"] == kind:
            return a
    anchors.append({"provider": kind})
    return anchors[-1]


def add(a, key, value):
    if value and value not in a.setdefault(key, []):
        a[key].append(value)


for m in machines:
    d = json.load(open(os.path.join(m, "identity.json")))
    server = "tee" in d
    kind = d["tee"] if server else d["tee_provider"]
    measurement = d["measurement_hex"] if server else d["tee_measurement_hex"]
    a = entry(kind)
    a.setdefault("expected_measurement_hex", measurement)
    if server:
        add(a, "servers", measurement)
    if kind == "simulated":
        a.setdefault("attestor_public_key_pem", d["attestor_public_key_pem"] if server else d["tee_public_key_pem"])
        continue
    product = "milan"
    if os.path.exists(os.path.join(m, "product")):
        product = open(os.path.join(m, "product")).read().strip()
    if product not in ("milan", "genoa", "turin"):
        sys.exit("anchors: %s names the product %r" % (m, product))
    if kind == "aws-sev-snp":
        add(a, "chains", "amd-%s-vlek-cert_chain.pem" % product)
        add(a, "csp_ids", d.get("csp_id") if server else (d.get("aws_sev_snp") or {}).get("csp_id"))
    else:
        add(a, "chains", "amd-%s-cert_chain.pem" % product)
    if kind in ("gcp-sev-snp-vtpm", "azure-sev-snp"):
        boot = json.load(open(os.path.join(m, "boot.json"))) if server else d
        add(a, "pcr_digests", (boot.get("vtpm") or {}).get("pcr_digest_hex"))
    if kind == "gcp-sev-snp-vtpm":
        add(a, "gce_project_ids", os.environ.get("VG_GCE_PROJECT"))
    if kind == "azure-sev-snp" and os.environ.get("VG_AZURE_WITHOUT"):
        a["accept_without"] = os.environ["VG_AZURE_WITHOUT"].split(",")
json.dump({"anchors": anchors}, open(out, "w"), indent=2)
