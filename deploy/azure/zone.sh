# shellcheck shell=bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# The zone of a deployment on Azure where nobody names one: in West Europe the
# datacenter where the verifier takes most hosts (README.md, "The chip Azure gives"),
# elsewhere Azure's own choice. Sourced by deploy.sh.
#
#   vg_azure_zone REGION  prints the number of that datacenter, or nothing where
#                         none is known for REGION. Every subscription numbers
#                         the datacenters of a region its own way, so Azure is
#                         asked; it fails where Azure gives no number.

vg_azure_zone() {
  local region datacenter number
  region="$(printf '%s' "$1" | tr -d ' ' | tr '[:upper:]' '[:lower:]')"
  case "$region" in
    westeurope) datacenter=westeurope-az1 ;;
    *) return 0 ;;
  esac
  number="$(az account list-locations -o tsv 2>/dev/null \
    --query "[?name=='$region'].availabilityZoneMappings[] | [?physicalZone=='$datacenter'].logicalZone")"
  case "$number" in [1-9]) printf '%s\n' "$number" ;; *) return 1 ;; esac
}
