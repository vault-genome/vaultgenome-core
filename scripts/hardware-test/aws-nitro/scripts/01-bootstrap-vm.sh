#!/usr/bin/env bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# 01-bootstrap-vm.sh: install what the other scripts need on a new Amazon
# Linux 2023 instance.
#
#   - nitro-cli and Docker, from Amazon's repositories
#   - Go 1.27.5, its archive checked against the hash that go.dev publishes. A
#     module that names a later Go makes the go command fetch and check that
#     one.
#   - cbor2 for Python, by hash (requirements-host.txt)
#
# It also sets 4 GB of memory and 2 vCPUs aside for enclaves and adds the user
# to the groups ne and docker. They count from the next login on, or after
# `newgrp ne` and `newgrp docker`.

set -euo pipefail

# Resolved before any cd: the Go install below works in /tmp, and the
# requirements file is read after it.
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

echo "=== verifying instance has Nitro Enclaves support ==="
# The file is there only on an instance that may hold an enclave
# (enclave_options.enabled = true).
if ! [ -e /sys/devices/virtual/misc/nitro_enclaves ] && \
   ! lscpu | grep -q "Hypervisor vendor:.*KVM"; then
  echo "WARNING: this instance may not support Nitro Enclaves. Check terraform enclave_options.enabled = true."
fi

echo
echo "=== installing system packages ==="
sudo dnf update -y -q
sudo dnf install -y -q \
  aws-nitro-enclaves-cli \
  aws-nitro-enclaves-cli-devel \
  docker \
  git \
  jq \
  openssl \
  pkgconfig \
  python3-pip

echo
echo "=== configuring nitro_enclaves allocator (4 GB RAM, 2 vCPUs) ==="
sudo tee /etc/nitro_enclaves/allocator.yaml >/dev/null <<EOF
---
# How much memory to reserve for nitro enclaves (in MiB).
memory_mib: 4096
# How many CPUs to reserve for nitro enclaves.
cpu_count: 2
EOF

echo
echo "=== enabling and starting nitro-enclaves-allocator ==="
sudo systemctl enable --now nitro-enclaves-allocator.service
sudo systemctl status nitro-enclaves-allocator.service --no-pager | head -8

echo
echo "=== enabling and starting docker ==="
sudo systemctl enable --now docker
sudo systemctl status docker --no-pager | head -5

echo
echo "=== adding $USER to ne and docker groups ==="
sudo usermod -aG ne "$USER"
sudo usermod -aG docker "$USER"

echo
GO_VERSION="1.27.5"
GO_SHA256="174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91"  # go.dev/dl, go1.27.5.linux-amd64.tar.gz
echo "=== installing Go ${GO_VERSION} ==="
if ! command -v go >/dev/null 2>&1 || ! go version | grep -q "go${GO_VERSION} "; then
  cd /tmp
  curl -fsSL "https://go.dev/dl/go${GO_VERSION}.linux-amd64.tar.gz" -o go.tar.gz
  echo "${GO_SHA256}  go.tar.gz" | sha256sum -c -
  sudo rm -rf /usr/local/go
  sudo tar -C /usr/local -xzf go.tar.gz
  rm go.tar.gz
  echo 'export PATH=$PATH:/usr/local/go/bin' | sudo tee /etc/profile.d/go.sh >/dev/null
  export PATH=$PATH:/usr/local/go/bin
fi
/usr/local/go/bin/go version

echo
echo "=== installing the host's Python packages (hash-pinned) ==="
# 02e reads the attestation document with cbor2.
pip3 install --user --quiet --require-hashes -r "$SCRIPT_DIR/requirements-host.txt"
python3 -c 'import cbor2, importlib.metadata as m; print("cbor2", m.version("cbor2"))'

echo
echo "=== nitro-cli version ==="
nitro-cli --version

echo
echo "=== ✓ bootstrap complete ==="
echo "IMPORTANT: log out and SSH back in (so 'ne' and 'docker' group memberships take effect)"
echo "Then run: ./scripts/02-build-enclave-image.sh"
