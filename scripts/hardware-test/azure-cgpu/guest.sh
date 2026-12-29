# shellcheck shell=bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# The guest of a kit with an NVIDIA H100, a confidential VM of Azure
# (Standard_NCC40ads_H100_v5): the way to it, and the card's driver on it.
# Sourced by run.sh of azure-cgpu, failover-cgpu and failover-region-loss,
# which set SSH_KEY, ADMIN, IP and BUILD.

# Microsoft's onboarding package V4.4.1, and the image it pins for Ubuntu 24.04.
# shellcheck disable=SC2034  # run.sh makes the machine from it
IMAGE="Canonical:ubuntu-24_04-lts:cvm:24.04.202607310"
PKG="cgpu-onboarding-package"
PKG_URL="https://github.com/Azure/az-cgpu-onboarding/releases/download/V4.4.1/$PKG.tar.gz"
PKG_SHA="455ac1c1318d857c36dbae3432e023aebcb983dbcbd0ab1c3973af3a43eb480e"

onboarding() { # brings the package to $BUILD, held to its sum
  curl -fsSL "$PKG_URL" -o "$BUILD/$PKG.tar.gz"
  echo "$PKG_SHA  $BUILD/$PKG.tar.gz" | shasum -a 256 -c - >/dev/null
}

TO_VM=(-i "$SSH_KEY" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ServerAliveInterval=15 -o ServerAliveCountMax=8 -o ConnectTimeout=20)

wait_ssh() { # wait_ssh MINUTES [BOOT]: until the guest answers, and on another boot than BOOT. Leaves the boot's ID in BOOT_ID
  local deadline=$(( $(date +%s) + $1 * 60 ))
  while [ "$(date +%s)" -lt "$deadline" ]; do
    BOOT_ID="$(ssh "${TO_VM[@]}" -o BatchMode=yes "$ADMIN@$IP" cat /proc/sys/kernel/random/boot_id 2>/dev/null)" \
      && [ "$BOOT_ID" != "${2:-}" ] && return 0
    sleep 10
  done
  echo "the guest did not answer SSH for $1 minutes${2:+ on a new boot}" >&2; return 1
}

# The guest's sshd can be away for a minute after a restart and after
# Microsoft's steps (a timeout in the banner exchange). Nothing is sent before
# the guest answers.
ssh_vm() { wait_ssh 10 && ssh "${TO_VM[@]}" "$ADMIN@$IP" "$@"; }
scp_to() { wait_ssh 10 && scp "${TO_VM[@]}" -q "$@" "$ADMIN@$IP:"; }
scp_from() { wait_ssh 10 && scp "${TO_VM[@]}" -q "$ADMIN@$IP:$1" "$BUILD/"; }

gpu_driver() { # the kernel, a restart, and NVIDIA's open driver in confidential-computing mode, by Microsoft's steps 0 and 1
  scp_to "$BUILD/$PKG.tar.gz"
  ssh_vm "tar -xzf $PKG.tar.gz"
  echo "step 0: the kernel (dist-upgrade, restart)"
  ssh_vm "cd $PKG && sudo bash step-0-prepare-kernel.sh 2>&1 | tail -5; sudo systemctl reboot" || true
  wait_ssh 20 "$BOOT_ID"
  ssh_vm 'echo "kernel after step 0: $(uname -r)"'
  echo "step 1: the driver"
  # Ubuntu's signed kernel modules for the 595 server driver are built against
  # one version of its userspace; the archive carries a newer one that apt
  # would pick and fail on. The userspace is pinned to what the modules need.
  ssh_vm 'MOD=$(apt-cache show linux-modules-nvidia-595-server-open-$(uname -r) 2>/dev/null | sed -n "s/.*nvidia-kernel-common-595-server (<= \([^)]*\)).*/\1/p" | head -1); \
    V=$(apt-cache madison nvidia-kernel-common-595-server | awk "{print \$3}" | sort -V | while read x; do dpkg --compare-versions "$x" le "${MOD:-999}" && echo "$x"; done | tail -1); \
    echo "modules want nvidia-kernel-common-595-server <= ${MOD:-?}; pinning userspace ${V:-?}"; \
    [ -n "$V" ] && printf "Package: *595-server*\nPin: version %s\nPin-Priority: 1001\n" "$V" | sudo tee /etc/apt/preferences.d/nvidia-595-userspace.pref >/dev/null'
  ssh_vm "cd $PKG && sudo bash step-1-install-gpu-driver.sh 2>&1 | tail -30"
  ssh_vm 'nvidia-smi -L && nvidia-smi conf-compute -q' || { echo "no working NVIDIA driver after step 1"; exit 1; }
}
