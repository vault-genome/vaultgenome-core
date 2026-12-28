# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Multi-stage build for the acp-compute worker daemon. Same patched Go
# builder and reproducible-build flags as deploy/compose/sagvd/Dockerfile.
# The runtime differs: the worker restores a genome's model through the
# vg_genome door (ADR 0013), so its image carries Python 3.12, the pinned
# CPU torch and the worker package beside the static binary. The public
# base model is not in the image: it is bind-mounted at /models/base
# (docker-compose.yml) and must hash to the genome's manifest.

# ---- build stage ------------------------------------------------------------

# Base images pinned by digest: what each tag named on 2026-12-27. The next
# ones are asked for by .github/dependabot.yml.
FROM golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS builder

WORKDIR /src

COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download

COPY . .

ARG VERSION=0.0.0-local
ARG COMMIT=unknown
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=linux \
    go build -mod=readonly \
        -trimpath \
        -buildvcs=false \
        -ldflags "-s -w -buildid= -X main.version=${VERSION} -X main.commit=${COMMIT}" \
        -o /out/acp-compute \
        ./cmd/acp-compute

# ---- runtime stage ----------------------------------------------------------

FROM python:3.12-slim-bookworm@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2

# The worker's pinned runtime (workers/genome/requirements.txt), installed
# from the hash-pinned locks: every wheel is checked against its sha256, and
# each lock comes from its own index — PyPI for requirements-ci.lock, the
# PyTorch CPU wheel index for the torch wheel alone (--no-deps: torch's
# dependencies are in the first lock). No --extra-index-url: no index can
# stand in for another.
COPY workers/genome/requirements-ci.lock workers/genome/requirements-torch-cpu.lock /opt/vg/workers/genome/
RUN python -m pip install --no-cache-dir --require-hashes --only-binary=:all: \
      --index-url https://pypi.org/simple \
      -r /opt/vg/workers/genome/requirements-ci.lock \
 && python -m pip install --no-cache-dir --require-hashes --only-binary=:all: --no-deps \
      --index-url https://download.pytorch.org/whl/cpu \
      -r /opt/vg/workers/genome/requirements-torch-cpu.lock
COPY workers/genome/vg_genome /opt/vg/workers/genome/vg_genome

COPY --from=builder /out/acp-compute /usr/local/bin/acp-compute

# Same non-root identity distroless uses, so the read-only bind mounts
# provisioned for it stay readable.
RUN groupadd --gid 65532 nonroot && useradd --uid 65532 --gid 65532 --no-create-home nonroot
USER 65532:65532

ENV PYTHONPATH=/opt/vg/workers/genome \
    PYTHONDONTWRITEBYTECODE=1 \
    TOKENIZERS_PARALLELISM=false \
    HF_HOME=/tmp/hf

# Health only. The worker has no inbound Return Path: it dials sagvd.
EXPOSE 9092

ENTRYPOINT ["/usr/local/bin/acp-compute"]
CMD ["-config", "/etc/acp/config/acp-compute.json"]
