# SPDX-License-Identifier: AGPL-3.0-or-later
#
# VaultGenome / AI Continuity Platform — reference image.
# Builds the one-command cross-hardware regeneration demo (default entrypoint)
# plus the admin CLI. Static binaries on a distroless base — no shell, no libc.
#
#   docker build -t vaultgenome .
#   docker build --build-arg VERSION=v0.3.2 --build-arg COMMIT=$(git rev-parse --short HEAD) -t vaultgenome .
#   docker run --rm vaultgenome                 # runs the demo (simulation mode)
#   docker run --rm --entrypoint acpctl vaultgenome version

# Base images pinned by digest: what each tag named on 2026-12-27. The next
# ones are asked for by .github/dependabot.yml.
FROM golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS build
WORKDIR /src
COPY . .
# .dockerignore excludes .git, so Go can embed no VCS revision and the binary
# cannot recover its own identity at runtime. Pass it in instead, the same way
# the Makefile and the release workflow do:
#   docker build --build-arg VERSION=v0.3.2 --build-arg COMMIT=$(git rev-parse --short HEAD) .
ARG VERSION=0.0.0-dev
ARG COMMIT=none
RUN LDFLAGS="-s -w -X main.version=${VERSION} -X main.commit=${COMMIT}" \
 && CGO_ENABLED=0 go build -trimpath -ldflags="${LDFLAGS}" -o /out/acp-demo ./cmd/acp-demo \
 && CGO_ENABLED=0 go build -trimpath -ldflags="${LDFLAGS}" -o /out/acpctl   ./cmd/acpctl

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=build /out/acp-demo /usr/local/bin/acp-demo
COPY --from=build /out/acpctl   /usr/local/bin/acpctl

# The base's own user, said here too: whatever the base becomes, nothing in
# this image runs as root.
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/acp-demo"]
