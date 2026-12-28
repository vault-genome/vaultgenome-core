# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# The release image of sagvd. Nothing is compiled here: the binary is the
# one the release job built reproducibly, signed and attested (bin/sagvd,
# the same bytes the release assets carry — `docker create` + `docker cp`
# gives it back and `cosign verify-blob` checks it against the release's
# bundle). Build context: dist/image-context/sagvd, staged by release.yml
# from bin/ — the repository's .dockerignore excludes bin/, so the root
# cannot be the context (the rehearsal v0.6.1-rc1 found it).
#
# Runtime: distroless/static-debian12:nonroot — no shell, no package
# manager, no root; one static binary reading JSON config and key material
# from read-only bind mounts. Pinned by digest: what its tag named on
# 2026-12-27. The next one is asked for by .github/dependabot.yml.
#
# The lab image that compiles from source is deploy/compose/sagvd/Dockerfile.

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab

COPY sagvd /usr/local/bin/sagvd

# The base's own user, said here too: whatever the base becomes, nothing in
# this image runs as root.
USER 65532:65532

# Must match the listen_address fields in config.json:
# 9443 Return Path (mTLS), 9080 REST API (bearer token), 9091 health.
EXPOSE 9443 9080 9091

# No -config → immediate non-zero exit: an image started without a
# config fails fast and loudly.
ENTRYPOINT ["/usr/local/bin/sagvd"]
CMD ["-config", "/etc/acp/config/sagvd.json"]
