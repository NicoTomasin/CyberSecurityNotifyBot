# SPDX-License-Identifier: AGPL-3.0-or-later
# Container image (docs/engineering/releases.md#artifacts): the static musl binary of the target
# architecture, run as a non-root user with one data volume. The release workflow prepares the
# build context: dist/<arch>/secure-notify for amd64, arm64, and arm (v7), and an empty dist/data.
# The image has no shell and no base distribution; TLS roots are compiled into the binary.

FROM scratch

ARG TARGETARCH

COPY --chown=65532:65532 dist/data /data
COPY --chmod=0555 dist/${TARGETARCH}/secure-notify /usr/local/bin/secure-notify

# SQLite and the binary write temporary files only under the data directory, so the root
# filesystem can be mounted read-only.
ENV DATA_DIR=/data \
    TMPDIR=/data
WORKDIR /data
USER 65532:65532
VOLUME ["/data"]

ENTRYPOINT ["/usr/local/bin/secure-notify"]
CMD ["run"]
