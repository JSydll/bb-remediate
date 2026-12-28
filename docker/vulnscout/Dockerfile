ARG VULNSCOUT_RELEASE=v0.26
ARG BB_REMEDIATE_VERSION=0.1.0

FROM docker.io/sflinux/vulnscout:${VULNSCOUT_RELEASE} AS base

ARG VULNSCOUT_RELEASE
ARG BB_REMEDIATE_VERSION

COPY patches/ /tmp/vulnscout-patches/
RUN set -eu; \
    for patch in /tmp/vulnscout-patches/*.patch; do \
      git -C /scan apply --include='src/**' "$patch"; \
    done; \
    rm -r /tmp/vulnscout-patches;

COPY worker.py /opt/bb-remediate/vulnscout-worker.py

LABEL org.opencontainers.image.title="bb_remediate VulnScout worker" \
      org.opencontainers.image.version="${BB_REMEDIATE_VERSION}" \
      org.opencontainers.image.base.name="docker.io/sflinux/vulnscout:${VULNSCOUT_RELEASE}"
