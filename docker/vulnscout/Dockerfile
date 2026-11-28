FROM docker.io/sflinux/vulnscout:v0.25.1

ARG BB_REMEDIATE_VERSION=0.1.0

COPY worker.py /opt/bb-remediate/vulnscout-worker.py

LABEL org.opencontainers.image.title="bb_remediate VulnScout worker" \
      org.opencontainers.image.version="${BB_REMEDIATE_VERSION}" \
      org.opencontainers.image.base.name="docker.io/sflinux/vulnscout:v0.25.1"
