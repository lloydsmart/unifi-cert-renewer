# syntax=docker/dockerfile:1

FROM python:3.15-slim-trixie@sha256:08a4c22c92b79ec821a7ad49768480039ee5b7accac3955228e75366e30abc8e

# The pinned upstream predates Trixie's CVE-2026-103111 PCRE2 security update.
# It also predates DSA-6657-1 for libzstd1 (CVE-2026-124851).
# Upgrade OpenSSL for CVE-2026-107494 and CVE-2026-124709.
# Upgrade glibc for CVE-2026-136270.
RUN apt-get update \
    && apt-get install --yes --no-install-recommends --only-upgrade \
        apt=3.0.4 \
        libapt-pkg7.0=3.0.4 \
        libc-bin=2.41-12+deb13u6 \
        libc6=2.41-12+deb13u6 \
        libpcre2-8-0=10.46-1~deb13u3 \
        libssl3t64=3.5.10-1~deb13u1 \
        libzstd1=1.5.7+dfsg-1+deb13u1 \
        openssl=3.5.10-1~deb13u1 \
        openssl-provider-legacy=3.5.10-1~deb13u1 \
        zlib1g=1:1.3.dfsg+really1.3.1-1+deb13u1 \
    && rm -rf /var/lib/apt/lists/*

ARG UNRAID_ICON_REF=main

LABEL org.opencontainers.image.source="https://github.com/lloydsmart/unifi-cert-renewer" \
      org.opencontainers.image.licenses="GPL-3.0-only" \
      net.unraid.docker.icon="https://raw.githubusercontent.com/lloydsmart/unifi-cert-renewer/${UNRAID_ICON_REF}/assets/icon.png"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/opt/unifi-cert-renewer/src

RUN groupadd --gid 1000 renewer \
    && useradd --uid 1000 --gid renewer --no-create-home --shell /usr/sbin/nologin renewer \
    && install -d -o root -g root -m 0755 /opt/unifi-cert-renewer/src

COPY requirements.txt /opt/unifi-cert-renewer/requirements.txt
RUN python -m pip install --no-cache-dir --require-hashes \
    -r /opt/unifi-cert-renewer/requirements.txt \
    && python -m pip uninstall --yes pip \
    && rm -rf /usr/local/lib/python3.15/ensurepip

COPY src/certificate.py src/csr.py src/opnsense_client.py src/production_renewer.py \
    src/public_key.py src/renewal_policy.py src/run_result.py src/secure_file.py src/tls_policy.py src/unifi_cert_renewer.py \
    src/unifi_client.py src/unifi_executor_client.py src/unifi_tls.py \
    /opt/unifi-cert-renewer/src/
# The production entrypoint uses the documented import path, while this renewer
# image exposes only the client implementation under that name.
COPY deployment/renewer/unifi_executor_service.py \
    /opt/unifi-cert-renewer/src/unifi_executor_service.py

USER 1000:1000
ENTRYPOINT ["python", "/opt/unifi-cert-renewer/src/production_renewer.py"]
CMD ["inspect"]
