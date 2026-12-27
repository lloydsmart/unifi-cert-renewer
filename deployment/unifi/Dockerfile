# syntax=docker/dockerfile:1

ARG UNIFI_IMAGE
FROM ${UNIFI_IMAGE}

# The ls158 upstream includes the APT, Brotli, curl and OpenJDK fixes.
# Upgrade glibc for CVE-2026-136270 and OpenSSL for USN-9466-1.
# Upgrade login.defs and passwd for CVE-2026-150246.
RUN apt-get update \
    && apt-get install --no-install-recommends -y ca-certificates python3 python3-venv \
    && apt-get install --no-install-recommends --only-upgrade -y \
        libc-bin=2.43-2ubuntu2.9 \
        libc-gconv-modules-extra=2.43-2ubuntu2.9 \
        libc6=2.43-2ubuntu2.9 \
        libssl3t64=3.5.5-1ubuntu3.8 \
        locales=2.43-2ubuntu2.9 \
        login.defs=1:4.17.4-2ubuntu3.2 \
        openssl=3.5.5-1ubuntu3.8 \
        openssl-provider-legacy=3.5.5-1ubuntu3.8 \
        passwd=1:4.17.4-2ubuntu3.2 \
    && for requirement in \
        apt=3.2.1ubuntu0.1 \
        apt-utils=3.2.1ubuntu0.1 \
        curl=8.18.0-1ubuntu2.8 \
        libapt-pkg7.0=3.2.1ubuntu0.1 \
        libbrotli1=1.2.0-3ubuntu0.1 \
        libc-bin=2.43-2ubuntu2.9 \
        libc-gconv-modules-extra=2.43-2ubuntu2.9 \
        libc6=2.43-2ubuntu2.9 \
        libcurl4t64=8.18.0-1ubuntu2.8 \
        libssl3t64=3.5.5-1ubuntu3.8 \
        locales=2.43-2ubuntu2.9 \
        login.defs=1:4.17.4-2ubuntu3.2 \
        openjdk-25-jre-headless=25.0.5.1+2-1~26.04.1 \
        openssl=3.5.5-1ubuntu3.8 \
        openssl-provider-legacy=3.5.5-1ubuntu3.8 \
        passwd=1:4.17.4-2ubuntu3.2; do \
        package=${requirement%%=*}; \
        minimum=${requirement#*=}; \
        status=$(dpkg-query -W -f='${db:Status-Status}' "$package") \
            && test "$status" = installed \
            && version=$(dpkg-query -W -f='${Version}' "$package") \
            && dpkg --validate-version "$version" \
            && dpkg --compare-versions "$version" ge "$minimum" \
            || { printf 'Package %s is missing or below %s.\n' "$package" "$minimum" >&2; exit 1; }; \
       done \
    && python3 -m venv /opt/unifi-cert-renewer/venv \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt /opt/unifi-cert-renewer/requirements.txt
RUN /opt/unifi-cert-renewer/venv/bin/python -m pip install \
    --no-cache-dir --require-hashes \
    -r /opt/unifi-cert-renewer/requirements.txt

COPY src/certificate.py src/csr.py src/public_key.py src/renewal_policy.py src/secure_file.py \
    src/tls_policy.py src/unifi_client.py src/unifi_executor.py \
    src/unifi_executor_client.py src/unifi_executor_files.py src/unifi_process.py \
    src/unifi_executor_service.py src/unifi_tls.py /opt/unifi-cert-renewer/src/
COPY deployment/unifi/root/ /

# LinuxServer uses s6; Ubuntu's bundled Pebble supervisor is not required.
RUN rm -f /usr/bin/pebble
