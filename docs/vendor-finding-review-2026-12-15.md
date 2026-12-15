# UniFi vendor finding decision for 15 December 2026

Lloyd Smart explicitly approved temporary acceptance of all 38 retained
inherited Java findings (27 HIGH and 11 CRITICAL) until **00:00 UTC on
22 December 2026, exclusive**. The previous acceptance expired on 9 December.

The approval is limited to `linux/amd64` and the exact upstream image
`10.6.109-ls158`:

`sha256:a353d997851307c29c86e2b9758c66f53711e18b6c1e8da7a3c2d4f6a1a1ac7d`

The previous `10.6.106-ls147` digest is not covered by this approval.

## Upstream and derivative qualification

The previous upstream had 56 HIGH/CRITICAL findings. The ls158 upstream
had 42, including all 38 exact previously reviewed Java findings.

Both derivative images built successfully. Container packaging checks and
two-container lifecycle contention and lock-release tests passed.

| Image | Introduced | Inherited with fix | Inherited without fix | Removed |
| --- | ---: | ---: | ---: | ---: |
| UniFi | 0 | 38 | 0 | 4 |
| Renewer | 0 | 0 | 47 | 14 |

All 38 Java findings matched the previous review exactly, including their
identities, installed versions, severities and fixed-version metadata.
Independent JAR replacement remains unqualified.

The ls158 upstream incorporates previous APT, Brotli, curl and OpenJDK
remediations. Local upgrades retain the required glibc and OpenSSL fixes:

- Ubuntu glibc packages: `2.43-2ubuntu2.8`.
- Ubuntu OpenSSL packages: `3.5.5-1ubuntu3.8`.
- Debian renewer glibc packages: `2.41-12+deb13u6`.

Package validation confirmed these versions and the retained minimum version
requirements for upstream-remediated packages.

Qualification used Trivy 0.74.0 with shared database snapshots. Local builds
supplied the workstation CA bundle through a BuildKit secret solely for pip
installation and checked its absence from the finished containers.

## Exposure and follow-up

On 15 December Lloyd confirmed that management, guest-portal and
device-facing endpoints remain restricted to trusted LAN/VPN access, with
no known security incident. These conditions have not been independently
verified and do not establish non-exploitability.

The effective production MongoDB compressor configuration remains unverified.
Lloyd explicitly renewed acceptance of the residual MongoDB/Snappy availability
risk. Verify the compressor configuration before expiry, accounting for
`MONGO_CONNECTION_OVERRIDE` precedence over `db.mongo.uri`. Record only
compressor names or status, never credentials or connection strings.

The previous finding-specific assessments remain applicable as historical
evidence, not a new runtime exploitability audit. Reopen the decision
immediately if Snappy is enabled, exposure changes, an incident is identified,
or finding or image identity changes.

Prefer vendor-fixed dependencies. No automatic renewal, new mitigation or
production deployment approval is implied by this decision.

[Issue #63](https://github.com/lloydsmart/unifi-cert-renewer/issues/63)
tracks remediation and re-review.

## Retained qualification evidence

The local evidence was retained under `unifi-vendor-review-20261215.09q0Pt`,
including qualification directory `qualification.36d3n8`.

SHA-256 checksums of the comparison inputs and qualified source patch:

- `reports/baseline.json`:
  `1fc66ca13d5e3634621f9abde2b09f81f18890cf5c776bef52abd16cb5e13ae7`
- `reports/candidate.json`:
  `46ad7bf8e3e4d71fc04e14c7dc1deda46786ffb7bbb35074e435416e0980d6da`
- `qualification.36d3n8/reports/renewer-upstream.json`:
  `e179f07d4dd393fb80d62b617154d602cf69ed6593511527860a0f33227248ff`
- `qualification.36d3n8/reports/renewer.json`:
  `affa76690cd5e9aec19c90e5768711955639a48129d22a62dbdab02ce04a4f92`
- `qualification.36d3n8/reports/unifi.json`:
  `b8a2b4d14dfae919e4ab01ec0bf88651f9bec0ff3a32e7be7ec670577d362eda`
- `qualification.36d3n8/source.patch`:
  `486ed82afaafe0b1e5542ed06ffa9ced7b9484edfff1f8798e05f7a43b709455`
