# UniFi vendor finding decision for 27 December 2026

Lloyd Smart approved seven days of temporary acceptance for 45 inherited Java findings
(31 HIGH and 14 CRITICAL). The 38 previous approvals expired on 22 December.
The new window starts on 27 December and ends at **00:00 UTC on 3 January 2027, exclusive**.
This decision does not cover the intervening gap, a release or a deployment.

[Issue #63](https://github.com/lloydsmart/unifi-cert-renewer/issues/63) tracks vendor remediation.
The [registry](../.security/container-exceptions.json) preserves the 38 finding identities and adds
seven records numbered 040 through 046. Each entry covers exactly one finding on Linux amd64
for the LinuxServer UniFi 10.6.109-ls158 upstream index
`sha256:a353d997851307c29c86e2b9758c66f53711e18b6c1e8da7a3c2d4f6a1a1ac7d`.
Neither the deployed ls147 image nor the ls161 candidate inherits this decision.

## Image comparison

Trivy 0.74.0 used the 27 December vulnerability and Java database snapshots.
The table shows HIGH and CRITICAL counts before applying exceptions.

| Image | Introduced | Inherited with fix | Inherited without fix | Removed |
| --- | ---: | ---: | ---: | ---: |
| ls158 before package updates | 0 | 47 | 1 | 9 |
| ls158 with package updates | 0 | 45 | 1 | 11 |
| ls161 candidate | 0 | 45 | 1 | 0 |
| Renewer with Python digest starting 614f360 | 0 | 0 | 53 | 1 |

The Ubuntu overlay upgrades login.defs and passwd to `1:4.17.4-2ubuntu3.2` for CVE-2026-150246.
The earlier glibc pins were unavailable on a fresh build. The installed minimum for libc-bin,
libc-gconv-modules-extra, libc6 and locales is now `2.43-2ubuntu2.9`.
Both installation and packaging checks enforce the new versions.

The ls161 candidate retained all 45 exact fixable Java findings. Independent replacement of
vendor JARs remains unqualified. The separate CRITICAL [Spring Boot finding](https://spring.io/security/cve-2026-59414/)
had no fix listed in this scan and remains visible without an exception. Spring lists an enterprise fix.
The [15 December review](vendor-finding-review-2026-12-15.md) links the earlier assessments.

## Seven additional findings

These assessments retain the scanner severities. All three reviewed builds contain the same 144 dependency
JARs. The two application JARs differ across builds. Static references cannot rule out reflection, runtime
configuration or all indirect calls.

- **040, CRITICAL, [CVE-2026-118028](https://tomcat.apache.org/security-10.html)**.
  No application reference to RewriteValve or bundled rewrite configuration was found. Standard live
  settings showed no rewrite override. Recheck custom rules or dynamically registered valves.
- **041, CRITICAL, [CVE-2026-59313](https://spring.io/security/cve-2026-59313/)**.
  The application JARs showed no functional MVC routes or SSE builder use. The affected stream also
  requires externally influenced plain-text events sent to other users.
- **042, CRITICAL, [CVE-2026-71290](https://www.openwall.com/lists/oss-security/2026/08/13/6)**.
  Seventeen application classes referenced Classic HttpClient. No direct async client or hostname
  policy use was found. An indirect async connector remains possible. Inbound controls do not cover outbound TLS.
- **043, HIGH, [CVE-2026-12860](https://www.bouncycastle.org/resources/new-release-bouncy-castle-java-1-85/)**.
  Bouncy Castle 1.84 remains present. The provider evidence and limits are below.
- **044, HIGH, [CVE-2026-47889](https://spring.io/security/cve-2026-47889/)**.
  The bundle uses servlet MVC and Tomcat. Neither WebFlux nor the required Jetty 12 server stack was present.
- **045, HIGH, [CVE-2026-59282](https://spring.io/security/cve-2026-59282/)**.
  Binding exists. Neither application JAR referenced known self-populating lists.
  Two ArrayList subclasses inherited ordinary indexed access. Dynamic binding targets remain unverified.
- **046, HIGH, [CVE-2026-93452](https://github.com/advisories/GHSA-pm27-vjq7-f5fv)**.
  No caller outside Snappy referenced the affected ByteBuffer compression overload.
  The observed UniFi and MongoDB calls use byte arrays or an input stream. Recheck indirect use on changes.

## Signature providers

Isolated tests covered ls158 before and after the package updates. Each used the actual UniFi SSH
configuration constructor with Bouncy Castle registered before or after SSH initialisation.
All four runs selected SunRsaSign for the three SSH RSA verifiers at initialisation.
Both full RSA certificate checks passed with SunRsaSign, including after certificate conversion.
The direct Ed25519 equivalent selected SunEC. Bouncy Castle occupied position 13.

The earlier offline ls147 checks matched the running application's JARs and relevant JVM files.
No live per-operation trace was available. Different keys, provider changes and other library paths
remain possible. Recheck any change to provider selection or certificate handling.

## Exposure and follow-up

The operator reconfirmed LAN/VPN-only access and no custom overrides. Firewall rules were not
independently verified. Compromised permitted clients, peers, devices and stored content remain relevant.
On the deployed ls147 instance neither MongoDB URI specified compressors. No container connection
override or Java MongoDB override was observed. Active negotiation and future deployment settings
remain unverified. Retain the residual availability risk described in the
[November assessment](vendor-finding-review-2026-11-09.md). Reopen immediately if Snappy is configured.

Reassess before expiry or immediately on changes to the image, platform, package, scanner finding,
exposure, runtime assumptions or incident status. Prefer vendor fixes and withdraw entries as soon
as practical. Introduced findings always block. No automatic renewal is authorised.
