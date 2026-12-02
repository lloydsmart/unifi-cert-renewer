# UniFi vendor finding decision for 2 December 2026

Lloyd Smart approved the 38 inherited Java findings on the pinned
`linux/amd64` UniFi `10.6.106-ls147` image until **00:00 UTC on
9 December 2026, exclusive**. The decision covers the 27 HIGH and 11 CRITICAL
findings in the [exception registry](../.security/container-exceptions.json).
The previous approval expired on 27 November.

## Image and scan evidence

[PR #102](https://github.com/lloydsmart/unifi-cert-renewer/pull/102) updates
the renewer's Python base. Local qualification used commit
`1ac77e12f86b904932dc2e2e54261d173ee43d25`, Trivy 0.74.0 and matching
scanner databases for the upstream and derivative images. The qualification
builds supplied the local CA bundle to the pip install step as a BuildKit
secret and checked its absence from the finished images.

| Image | Introduced | Inherited with fix | Inherited without fix | Exceptions applied | Removed |
| --- | ---: | ---: | ---: | ---: | ---: |
| UniFi | 0 | 38 | 0 | 38 | 14 |
| Renewer | 0 | 0 | 53 | 0 | 6 |

The UniFi upstream index is
`sha256:5f5e76c95b5bd4becb0cdb1b96ef53a468e75ca0f7a096ca5c24fc30998b382a`.
The ls156 candidate at
`sha256:31d2bc6f7df15fd737d7995e3907bf24e106e8b55deae22ad7bdea183c9b2e8b`
retains all 38 findings. The approval applies only to ls147.

All 38 identities and severities matched the previous review. For
`CVE-2026-102554`, Trivy changed the fixed-version text for Guava
`33.3.1-jre` from `33.7.2` to `33.7.2-android`. The installed JRE library
remains at `33.3.1-jre`.

## Exposure and follow-up

The last operator report on 20 November described internal LAN/VPN access
and no known incident. The effective production MongoDB compressor list
remains unverified. Lloyd accepted the residual Snappy availability risk
for this period. The [November review](vendor-finding-review-2026-11-20.md)
records the earlier assessment and links to the bounded tests.

Verify the effective compressor names before expiry, accounting for
`MONGO_CONNECTION_OVERRIDE` taking precedence over `db.mongo.uri`. Record
only compressor names or status. Reopen the decision immediately if Snappy
is enabled, exposure changes or an incident is identified.
[Issue #63](https://github.com/lloydsmart/unifi-cert-renewer/issues/63)
tracks vendor remediation and re-review.
