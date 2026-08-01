---
status: accepted
---

# Make Artemis a single QUIC screen-streaming product

Artemis targets one Android arm64 product whose primary flow is pairing, explicit screen selection, and direct QUIC streaming. Legacy root/game flavors and application-launch navigation are no longer product surfaces; their code may remain temporarily only as migration material while Kotlin replacements take ownership. This deliberately trades Moonlight-lineage compatibility for a smaller build, a truthful launcher, and architecture that reflects the only supported use case.
