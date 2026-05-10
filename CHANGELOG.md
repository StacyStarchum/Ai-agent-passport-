# Changelog

All notable changes to the AI Agent Passport specification and SDKs will be documented here.

Format follows [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).
Spec versioning follows [Semantic Versioning](https://semver.org/).

---

## [Unreleased] — v1.0.0

### Specification
- Initial specification draft (RFC status)
- JSON Schema for passport-v1
- Ed25519 signing and verification
- Revocation list and real-time check endpoints
- DID-based owner identity
- Spend limits (per-transaction, per-day, per-month)
- Scoped permissions model

### SDKs
- Python SDK stub: PassportIssuer, PassportVerifier
- Node.js SDK stub: PassportIssuer, PassportVerifier, Express middleware

### Documentation
- SPECIFICATION.md — full technical spec
- SECURITY.md — threat model
- VERIFICATION.md — platform integration guide
- API.md — registry API reference
- CONTRIBUTING.md — contribution guidelines

---

*Changes will be logged here as the spec evolves toward stable v1.0.*
