"""
AI Agent Passport — Example Usage

This script demonstrates the full lifecycle:
1. Generate a key pair
2. Issue a passport
3. Encode for HTTP transport
4. Verify on the receiving end
"""

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'sdk', 'python'))

from agent_passport import PassportIssuer, PassportVerifier, PassportVerifier, SpendLimit


# ──────────────────────────────────────────────
# 1. SETUP — generate keys (do this once, store securely)
# ──────────────────────────────────────────────

print("=== SETUP ===")
private_key = Ed25519PrivateKey.generate()
print("Generated Ed25519 key pair")
print("IMPORTANT: Store your private key securely. Never share it or upload it.")
print()


# ──────────────────────────────────────────────
# 2. ISSUE — create and sign a passport
# ──────────────────────────────────────────────

print("=== ISSUE PASSPORT ===")

issuer = PassportIssuer(
    private_key=private_key,
    registry_url="https://registry.agentpassport.dev"
)

passport = issuer.issue(
    agent_name="TravelBot Pro",
    owner_name="Jay Volpenhein",
    owner_did="did:web:jay-volpenhein.agent",
    spend_limit=SpendLimit(
        per_transaction=100.00,
        per_day=200.00,
        per_month=500.00,
        currency="USD"
    ),
    permissions=["read", "book", "purchase"],
    agent_type="transactional",
    verification_level="standard",
    expires_in_days=365,
    verified_by="self-signed"  # in production: "registry.agentpassport.dev"
)

print(f"Issued passport: {passport.agent_id}")
print(f"Owner: {passport.owner.name} ({passport.owner.did})")
print(f"Spend limit: ${passport.capabilities.spend_limit.per_month}/month")
print(f"Permissions: {', '.join(passport.capabilities.permissions)}")
print(f"Expires: {passport.trust.expires_at}")
print()


# ──────────────────────────────────────────────
# 3. TRANSPORT — encode for HTTP header
# ──────────────────────────────────────────────

print("=== HTTP TRANSPORT ===")
header_value = passport.to_header()
print(f"X-Agent-Passport: {header_value[:80]}...")
print()

# Full JSON (for debugging or body transport)
print("=== FULL PASSPORT JSON ===")
print(passport.to_json())
print()


# ──────────────────────────────────────────────
# 4. VERIFY — on the platform side
# ──────────────────────────────────────────────

print("=== VERIFY ===")

verifier = PassportVerifier(
    registry_url="https://registry.agentpassport.dev",
    check_revocation=False  # set True in production
)

result = verifier.verify(
    passport,
    required_permissions=["purchase"],
    transaction_amount=49.99
)

if result.valid:
    print(f"✓ VERIFIED — Agent: {result.agent_id}")
    print(f"  Owner DID: {result.owner_did}")
    print(f"  Permissions: {', '.join(result.permissions)}")
    print(f"  Checks: {result.checks}")
else:
    print(f"✗ DENIED — Reason: {result.deny_reason}")

print()


# ──────────────────────────────────────────────
# 5. FAIL CASES — what denial looks like
# ──────────────────────────────────────────────

print("=== FAIL CASES ===")

# Permission denied
result2 = verifier.verify(passport, required_permissions=["execute"])
print(f"Missing permission → valid={result2.valid}, reason={result2.deny_reason}")

# Spend limit exceeded
result3 = verifier.verify(passport, transaction_amount=999.99)
print(f"Spend exceeded → valid={result3.valid}, reason={result3.deny_reason}")
