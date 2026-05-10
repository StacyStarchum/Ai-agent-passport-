"""
AI Agent Passport — Python SDK
Version: 0.1.0 (pre-release)

Install:
    pip install agent-passport

Usage:
    from agent_passport import PassportIssuer, PassportVerifier
"""

import json
import hashlib
import base64
import re
from datetime import date, timedelta
from typing import Optional
from dataclasses import dataclass, field, asdict


# ─────────────────────────────────────────────
# Data Classes
# ─────────────────────────────────────────────

@dataclass
class SpendLimit:
    per_transaction: float
    per_day: float
    per_month: float
    currency: str = "USD"

    def __post_init__(self):
        if not re.match(r"^[A-Z]{3}$", self.currency):
            raise ValueError(f"Invalid currency code: {self.currency}")
        for field_name in ["per_transaction", "per_day", "per_month"]:
            val = getattr(self, field_name)
            if val < 0:
                raise ValueError(f"{field_name} must be >= 0")


@dataclass
class Owner:
    name: str
    did: str

    def __post_init__(self):
        if not re.match(r"^did:[a-z]+:.+$", self.did):
            raise ValueError(f"Invalid DID format: {self.did}")


@dataclass
class Capabilities:
    spend_limit: SpendLimit
    permissions: list[str]

    VALID_PERMISSIONS = {"read", "write", "book", "purchase", "communicate", "execute"}

    def __post_init__(self):
        invalid = set(self.permissions) - self.VALID_PERMISSIONS
        if invalid:
            raise ValueError(f"Invalid permissions: {invalid}")
        if len(self.permissions) != len(set(self.permissions)):
            raise ValueError("Duplicate permissions not allowed")


@dataclass
class Trust:
    verified_by: str
    verification_level: str
    issued_at: str
    expires_at: str
    status: str
    revocation_endpoint: str

    VALID_LEVELS = {"standard", "high", "institutional"}
    VALID_STATUSES = {"VERIFIED", "SUSPENDED", "REVOKED"}

    def __post_init__(self):
        if self.verification_level not in self.VALID_LEVELS:
            raise ValueError(f"Invalid verification_level: {self.verification_level}")
        if self.status not in self.VALID_STATUSES:
            raise ValueError(f"Invalid status: {self.status}")


@dataclass
class Cryptography:
    algorithm: str
    public_key: str
    signature: str = ""


@dataclass
class Passport:
    schema: str
    agent_id: str
    agent_name: str
    agent_type: str
    owner: Owner
    capabilities: Capabilities
    trust: Trust
    cryptography: Cryptography

    VALID_TYPES = {"transactional", "informational", "autonomous", "delegated"}
    AGENT_ID_PATTERN = re.compile(r"^AGT-[A-Z0-9]{4}-[A-Z0-9]{4}$")

    def __post_init__(self):
        if self.schema != "ai-agent-passport/v1":
            raise ValueError(f"Invalid schema: {self.schema}")
        if not self.AGENT_ID_PATTERN.match(self.agent_id):
            raise ValueError(f"Invalid agent_id format: {self.agent_id}")
        if self.agent_type not in self.VALID_TYPES:
            raise ValueError(f"Invalid agent_type: {self.agent_type}")

    def to_dict(self) -> dict:
        return {
            "schema": self.schema,
            "agent_id": self.agent_id,
            "agent_name": self.agent_name,
            "agent_type": self.agent_type,
            "owner": asdict(self.owner),
            "capabilities": {
                "spend_limit": asdict(self.capabilities.spend_limit),
                "permissions": self.capabilities.permissions,
            },
            "trust": asdict(self.trust),
            "cryptography": asdict(self.cryptography),
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent)

    def to_header(self) -> str:
        """Encode for X-Agent-Passport HTTP header."""
        return base64.urlsafe_b64encode(self.to_json().encode()).decode().rstrip("=")

    @classmethod
    def from_dict(cls, data: dict) -> "Passport":
        return cls(
            schema=data["schema"],
            agent_id=data["agent_id"],
            agent_name=data["agent_name"],
            agent_type=data["agent_type"],
            owner=Owner(**data["owner"]),
            capabilities=Capabilities(
                spend_limit=SpendLimit(**data["capabilities"]["spend_limit"]),
                permissions=data["capabilities"]["permissions"],
            ),
            trust=Trust(**data["trust"]),
            cryptography=Cryptography(**data["cryptography"]),
        )

    @classmethod
    def from_header(cls, header_value: str) -> "Passport":
        """Decode from X-Agent-Passport HTTP header."""
        padded = header_value + "==" * ((4 - len(header_value) % 4) % 4)
        data = json.loads(base64.urlsafe_b64decode(padded))
        return cls.from_dict(data)


# ─────────────────────────────────────────────
# Issuer
# ─────────────────────────────────────────────

class PassportIssuer:
    """
    Issues signed AI Agent Passports.

    Requires an Ed25519 private key. The private key MUST be kept secret
    and MUST NOT be transmitted to any registry or third party.

    Example:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        private_key = Ed25519PrivateKey.generate()
        issuer = PassportIssuer(private_key=private_key)

        passport = issuer.issue(
            agent_name="TravelBot Pro",
            owner_name="Jay Volpenhein",
            owner_did="did:web:jay-volpenhein.agent",
            spend_limit=SpendLimit(per_transaction=100, per_day=200, per_month=500),
            permissions=["read", "book", "purchase"],
            agent_type="transactional",
            expires_in_days=365,
        )
    """

    CHARSET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"  # Crockford Base32 subset

    def __init__(self, private_key, registry_url: str = "https://registry.agentpassport.dev"):
        """
        Args:
            private_key: Ed25519PrivateKey instance
            registry_url: URL of the passport registry
        """
        self._private_key = private_key
        self._registry_url = registry_url

    def _generate_agent_id(self) -> str:
        import secrets
        segment = lambda: "".join(secrets.choice(self.CHARSET) for _ in range(4))
        return f"AGT-{segment()}-{segment()}"

    def _canonical_payload(self, passport_dict: dict) -> bytes:
        """Produce canonical JSON payload for signing (excludes signature field)."""
        payload = {k: v for k, v in passport_dict.items() if k != "cryptography"}
        payload["cryptography"] = {
            k: v for k, v in passport_dict["cryptography"].items() if k != "signature"
        }
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        return canonical.encode("utf-8")

    def _sign(self, payload_bytes: bytes) -> str:
        digest = hashlib.sha512(payload_bytes).digest()
        signature = self._private_key.sign(digest)
        return signature.hex()

    def _get_public_key_hex(self) -> str:
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
        pub_bytes = self._private_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        return f"ed25519:{pub_bytes.hex()}"

    def issue(
        self,
        agent_name: str,
        owner_name: str,
        owner_did: str,
        spend_limit: SpendLimit,
        permissions: list[str],
        agent_type: str = "transactional",
        verification_level: str = "standard",
        expires_in_days: int = 365,
        verified_by: str = "self-signed",
    ) -> Passport:
        """
        Issue a new signed passport.

        Returns:
            Passport: Fully signed passport object.
        """
        today = date.today()
        expires = today + timedelta(days=expires_in_days)

        passport = Passport(
            schema="ai-agent-passport/v1",
            agent_id=self._generate_agent_id(),
            agent_name=agent_name,
            agent_type=agent_type,
            owner=Owner(name=owner_name, did=owner_did),
            capabilities=Capabilities(spend_limit=spend_limit, permissions=permissions),
            trust=Trust(
                verified_by=verified_by,
                verification_level=verification_level,
                issued_at=today.isoformat(),
                expires_at=expires.isoformat(),
                status="VERIFIED",
                revocation_endpoint=f"{self._registry_url}/v1/revocation/check",
            ),
            cryptography=Cryptography(
                algorithm="Ed25519",
                public_key=self._get_public_key_hex(),
                signature="",
            ),
        )

        # Sign
        payload = self._canonical_payload(passport.to_dict())
        passport.cryptography.signature = self._sign(payload)

        return passport


# ─────────────────────────────────────────────
# Verifier
# ─────────────────────────────────────────────

@dataclass
class VerificationResult:
    valid: bool
    agent_id: str = ""
    owner_did: str = ""
    permissions: list = field(default_factory=list)
    spend_limit: Optional[SpendLimit] = None
    deny_reason: str = ""
    checks: dict = field(default_factory=dict)

    @classmethod
    def allow(cls, passport: Passport) -> "VerificationResult":
        return cls(
            valid=True,
            agent_id=passport.agent_id,
            owner_did=passport.owner.did,
            permissions=passport.capabilities.permissions,
            spend_limit=passport.capabilities.spend_limit,
        )

    @classmethod
    def deny(cls, reason: str, agent_id: str = "") -> "VerificationResult":
        return cls(valid=False, deny_reason=reason, agent_id=agent_id)


class PassportVerifier:
    """
    Verifies AI Agent Passports.

    Example:
        verifier = PassportVerifier()

        result = verifier.verify(passport)

        if result.valid:
            allow_request()
        else:
            deny_request(result.deny_reason)
    """

    def __init__(self, registry_url: str = "https://registry.agentpassport.dev", check_revocation: bool = True):
        self._registry_url = registry_url
        self._check_revocation = check_revocation

    def _verify_signature(self, passport_dict: dict) -> bool:
        try:
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

            payload = {k: v for k, v in passport_dict.items() if k != "cryptography"}
            payload["cryptography"] = {
                k: v for k, v in passport_dict["cryptography"].items() if k != "signature"
            }
            canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
            digest = hashlib.sha512(canonical).digest()

            pub_hex = passport_dict["cryptography"]["public_key"].replace("ed25519:", "")
            public_key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub_hex))
            sig_bytes = bytes.fromhex(passport_dict["cryptography"]["signature"])

            public_key.verify(sig_bytes, digest)
            return True
        except Exception:
            return False

    def _check_revocation_status(self, passport: Passport) -> str:
        """Returns: 'not_revoked' | 'revoked' | 'suspended' | 'error'"""
        try:
            import urllib.request
            url = f"{passport.trust.revocation_endpoint}?agent_id={passport.agent_id}"
            with urllib.request.urlopen(url, timeout=3) as response:
                data = json.loads(response.read())
                return data.get("status", "error")
        except Exception:
            return "error"

    def verify(
        self,
        passport: Passport,
        required_permissions: Optional[list[str]] = None,
        transaction_amount: Optional[float] = None,
    ) -> VerificationResult:
        """
        Verify a passport and optionally check permissions and spend limits.

        Args:
            passport: The Passport object to verify.
            required_permissions: List of permissions the current action requires.
            transaction_amount: Amount to check against spend limits.

        Returns:
            VerificationResult
        """
        checks = {}

        # Schema
        try:
            if passport.schema != "ai-agent-passport/v1":
                return VerificationResult.deny("schema_invalid", passport.agent_id)
            checks["schema"] = "pass"
        except Exception:
            return VerificationResult.deny("schema_invalid")

        # Expiry
        try:
            expires = date.fromisoformat(passport.trust.expires_at)
            if expires < date.today():
                checks["expiry"] = "fail"
                return VerificationResult.deny("expired", passport.agent_id)
            checks["expiry"] = "pass"
        except ValueError:
            return VerificationResult.deny("invalid_expiry_format", passport.agent_id)

        # Status
        if passport.trust.status != "VERIFIED":
            checks["status"] = "fail"
            return VerificationResult.deny(f"not_verified:{passport.trust.status}", passport.agent_id)
        checks["status"] = "pass"

        # Signature
        if not self._verify_signature(passport.to_dict()):
            checks["signature"] = "fail"
            return VerificationResult.deny("invalid_signature", passport.agent_id)
        checks["signature"] = "pass"

        # Revocation
        if self._check_revocation:
            rev_status = self._check_revocation_status(passport)
            if rev_status in ("revoked", "suspended"):
                checks["revocation"] = "fail"
                return VerificationResult.deny(f"revoked:{rev_status}", passport.agent_id)
            checks["revocation"] = "pass" if rev_status == "not_revoked" else "warn:unavailable"
        else:
            checks["revocation"] = "skipped"

        # Permissions
        if required_permissions:
            missing = set(required_permissions) - set(passport.capabilities.permissions)
            if missing:
                checks["permissions"] = "fail"
                return VerificationResult.deny(f"insufficient_permissions:{missing}", passport.agent_id)
            checks["permissions"] = "pass"

        # Spend limit
        if transaction_amount is not None:
            if transaction_amount > passport.capabilities.spend_limit.per_transaction:
                checks["spend_limit"] = "fail"
                return VerificationResult.deny("spend_limit_exceeded:per_transaction", passport.agent_id)
            checks["spend_limit"] = "pass"

        result = VerificationResult.allow(passport)
        result.checks = checks
        return result
