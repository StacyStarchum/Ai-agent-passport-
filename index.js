/**
 * AI Agent Passport — Node.js SDK
 * Version: 0.1.0 (pre-release)
 *
 * Install:
 *   npm install @agent-passport/sdk
 *
 * Usage:
 *   import { PassportIssuer, PassportVerifier } from '@agent-passport/sdk';
 */

import crypto from 'crypto';

// ─────────────────────────────────────────────
// Constants
// ─────────────────────────────────────────────

const SCHEMA_VERSION = 'ai-agent-passport/v1';
const AGENT_ID_PATTERN = /^AGT-[A-Z0-9]{4}-[A-Z0-9]{4}$/;
const CROCKFORD_CHARSET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';

const VALID_AGENT_TYPES = ['transactional', 'informational', 'autonomous', 'delegated'];
const VALID_PERMISSIONS = ['read', 'write', 'book', 'purchase', 'communicate', 'execute'];
const VALID_VERIFICATION_LEVELS = ['standard', 'high', 'institutional'];


// ─────────────────────────────────────────────
// Utilities
// ─────────────────────────────────────────────

function generateAgentId() {
  const segment = () => Array.from({ length: 4 }, () =>
    CROCKFORD_CHARSET[crypto.randomInt(CROCKFORD_CHARSET.length)]
  ).join('');
  return `AGT-${segment()}-${segment()}`;
}

function sortKeysDeep(obj) {
  if (Array.isArray(obj)) return obj.map(sortKeysDeep);
  if (obj !== null && typeof obj === 'object') {
    return Object.keys(obj).sort().reduce((sorted, key) => {
      sorted[key] = sortKeysDeep(obj[key]);
      return sorted;
    }, {});
  }
  return obj;
}

function canonicalPayload(passportObj) {
  const { cryptography, ...rest } = passportObj;
  const { signature, ...cryptoWithoutSig } = cryptography;
  const payload = { ...rest, cryptography: cryptoWithoutSig };
  return JSON.stringify(sortKeysDeep(payload));
}

function isoDate(d = new Date()) {
  return d.toISOString().split('T')[0];
}

function addDays(days) {
  const d = new Date();
  d.setDate(d.getDate() + days);
  return isoDate(d);
}


// ─────────────────────────────────────────────
// Passport Class
// ─────────────────────────────────────────────

export class Passport {
  constructor(data) {
    this.schema = data.schema;
    this.agent_id = data.agent_id;
    this.agent_name = data.agent_name;
    this.agent_type = data.agent_type;
    this.owner = data.owner;
    this.capabilities = data.capabilities;
    this.trust = data.trust;
    this.cryptography = data.cryptography;
    this._validate();
  }

  _validate() {
    if (this.schema !== SCHEMA_VERSION) throw new Error(`Invalid schema: ${this.schema}`);
    if (!AGENT_ID_PATTERN.test(this.agent_id)) throw new Error(`Invalid agent_id: ${this.agent_id}`);
    if (!VALID_AGENT_TYPES.includes(this.agent_type)) throw new Error(`Invalid agent_type: ${this.agent_type}`);
    if (!this.owner?.did?.match(/^did:[a-z]+:.+$/)) throw new Error(`Invalid DID: ${this.owner?.did}`);

    const perms = this.capabilities?.permissions ?? [];
    const invalid = perms.filter(p => !VALID_PERMISSIONS.includes(p));
    if (invalid.length > 0) throw new Error(`Invalid permissions: ${invalid.join(', ')}`);

    if (!VALID_VERIFICATION_LEVELS.includes(this.trust?.verification_level)) {
      throw new Error(`Invalid verification_level: ${this.trust?.verification_level}`);
    }
  }

  toJSON() {
    return {
      schema: this.schema,
      agent_id: this.agent_id,
      agent_name: this.agent_name,
      agent_type: this.agent_type,
      owner: this.owner,
      capabilities: this.capabilities,
      trust: this.trust,
      cryptography: this.cryptography,
    };
  }

  toString() {
    return JSON.stringify(this.toJSON(), null, 2);
  }

  /** Encode for X-Agent-Passport HTTP header */
  toHeader() {
    return Buffer.from(JSON.stringify(this.toJSON())).toString('base64url');
  }

  /** Decode from X-Agent-Passport HTTP header */
  static fromHeader(headerValue) {
    const data = JSON.parse(Buffer.from(headerValue, 'base64url').toString('utf8'));
    return new Passport(data);
  }

  static fromJSON(data) {
    return new Passport(typeof data === 'string' ? JSON.parse(data) : data);
  }
}


// ─────────────────────────────────────────────
// Issuer
// ─────────────────────────────────────────────

export class PassportIssuer {
  /**
   * Issues signed AI Agent Passports.
   *
   * @param {Object} options
   * @param {crypto.KeyObject} options.privateKey - Ed25519 private key
   * @param {string} options.registryUrl - Registry base URL
   *
   * @example
   * const { privateKey } = crypto.generateKeyPairSync('ed25519');
   * const issuer = new PassportIssuer({ privateKey });
   *
   * const passport = await issuer.issue({
   *   agentName: 'TravelBot Pro',
   *   ownerName: 'Jay Volpenhein',
   *   ownerDid: 'did:web:jay-volpenhein.agent',
   *   spendLimit: { perTransaction: 100, perDay: 200, perMonth: 500, currency: 'USD' },
   *   permissions: ['read', 'book', 'purchase'],
   *   agentType: 'transactional',
   *   expiresInDays: 365,
   * });
   */
  constructor({ privateKey, registryUrl = 'https://registry.agentpassport.dev' }) {
    this._privateKey = privateKey;
    this._registryUrl = registryUrl;
  }

  _getPublicKeyHex() {
    const pubKey = crypto.createPublicKey(this._privateKey);
    const raw = pubKey.export({ type: 'spki', format: 'der' });
    // Last 32 bytes are the raw Ed25519 public key
    return `ed25519:${raw.slice(-32).toString('hex')}`;
  }

  _sign(canonicalStr) {
    const digest = crypto.createHash('sha512').update(canonicalStr).digest();
    const sig = crypto.sign(null, digest, this._privateKey);
    return sig.toString('hex');
  }

  /**
   * Issue a new signed passport.
   * @returns {Passport}
   */
  issue({
    agentName,
    ownerName,
    ownerDid,
    spendLimit,
    permissions,
    agentType = 'transactional',
    verificationLevel = 'standard',
    expiresInDays = 365,
    verifiedBy = 'self-signed',
  }) {
    const passportData = {
      schema: SCHEMA_VERSION,
      agent_id: generateAgentId(),
      agent_name: agentName,
      agent_type: agentType,
      owner: { name: ownerName, did: ownerDid },
      capabilities: {
        spend_limit: {
          per_transaction: spendLimit.perTransaction ?? 0,
          per_day: spendLimit.perDay ?? 0,
          per_month: spendLimit.perMonth ?? 0,
          currency: spendLimit.currency ?? 'USD',
        },
        permissions,
      },
      trust: {
        verified_by: verifiedBy,
        verification_level: verificationLevel,
        issued_at: isoDate(),
        expires_at: addDays(expiresInDays),
        status: 'VERIFIED',
        revocation_endpoint: `${this._registryUrl}/v1/revocation/check`,
      },
      cryptography: {
        algorithm: 'Ed25519',
        public_key: this._getPublicKeyHex(),
        signature: '',
      },
    };

    const canonical = canonicalPayload(passportData);
    passportData.cryptography.signature = this._sign(canonical);

    return new Passport(passportData);
  }
}


// ─────────────────────────────────────────────
// Verifier
// ─────────────────────────────────────────────

export class VerificationResult {
  constructor({ valid, agentId = '', ownerDid = '', permissions = [], spendLimit = null, denyReason = '', checks = {} }) {
    this.valid = valid;
    this.agentId = agentId;
    this.ownerDid = ownerDid;
    this.permissions = permissions;
    this.spendLimit = spendLimit;
    this.denyReason = denyReason;
    this.checks = checks;
  }

  static allow(passport) {
    return new VerificationResult({
      valid: true,
      agentId: passport.agent_id,
      ownerDid: passport.owner.did,
      permissions: passport.capabilities.permissions,
      spendLimit: passport.capabilities.spend_limit,
    });
  }

  static deny(reason, agentId = '') {
    return new VerificationResult({ valid: false, denyReason: reason, agentId });
  }
}

export class PassportVerifier {
  /**
   * Verifies AI Agent Passports.
   *
   * @example
   * const verifier = new PassportVerifier();
   * const result = await verifier.verify(passport, {
   *   requiredPermissions: ['purchase'],
   *   transactionAmount: 49.99,
   * });
   *
   * if (result.valid) {
   *   processTransaction();
   * } else {
   *   rejectRequest(result.denyReason);
   * }
   */
  constructor({ registryUrl = 'https://registry.agentpassport.dev', checkRevocation = true } = {}) {
    this._registryUrl = registryUrl;
    this._checkRevocation = checkRevocation;
  }

  _verifySignature(passportObj) {
    try {
      const canonical = canonicalPayload(passportObj);
      const digest = crypto.createHash('sha512').update(canonical).digest();

      const pubHex = passportObj.cryptography.public_key.replace('ed25519:', '');
      const pubKeyRaw = Buffer.from(pubHex, 'hex');

      const pubKey = crypto.createPublicKey({
        key: Buffer.concat([
          Buffer.from('302a300506032b6570032100', 'hex'), // Ed25519 OID prefix for DER
          pubKeyRaw,
        ]),
        format: 'der',
        type: 'spki',
      });

      const sig = Buffer.from(passportObj.cryptography.signature, 'hex');
      return crypto.verify(null, digest, pubKey, sig);
    } catch {
      return false;
    }
  }

  async _checkRevocationStatus(passport) {
    try {
      const url = `${passport.trust.revocation_endpoint}?agent_id=${passport.agent_id}`;
      const response = await fetch(url, { signal: AbortSignal.timeout(3000) });
      const data = await response.json();
      return data.status ?? 'error';
    } catch {
      return 'error';
    }
  }

  /**
   * Verify a passport.
   *
   * @param {Passport} passport
   * @param {Object} options
   * @param {string[]} [options.requiredPermissions]
   * @param {number} [options.transactionAmount]
   * @returns {Promise<VerificationResult>}
   */
  async verify(passport, { requiredPermissions = null, transactionAmount = null } = {}) {
    const checks = {};
    const obj = passport.toJSON();

    // Schema
    if (passport.schema !== SCHEMA_VERSION) {
      return VerificationResult.deny('schema_invalid', passport.agent_id);
    }
    checks.schema = 'pass';

    // Expiry
    const expires = new Date(passport.trust.expires_at);
    if (expires < new Date()) {
      checks.expiry = 'fail';
      return VerificationResult.deny('expired', passport.agent_id);
    }
    checks.expiry = 'pass';

    // Status
    if (passport.trust.status !== 'VERIFIED') {
      checks.status = 'fail';
      return VerificationResult.deny(`not_verified:${passport.trust.status}`, passport.agent_id);
    }
    checks.status = 'pass';

    // Signature
    if (!this._verifySignature(obj)) {
      checks.signature = 'fail';
      return VerificationResult.deny('invalid_signature', passport.agent_id);
    }
    checks.signature = 'pass';

    // Revocation
    if (this._checkRevocation) {
      const revStatus = await this._checkRevocationStatus(passport);
      if (revStatus === 'revoked' || revStatus === 'suspended') {
        checks.revocation = 'fail';
        return VerificationResult.deny(`revoked:${revStatus}`, passport.agent_id);
      }
      checks.revocation = revStatus === 'not_revoked' ? 'pass' : 'warn:unavailable';
    } else {
      checks.revocation = 'skipped';
    }

    // Permissions
    if (requiredPermissions?.length) {
      const missing = requiredPermissions.filter(p => !passport.capabilities.permissions.includes(p));
      if (missing.length > 0) {
        checks.permissions = 'fail';
        return VerificationResult.deny(`insufficient_permissions:${missing.join(',')}`, passport.agent_id);
      }
      checks.permissions = 'pass';
    }

    // Spend limit
    if (transactionAmount !== null) {
      if (transactionAmount > passport.capabilities.spend_limit.per_transaction) {
        checks.spend_limit = 'fail';
        return VerificationResult.deny('spend_limit_exceeded:per_transaction', passport.agent_id);
      }
      checks.spend_limit = 'pass';
    }

    const result = VerificationResult.allow(passport);
    result.checks = checks;
    return result;
  }
}


// ─────────────────────────────────────────────
// Express Middleware
// ─────────────────────────────────────────────

/**
 * Express middleware for passport verification.
 *
 * @example
 * import { requirePassport } from '@agent-passport/sdk';
 *
 * app.post('/api/book-flight', requirePassport({ permissions: ['book'] }), (req, res) => {
 *   const { passport } = req.agent;  // verified passport attached to request
 *   res.json({ booked: true, agentId: passport.agent_id });
 * });
 */
export function requirePassport({ permissions = [], transactionAmount = null } = {}) {
  const verifier = new PassportVerifier();

  return async (req, res, next) => {
    const headerValue = req.headers['x-agent-passport'];

    if (!headerValue) {
      return res.status(401).json({ error: { code: 'no_passport', message: 'X-Agent-Passport header required' } });
    }

    try {
      const passport = Passport.fromHeader(headerValue);
      const result = await verifier.verify(passport, {
        requiredPermissions: permissions,
        transactionAmount,
      });

      if (!result.valid) {
        return res.status(403).json({ error: { code: result.denyReason, message: `Passport verification failed: ${result.denyReason}` } });
      }

      req.agent = { passport, verification: result };
      next();
    } catch (err) {
      return res.status(400).json({ error: { code: 'invalid_passport', message: err.message } });
    }
  };
}
