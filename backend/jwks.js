/**
 * JWKS (JSON Web Key Set) Management for OpenID Connect
 * Handles RSA key pair generation and public key exposure
 */

const crypto = require('crypto');
const { generateKeyPairSync } = require('crypto');

let keyPair = null;
let keyId = null;

/**
 * Generate RSA key pair for signing ID tokens
 */
function generateKeyPair() {
  const { publicKey, privateKey } = generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: {
      type: 'spki',
      format: 'pem'
    },
    privateKeyEncoding: {
      type: 'pkcs8',
      format: 'pem'
    }
  });
  
  keyId = crypto.randomBytes(8).toString('hex');
  keyPair = { publicKey, privateKey, keyId };
  
  return keyPair;
}

/**
 * Get current key pair (generate if not exists)
 */
function getKeyPair() {
  if (!keyPair) {
    generateKeyPair();
  }
  return keyPair;
}

/**
 * Get public key in JWK format for JWKS endpoint
 */
function getPublicKeyJWK() {
  const pair = getKeyPair();
  const publicKey = crypto.createPublicKey(pair.publicKey);
  const jwk = publicKey.export({ format: 'jwk' });
  
  return {
    kty: jwk.kty,
    use: 'sig',
    kid: pair.keyId,
    alg: 'RS256',
    n: jwk.n,
    e: jwk.e
  };
}

/**
 * Get JWKS (JSON Web Key Set) for /.well-known/jwks.json endpoint
 */
function getJWKS() {
  return {
    keys: [getPublicKeyJWK()]
  };
}

/**
 * Get private key for signing
 */
function getPrivateKey() {
  return getKeyPair().privateKey;
}

/**
 * Get key ID
 */
function getKeyId() {
  return getKeyPair().keyId;
}

/**
 * Rotate keys (generate new key pair)
 */
function rotateKeys() {
  const oldKeyPair = keyPair;
  generateKeyPair();
  return { old: oldKeyPair, new: keyPair };
}

module.exports = {
  generateKeyPair,
  getKeyPair,
  getPublicKeyJWK,
  getJWKS,
  getPrivateKey,
  getKeyId,
  rotateKeys
};
