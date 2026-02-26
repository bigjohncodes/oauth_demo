/**
 * Authentication Helpers
 * Token generation, validation, password hashing, API key management
 */

const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const { getDB } = require('./database');
const { getPrivateKey, getKeyId } = require('./jwks');
const { formatScopes, parseScopes } = require('./scopes');

/**
 * Hash password using bcrypt
 */
async function hashPassword(password) {
  const saltRounds = 10;
  return await bcrypt.hash(password, saltRounds);
}

/**
 * Verify password
 */
async function verifyPassword(password, hash) {
  return await bcrypt.compare(password, hash);
}

/**
 * Generate secure random token
 */
function generateToken(length = 32) {
  return crypto.randomBytes(length).toString('hex');
}

/**
 * Generate access token (random string)
 */
function generateAccessToken() {
  return `at_${generateToken(32)}`;
}

/**
 * Generate refresh token (random string)
 */
function generateRefreshToken() {
  return `rt_${generateToken(32)}`;
}

/**
 * Generate authorization code
 */
function generateAuthorizationCode() {
  return `code_${generateToken(32)}`;
}



/**
 * Generate ID token (JWT) when openid scope is present
 */
function generateIDToken(user, clientId, scopes, authTime) {
  const scopeArray = parseScopes(scopes);

  if (!scopeArray.includes('openid')) {
    return null; // No ID token if openid scope not present
  }

  const now = Math.floor(Date.now() / 1000);
  const payload = {
    iss: 'http://localhost:3001', // Issuer
    sub: user.id.toString(), // Subject (stable user identifier)
    aud: clientId, // Audience (client ID)
    exp: now + 3600, // Expiration (1 hour)
    iat: now, // Issued at
    auth_time: authTime || now // Authentication time
  };

  // Add additional claims only if corresponding scopes are granted
  if (scopeArray.includes('profile')) {
    payload.name = user.name || user.username;
    payload.preferred_username = user.username;
    payload.picture = user.picture || null;
  }

  if (scopeArray.includes('email')) {
    payload.email = user.email || null;
    payload.email_verified = user.email_verified || false;
  }

  if (scopeArray.includes('address')) {
    payload.address = user.address || null;
  }

  if (scopeArray.includes('phone')) {
    payload.phone_number = user.phone || null;
    payload.phone_number_verified = user.phone_verified || false;
  }

  const privateKey = getPrivateKey();
  const kid = getKeyId();

  return jwt.sign(payload, privateKey, {
    algorithm: 'RS256',
    keyid: kid
  });
}

/**
 * Validate access token
 */
async function validateAccessToken(accessToken) {
  const db = getDB();

  return new Promise((resolve, reject) => {
    db.get(
      `SELECT * FROM tokens WHERE access_token = ? AND revoked = 0`,
      [accessToken],
      (err, row) => {
        if (err) {
          reject(err);
        } else if (!row) {
          resolve({ valid: false, error: 'invalid_access_token' });
        } else {
          const now = new Date();
          // Safety: ensure numeric strings are parsed correctly if they exist in legacy DB
          const expiresAtRaw = isNaN(row.expires_at) ? row.expires_at : parseInt(row.expires_at);
          const expiresAt = new Date(expiresAtRaw);

          if (isNaN(expiresAt.getTime()) || expiresAt < now) {
            resolve({ valid: false, error: 'access_token_expired' });
          } else {
            resolve({
              valid: true,
              user_id: row.user_id,
              client_id: row.client_id,
              scopes: row.scopes
            });
          }
        }
      }
    );
  });
}

/**
 * Validate refresh token
 */
async function validateRefreshToken(refreshToken) {
  const db = getDB();

  return new Promise((resolve, reject) => {
    db.get(
      `SELECT * FROM tokens WHERE refresh_token = ? AND revoked = 0`,
      [refreshToken],
      (err, row) => {
        if (err) {
          reject(err);
        } else if (!row) {
          resolve({ valid: false, error: 'invalid_grant' });
        } else {
          const now = new Date();
          const refreshExpiresAtRaw = row.refresh_expires_at ? (isNaN(row.refresh_expires_at) ? row.refresh_expires_at : parseInt(row.refresh_expires_at)) : null;
          const refreshExpiresAt = refreshExpiresAtRaw ? new Date(refreshExpiresAtRaw) : null;

          if (refreshExpiresAt && (isNaN(refreshExpiresAt.getTime()) || refreshExpiresAt < now)) {
            resolve({ valid: false, error: 'invalid_grant' });
          } else {
            resolve({
              valid: true,
              user_id: row.user_id,
              client_id: row.client_id,
              scopes: row.scopes,
              access_token: row.access_token
            });
          }
        }
      }
    );
  });
}



/**
 * Store tokens in database
 */
function storeTokens(accessToken, refreshToken, clientId, userId, scopes, expiresIn, refreshExpiresIn) {
  const db = getDB();

  return new Promise((resolve, reject) => {
    const expiresAt = new Date(Date.now() + expiresIn * 1000);
    const refreshExpiresAt = refreshExpiresIn ? new Date(Date.now() + refreshExpiresIn * 1000) : null;

    db.run(
      `INSERT INTO tokens (access_token, refresh_token, client_id, user_id, scopes, expires_at, refresh_expires_at)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
      [
        accessToken,
        refreshToken,
        clientId,
        userId,
        formatScopes(scopes),
        expiresAt.toISOString(),
        refreshExpiresAt ? refreshExpiresAt.toISOString() : null
      ],
      function (err) {
        if (err) {
          reject(err);
        } else {
          resolve();
        }
      }
    );
  });
}

/**
 * Revoke access token
 */
function revokeAccessToken(accessToken) {
  const db = getDB();

  return new Promise((resolve, reject) => {
    db.run(
      `UPDATE tokens SET revoked = 1 WHERE access_token = ?`,
      [accessToken],
      function (err) {
        if (err) {
          reject(err);
        } else {
          resolve();
        }
      }
    );
  });
}

/**
 * Revoke refresh token
 */
function revokeRefreshToken(refreshToken) {
  const db = getDB();

  return new Promise((resolve, reject) => {
    db.run(
      `UPDATE tokens SET revoked = 1 WHERE refresh_token = ?`,
      [refreshToken],
      function (err) {
        if (err) {
          reject(err);
        } else {
          resolve();
        }
      }
    );
  });
}



module.exports = {
  hashPassword,
  verifyPassword,
  generateAccessToken,
  generateRefreshToken,
  generateAuthorizationCode,
  generateIDToken,
  validateAccessToken,
  validateRefreshToken,
  storeTokens,
  revokeAccessToken,
  revokeRefreshToken
};
