/**
 * Secret Rotation Module (Stripe Model)
 * 
 * Implements rolling client secret rotation with grace periods.
 * Allows multiple active secrets per client for zero-downtime updates.
 */

const crypto = require('crypto');
const bcrypt = require('bcrypt');

const SALT_ROUNDS = 10;

/**
 * Generate a cryptographically secure client secret
 */
function generateClientSecret() {
    return `secret_${crypto.randomBytes(32).toString('hex')}`;
}

/**
 * Hash a secret using bcrypt
 */
async function hashSecret(secret) {
    return await bcrypt.hash(secret, SALT_ROUNDS);
}

/**
 * Validate a provided secret against all active secrets for a client
 * 
 * @param {Object} db - SQLite database instance
 * @param {string} clientId - Client ID
 * @param {string} providedSecret - Secret to validate
 * @returns {Promise<boolean>} - True if valid, false otherwise
 */
async function validateSecret(db, clientId, providedSecret) {
    return new Promise((resolve, reject) => {
        const now = new Date().toISOString();

        // Get all active, non-expired secrets for this client
        db.all(
            `SELECT secret_hash FROM client_secrets 
       WHERE client_id = ? 
       AND is_active = 1 
       AND (expires_at IS NULL OR expires_at > ?)
       ORDER BY version DESC`,
            [clientId, now],
            async (err, secrets) => {
                if (err) {
                    return reject(err);
                }

                if (!secrets || secrets.length === 0) {
                    return resolve(false);
                }

                // Check the provided secret against all active secrets
                for (const secretRow of secrets) {
                    try {
                        const isMatch = await bcrypt.compare(providedSecret, secretRow.secret_hash);
                        if (isMatch) {
                            return resolve(true);
                        }
                    } catch (compareErr) {
                        console.error('Error comparing secret:', compareErr);
                    }
                }

                // No match found
                resolve(false);
            }
        );
    });
}

/**
 * Rotate a client's secret
 * 
 * @param {Object} db - SQLite database instance
 * @param {string} clientId - Client ID
 * @param {number} gracePeriodSeconds - Grace period in seconds
 * @returns {Promise<Object>} - { secret: plaintext_secret, version: number }
 */
async function rotateSecret(db, clientId, gracePeriodSeconds) {
    return new Promise(async (resolve, reject) => {
        try {
            // Generate new secret
            const newSecret = generateClientSecret();
            const newSecretHash = await hashSecret(newSecret);

            // Get the current highest version
            db.get(
                `SELECT MAX(version) as max_version FROM client_secrets WHERE client_id = ?`,
                [clientId],
                async (err, row) => {
                    if (err) {
                        return reject(err);
                    }

                    const newVersion = (row?.max_version || 0) + 1;
                    const expiresAt = new Date(Date.now() + (gracePeriodSeconds * 1000)).toISOString();

                    // Mark all current active secrets as expiring
                    db.run(
                        `UPDATE client_secrets 
             SET expires_at = ? 
             WHERE client_id = ? 
             AND is_active = 1 
             AND expires_at IS NULL`,
                        [expiresAt, clientId],
                        (updateErr) => {
                            if (updateErr) {
                                return reject(updateErr);
                            }

                            // Insert the new secret
                            db.run(
                                `INSERT INTO client_secrets (client_id, secret_hash, version, is_active)
                 VALUES (?, ?, ?, 1)`,
                                [clientId, newSecretHash, newVersion],
                                function (insertErr) {
                                    if (insertErr) {
                                        return reject(insertErr);
                                    }

                                    resolve({
                                        secret: newSecret,
                                        version: newVersion,
                                        expires_at: null,
                                        previous_secret_expires_at: expiresAt
                                    });
                                }
                            );
                        }
                    );
                }
            );
        } catch (err) {
            reject(err);
        }
    });
}

/**
 * Cleanup expired secrets
 * 
 * @param {Object} db - SQLite database instance
 * @returns {Promise<number>} - Number of secrets deleted
 */
function cleanupExpiredSecrets(db) {
    return new Promise((resolve, reject) => {
        const now = new Date().toISOString();

        db.run(
            `DELETE FROM client_secrets 
       WHERE expires_at IS NOT NULL 
       AND expires_at < ?`,
            [now],
            function (err) {
                if (err) {
                    return reject(err);
                }
                resolve(this.changes);
            }
        );
    });
}

/**
 * Get active secrets metadata for a client (no plaintext secrets)
 * 
 * @param {Object} db - SQLite database instance
 * @param {string} clientId - Client ID
 * @returns {Promise<Array>} - Array of secret metadata
 */
function getActiveSecrets(db, clientId) {
    return new Promise((resolve, reject) => {
        const now = new Date().toISOString();

        db.all(
            `SELECT version, created_at, expires_at, is_active
       FROM client_secrets 
       WHERE client_id = ? 
       AND is_active = 1 
       AND (expires_at IS NULL OR expires_at > ?)
       ORDER BY version DESC`,
            [clientId, now],
            (err, rows) => {
                if (err) {
                    return reject(err);
                }
                resolve(rows || []);
            }
        );
    });
}

/**
 * Migrate existing client secret to the new table
 * 
 * @param {Object} db - SQLite database instance
 * @param {string} clientId - Client ID
 * @param {string} secretHash - Existing hashed secret
 * @returns {Promise<void>}
 */
function migrateExistingSecret(db, clientId, secretHash) {
    return new Promise((resolve, reject) => {
        db.run(
            `INSERT INTO client_secrets (client_id, secret_hash, version, is_active)
       VALUES (?, ?, 1, 1)`,
            [clientId, secretHash],
            (err) => {
                if (err) {
                    return reject(err);
                }
                resolve();
            }
        );
    });
}

module.exports = {
    generateClientSecret,
    hashSecret,
    validateSecret,
    rotateSecret,
    cleanupExpiredSecrets,
    getActiveSecrets,
    migrateExistingSecret
};
