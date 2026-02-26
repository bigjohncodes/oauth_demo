/**
 * SQLite Database Setup and Schema
 */

const sqlite3 = require('sqlite3').verbose();
const path = require('path');
const bcrypt = require('bcrypt');

/**
 * Validates migration logic
 */
// ... (I'll just add the require at the top and update the function)

// Wait, replace_file_content is better for small chunks.
// First add require.


let db = null;

/**
 * Initialize database connection
 */
function initDatabase() {
  return new Promise((resolve, reject) => {
    const dbPath = path.join(__dirname, 'oauth.db');
    db = new sqlite3.Database(dbPath, (err) => {
      if (err) {
        reject(err);
      } else {
        console.log('Connected to SQLite database');
        createTables().then(resolve).catch(reject);
      }
    });
  });
}

/**
 * Create database tables
 */
function createTables() {
  return new Promise((resolve, reject) => {
    db.serialize(() => {
      // Clients table
      db.run(`
        CREATE TABLE IF NOT EXISTS clients (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          client_id TEXT UNIQUE NOT NULL,
          client_secret TEXT NOT NULL,
          name TEXT NOT NULL,
          redirect_uris TEXT NOT NULL,
          allowed_scopes TEXT NOT NULL,
          created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        )
      `, (err) => {
        if (err) return reject(err);
      });

      // Users table
      db.run(`
        CREATE TABLE IF NOT EXISTS users (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          username TEXT UNIQUE NOT NULL,
          password_hash TEXT NOT NULL,
          name TEXT,
          email TEXT,
          address TEXT,
          phone TEXT,
          created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        )
      `, (err) => {
        if (err) return reject(err);
      });

      // Scopes table (for scope definitions)
      db.run(`
        CREATE TABLE IF NOT EXISTS scopes (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          name TEXT UNIQUE NOT NULL,
          description TEXT,
          category TEXT,
          is_required INTEGER DEFAULT 0,
          is_default INTEGER DEFAULT 0
        )
      `, (err) => {
        if (err) return reject(err);
      });

      // Consents table
      db.run(`
        CREATE TABLE IF NOT EXISTS consents (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          user_id INTEGER NOT NULL,
          client_id TEXT NOT NULL,
          granted_scopes TEXT NOT NULL,
          expires_at DATETIME,
          created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
          revoked INTEGER DEFAULT 0,
          FOREIGN KEY (user_id) REFERENCES users(id),
          FOREIGN KEY (client_id) REFERENCES clients(client_id),
          UNIQUE(user_id, client_id)
        )
      `, (err) => {
        if (err) return reject(err);
      });

      // Authorization codes table
      db.run(`
        CREATE TABLE IF NOT EXISTS authorization_codes (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          code TEXT UNIQUE NOT NULL,
          client_id TEXT NOT NULL,
          user_id INTEGER NOT NULL,
          scopes TEXT NOT NULL,
          redirect_uri TEXT NOT NULL,
          state TEXT,
          expires_at DATETIME NOT NULL,
          used INTEGER DEFAULT 0,
          created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
          FOREIGN KEY (client_id) REFERENCES clients(client_id),
          FOREIGN KEY (user_id) REFERENCES users(id)
        )
      `, (err) => {
        if (err) return reject(err);
      });

      // Tokens table
      db.run(`
        CREATE TABLE IF NOT EXISTS tokens (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          access_token TEXT UNIQUE NOT NULL,
          refresh_token TEXT UNIQUE,
          client_id TEXT NOT NULL,
          user_id INTEGER NOT NULL,
          scopes TEXT NOT NULL,
          expires_at DATETIME NOT NULL,
          refresh_expires_at DATETIME,
          revoked INTEGER DEFAULT 0,
          created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
          FOREIGN KEY (client_id) REFERENCES clients(client_id),
          FOREIGN KEY (user_id) REFERENCES users(id)
        )
      `, (err) => {
        if (err) return reject(err);
      });

      // Client secrets table (for rolling secret rotation)
      db.run(`
        CREATE TABLE IF NOT EXISTS client_secrets (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          client_id TEXT NOT NULL,
          secret_hash TEXT NOT NULL,
          version INTEGER NOT NULL,
          created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
          expires_at DATETIME,
          is_active INTEGER DEFAULT 1,
          FOREIGN KEY (client_id) REFERENCES clients(client_id)
        )
      `, (err) => {
        if (err) return reject(err);
      });

      // API keys table
      db.run(`
        CREATE TABLE IF NOT EXISTS api_keys (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          api_key_hash TEXT UNIQUE NOT NULL,
          user_id INTEGER NOT NULL,
          client_id TEXT NOT NULL,
          scopes TEXT NOT NULL,
          created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
          expires_at DATETIME NOT NULL,
          last_used_at DATETIME,
          is_active INTEGER DEFAULT 1,
          FOREIGN KEY (client_id) REFERENCES clients(client_id),
          FOREIGN KEY (user_id) REFERENCES users(id)
        )
      `, (err) => {
        if (err) {
          reject(err);
        } else {
          console.log('Database tables created successfully');
          // Run migration after tables are created
          migrateExistingSecrets().then(() => {
            resolve();
          }).catch(reject);
        }
      });
    });
  });
}

/**
 * Get database instance
 */
function getDB() {
  return db;
}

/**
 * Close database connection
 */
function closeDatabase() {
  return new Promise((resolve, reject) => {
    if (db) {
      db.close((err) => {
        if (err) {
          reject(err);
        } else {
          console.log('Database connection closed');
          resolve();
        }
      });
    } else {
      resolve();
    }
  });
}

/**
 * Migrate existing client secrets to the new client_secrets table
 */
function migrateExistingSecrets() {
  return new Promise(async (resolve, reject) => {
    // Check if migration is needed
    db.get('SELECT COUNT(*) as count FROM client_secrets', (err, row) => {
      if (err) return reject(err);

      // If client_secrets already has data, skip migration
      if (row.count > 0) {
        console.log('Client secrets already migrated');
        return resolve();
      }

      // Get all clients with secrets
      db.all('SELECT client_id, client_secret FROM clients', async (err, clients) => {
        if (err) return reject(err);

        if (!clients || clients.length === 0) {
          console.log('No clients to migrate');
          return resolve();
        }

        console.log(`Migrating ${clients.length} client secret(s) to new table...`);

        // Use for...of instead of forEach to properly handle async/await
        for (const client of clients) {
          try {
            const hashedSecret = await bcrypt.hash(client.client_secret, 10);
            await new Promise((resolveInsert, rejectInsert) => {
              db.run(
                `INSERT INTO client_secrets (client_id, secret_hash, version, is_active)
                 VALUES (?, ?, 1, 1)`,
                [client.client_id, hashedSecret],
                (err) => {
                  if (err) {
                    console.error(`Failed to migrate secret for client ${client.client_id}:`, err);
                    rejectInsert(err);
                  } else {
                    resolveInsert();
                  }
                }
              );
            });
          } catch (err) {
            console.error(`Failed to hash/migrate secret for client ${client.client_id}:`, err);
          }
        }

        console.log('Client secrets migration completed');
        resolve();
      });
    });
  });
}

module.exports = {
  initDatabase,
  getDB,
  closeDatabase
};
