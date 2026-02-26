const sqlite3 = require('sqlite3').verbose();
const path = require('path');
const bcrypt = require('bcrypt');

const dbPath = path.join(__dirname, 'oauth.db');
const db = new sqlite3.Database(dbPath);

async function fixSecrets() {
    console.log('Starting secret fix...');

    db.all('SELECT id, client_id, secret_hash FROM client_secrets', async (err, rows) => {
        if (err) {
            console.error('Error fetching secrets:', err);
            return;
        }

        console.log(`Found ${rows.length} secrets.`);

        for (const row of rows) {
            // Check if it looks like a bcrypt hash (starts with $2b$)
            if (!row.secret_hash.startsWith('$2b$')) {
                console.log(`Fixing secret for client ${row.client_id} (ID: ${row.id})...`);

                try {
                    // It's plaintext, so hash it
                    const hashed = await bcrypt.hash(row.secret_hash, 10);

                    await new Promise((resolve, reject) => {
                        db.run(
                            'UPDATE client_secrets SET secret_hash = ? WHERE id = ?',
                            [hashed, row.id],
                            (updateErr) => {
                                if (updateErr) reject(updateErr);
                                else resolve();
                            }
                        );
                    });
                    console.log(`Fixed secret for client ${row.client_id}`);
                } catch (e) {
                    console.error(`Failed to fix client ${row.client_id}:`, e);
                }
            } else {
                console.log(`Secret for client ${row.client_id} appears to be already hashed.`);
            }
        }

        console.log('Done.');
        db.close();
    });
}

fixSecrets();
