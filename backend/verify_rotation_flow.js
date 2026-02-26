const { strict: assert } = require('assert');

const API_BASE = 'http://127.0.0.1:3001';

// Simplify fetch wrapper
async function fetchJSON(url, options = {}) {
    const response = await fetch(url, options);
    const contentType = response.headers.get('content-type');

    let data;
    if (contentType && contentType.includes('application/json')) {
        data = await response.json();
    } else {
        data = await response.text();
    }

    if (!response.ok) {
        const error = new Error(`Request failed with status ${response.status}`);
        error.response = { status: response.status, data };
        throw error;
    }

    return { data, status: response.status };
}

async function runTest() {
    console.log('Starting Secret Rotation Verification...');

    try {
        // 1. Register a new client
        console.log('\n1. Registering new client...');
        const regRes = await fetchJSON(`${API_BASE}/api/clients/register`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                name: 'Rotation Test Client ' + Date.now(),
                redirect_uris: ['http://localhost:3000/callback'],
                allowed_scopes: ['openid', 'profile']
            })
        });

        const clientId = regRes.data.client_id;
        const clientSecret1 = regRes.data.client_secret;
        console.log('Client registered:', clientId);
        console.log('Initial Secret:', clientSecret1);

        // 2. Authenticate with initial secret (Get Token)
        console.log('\n2. Authenticating with initial secret...');
        await getToken(clientId, clientSecret1);
        console.log('Authentication successful with Secret 1');

        // 3. Rotate Secret
        console.log('\n3. Rotating secret...');
        const rotateRes = await fetchJSON(`${API_BASE}/api/clients/${clientId}/rotate-secret`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                client_secret: clientSecret1
            })
        });

        const clientSecret2 = rotateRes.data.new_secret;
        console.log('Secret rotated.');
        console.log('New Secret:', clientSecret2);
        console.log('Previous Secret Expires:', rotateRes.data.previous_secret_expires_at);

        // 4. Authenticate with NEW secret
        console.log('\n4. Authenticating with NEW secret...');
        await getToken(clientId, clientSecret2);
        console.log('Authentication successful with Secret 2');

        // 5. Authenticate with OLD secret (Grace Period)
        console.log('\n5. Authenticating with OLD secret (Grace Period)...');
        await getToken(clientId, clientSecret1);
        console.log('Authentication successful with Secret 1 (Grace Period)');

        // 6. List Secrets
        console.log('\n6. Listing secrets...');
        const secretsRes = await fetchJSON(`${API_BASE}/api/clients/${clientId}/secrets`, {
            method: 'GET',
            headers: {
                'Authorization': `Basic ${Buffer.from(clientId + ':' + clientSecret2).toString('base64')}`
            }
        });
        console.log('Active secrets count:', secretsRes.data.active_secrets.length);
        if (secretsRes.data.active_secrets.length < 2) {
            throw new Error('Should have at least 2 active secrets');
        }

        console.log('\nVerification Passed! ✅');

    } catch (err) {
        console.error('\nVerification Failed ❌');
        if (err.response) {
            console.error('Status:', err.response.status);
            console.error('Data:', JSON.stringify(err.response.data, null, 2));
        } else {
            console.error(err);
        }
    }
}

async function getToken(clientId, clientSecret) {
    // Using a trick: send a request to /oauth/token with an invalid grant type.
    // The server authenticates the client BEFORE checking the grant type.
    // If client auth fails, we get "invalid_client" (401).
    // If client auth succeeds but grant type is bad, we get "unsupported_grant_type" (400) or similar.
    // This verifies the secret works.

    const params = new URLSearchParams();
    params.append('grant_type', 'client_credentials');

    try {
        const credentials = Buffer.from(clientId + ':' + clientSecret).toString('base64');
        await fetchJSON(`${API_BASE}/oauth/token`, {
            method: 'POST',
            headers: {
                'Authorization': `Basic ${credentials}`,
                'Content-Type': 'application/x-www-form-urlencoded'
            },
            body: params
        });
    } catch (err) {
        // If error is "unsupported_grant_type", it means client auth passed!
        if (err.response && err.response.data && err.response.data.error === 'unsupported_grant_type') {
            return;
        }
        // If error is "invalid_client", it failed.
        throw err;
    }
}

runTest();
