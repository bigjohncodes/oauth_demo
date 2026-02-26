require('dotenv').config();
const express = require('express');
const fs = require('fs');
const path = require('path');
const axios = require('axios');

const app = express();
const PORT = 3000;

// Validate essential configuration
if (!process.env.CLIENT_ID || !process.env.CLIENT_SECRET) {
  console.warn('[Warning] CLIENT_ID or CLIENT_SECRET not found in .env. Please configure them!');
}

// Mutable secret: starts from .env but updates on rotation
let currentClientSecret = process.env.CLIENT_SECRET;

app.use(express.json());

// Redirect root to login.html
app.get('/', (req, res) => {
  res.redirect('/login.html');
});

// Serve static files
app.use(express.static(__dirname));

// Handle callback route
app.get('/callback', (req, res) => {
  res.sendFile(path.join(__dirname, 'popup-handler.html'));
});

/**
 * GET /api/config - Provide public config to frontend
 */
app.get('/api/config', (req, res) => {
  res.json({
    client_id: process.env.CLIENT_ID || '',
    redirect_uri: process.env.REDIRECT_URI || 'http://localhost:3000/callback',
    api_base: process.env.API_BASE || 'http://localhost:3001'
  });
});

// Proxy endpoint for token exchange (Confidential Client flow)
app.post('/api/token-proxy', async (req, res) => {
  const { code } = req.body;
  const client_id = process.env.CLIENT_ID;
  const client_secret = currentClientSecret;
  const redirect_uri = process.env.REDIRECT_URI || 'http://localhost:3000/callback';
  const api_base = process.env.API_BASE || 'http://localhost:3001';

  console.log(`[Proxy] Exchanging code for tokens. Client: ${client_id}`);

  try {
    const response = await axios.post(`${api_base}/oauth/token`, {
      grant_type: 'authorization_code',
      code,
      client_id,
      client_secret,
      redirect_uri
    });

    console.log('[Proxy] Token exchange successful');
    res.json(response.data);
  } catch (error) {
    const status = error.response ? error.response.status : 500;
    const data = error.response ? error.response.data : { error: 'Internal Server Error' };
    console.error(`[Proxy] Token exchange failed:`, data);
    res.status(status).json(data);
  }
});

// Proxy endpoint for token refresh
app.post('/api/refresh-proxy', async (req, res) => {
  const { refresh_token } = req.body;
  const client_id = process.env.CLIENT_ID;
  const client_secret = currentClientSecret;
  const api_base = process.env.API_BASE || 'http://localhost:3001';

  console.log(`[Proxy] Refreshing tokens for Client: ${client_id}`);

  try {
    const response = await axios.post(`${api_base}/oauth/token`, {
      grant_type: 'refresh_token',
      refresh_token,
      client_id,
      client_secret
    });

    console.log('[Proxy] Token refresh successful');
    res.json(response.data);
  } catch (error) {
    const status = error.response ? error.response.status : 500;
    const data = error.response ? error.response.data : { error: 'Internal Server Error' };
    console.error(`[Proxy] Token refresh failed:`, data);
    res.status(status).json(data);
  }
});

// Proxy endpoint for secret rotation
app.post('/api/rotate-secret-proxy', async (req, res) => {
  const client_id = process.env.CLIENT_ID;
  const client_secret = currentClientSecret;
  const api_base = process.env.API_BASE || 'http://localhost:3001';

  console.log(`[Proxy] Rotating secret for Client: ${client_id}`);

  try {
    const response = await axios.post(`${api_base}/api/clients/${client_id}/rotate-secret`, {
      client_secret
    });

    // Update the in-memory secret to the new one
    currentClientSecret = response.data.new_secret;

    // Persist to .env so Postman and restarts use the new secret
    const envPath = path.join(__dirname, '.env');
    try {
      let envContent = fs.readFileSync(envPath, 'utf8');
      envContent = envContent.replace(
        /^CLIENT_SECRET=.+$/m,
        `CLIENT_SECRET=${response.data.new_secret}`
      );
      fs.writeFileSync(envPath, envContent, 'utf8');
      console.log(`[Proxy] Secret rotated to version ${response.data.version}. .env file updated.`);
    } catch (fileErr) {
      console.error('[Proxy] Secret rotated but failed to update .env:', fileErr.message);
    }

    res.json(response.data);
  } catch (error) {
    const status = error.response ? error.response.status : 500;
    const data = error.response ? error.response.data : { error: 'Internal Server Error' };
    console.error(`[Proxy] Secret rotation failed:`, data);
    res.status(status).json(data);
  }
});

// Proxy endpoint for listing active secrets
app.get('/api/secrets-proxy', async (req, res) => {
  const client_id = process.env.CLIENT_ID;
  const client_secret = currentClientSecret;
  const api_base = process.env.API_BASE || 'http://localhost:3001';

  try {
    const basicAuth = Buffer.from(`${client_id}:${client_secret}`).toString('base64');
    const response = await axios.get(`${api_base}/api/clients/${client_id}/secrets`, {
      headers: { 'Authorization': `Basic ${basicAuth}` }
    });

    res.json(response.data);
  } catch (error) {
    const status = error.response ? error.response.status : 500;
    const data = error.response ? error.response.data : { error: 'Internal Server Error' };
    console.error(`[Proxy] List secrets failed:`, data);
    res.status(status).json(data);
  }
});

app.listen(PORT, () => {
  console.log(`Client server running on http://localhost:${PORT}`);
  console.log(`Open http://localhost:${PORT} in your browser`);
});
