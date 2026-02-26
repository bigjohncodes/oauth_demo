/**
 * OAuth 2.0 Provider Server with OpenID Connect Support
 * Implements Google's authentication pattern: OAuth OR API key (OAuth takes priority)
 */

require('dotenv').config();
const express = require('express');
const bodyParser = require('body-parser');
const path = require('path');
const cors = require('cors');
const crypto = require('crypto');
const cookieParser = require('cookie-parser');
const { initDatabase, getDB } = require('./database');
const {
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
} = require('./auth');

const {
  parseScopes,
  formatScopes,
  validateScopes,
  intersectScopes,
  getScopeDescriptions,
  validateOpenIDConnectScopes,
  getAvailableScopes,
  SCOPES
} = require('./scopes');
const { getJWKS } = require('./jwks');
const {
  validateSecret,
  rotateSecret,
  cleanupExpiredSecrets,
  getActiveSecrets
} = require('./secret_rotation');

const app = express();
const PORT = process.env.PORT || 3001;

// Expiration settings from environment variables
const AUTH_CODE_EXPIRES_IN = parseInt(process.env.AUTH_CODE_EXPIRES_IN) || 600;
const ACCESS_TOKEN_EXPIRES_IN = parseInt(process.env.ACCESS_TOKEN_EXPIRES_IN) || 3600;
const REFRESH_TOKEN_EXPIRES_IN = parseInt(process.env.REFRESH_TOKEN_EXPIRES_IN) || 15552000;
const API_KEY_EXPIRES_IN_DAYS = parseInt(process.env.API_KEY_EXPIRES_IN_DAYS) || 60;
const SECRET_ROTATION_GRACE_PERIOD = parseInt(process.env.SECRET_ROTATION_GRACE_PERIOD_SECONDS) || 86400;

// Middleware
app.use(cors());
app.use(bodyParser.json());
app.use(bodyParser.urlencoded({ extended: true }));
app.use(cookieParser());

// Session storage (in-memory for demo)
const sessions = {};

// Serve static files from public directory
app.use(express.static(path.join(__dirname, 'public')));

/**
 * Google-style authentication middleware (OAuth OR API key)
 * OAuth token takes priority if both provided
 */
/**
 * OAuth authentication middleware
 * Uses standard Bearer token authentication
 */
async function authenticateToken(req, res, next) {
  const authHeader = req.headers['authorization'];

  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return res.status(401).json({
      error: 'unauthorized',
      error_description: 'Bearer access token is required'
    });
  }

  const accessToken = authHeader.split(' ')[1];
  const validation = await validateAccessToken(accessToken);

  if (validation.valid) {
    req.user = {
      user_id: validation.user_id,
      client_id: validation.client_id,
      scopes: parseScopes(validation.scopes),
      credential_type: 'access_token'
    };
    return next();
  }

  return res.status(401).json({
    error: validation.error === 'access_token_expired' ? 'access_token_expired' : 'invalid_access_token',
    error_description: validation.error === 'access_token_expired' ? 'Access token has expired' : 'Invalid access token'
  });
}



/**
 * Scope requirement middleware
 */
function requireScope(scope) {
  return (req, res, next) => {
    if (!req.user || !req.user.scopes) {
      return res.status(403).json({
        error: 'insufficient_scope',
        error_description: `The request requires the '${scope}' scope`
      });
    }

    if (!req.user.scopes.includes(scope)) {
      return res.status(403).json({
        error: 'insufficient_scope',
        error_description: `The request requires the '${scope}' scope`
      });
    }

    next();
  };
}

// ==================== OAuth Endpoints ====================

/**
 * GET /oauth/authorize - Authorization endpoint
 */
app.get('/oauth/authorize', async (req, res) => {
  const { client_id, redirect_uri, response_type, scope, state } = req.query;

  // Validate required parameters
  if (!client_id || !redirect_uri || !response_type) {
    return res.status(400).send(`
      <!DOCTYPE html>
      <html>
      <head><title>Auth Error - DemoOAuth</title></head>
      <body style="font-family: Arial, sans-serif; padding: 20px;">
        <h2 style="color: #d32f2f;">Invalid Request</h2>
        <p>Missing required parameters: client_id, redirect_uri, or response_type.</p>
        <p style="color: #666; font-size: 0.9em;">RFC 6749 requires these parameters for authorization requests.</p>
      </body>
      </html>
    `);
  }

  if (response_type !== 'code') {
    return res.status(400).send(`
      <!DOCTYPE html>
      <html>
      <head><title>Auth Error - DemoOAuth</title></head>
      <body style="font-family: Arial, sans-serif; padding: 20px;">
        <h2 style="color: #d32f2f;">Unsupported Response Type</h2>
        <p>Only <code>response_type=code</code> is supported.</p>
      </body>
      </html>
    `);
  }

  const db = getDB();

  // Validate client
  db.get('SELECT * FROM clients WHERE client_id = ?', [client_id], async (err, client) => {
    if (err || !client) {
      return res.status(401).send(`
        <!DOCTYPE html>
        <html>
        <head><title>Auth Error - DemoOAuth</title></head>
        <body style="font-family: Arial, sans-serif; padding: 20px;">
          <h2 style="color: #d32f2f;">Invalid Client</h2>
          <p>The <code>client_id</code> provided is invalid or not registered.</p>
        </body>
        </html>
      `);
    }

    // Validate redirect URI (exact match)
    const redirectUris = JSON.parse(client.redirect_uris);
    if (!redirectUris.includes(redirect_uri)) {
      return res.status(400).send(`
        <!DOCTYPE html>
        <html>
        <head><title>Auth Error - DemoOAuth</title></head>
        <body style="font-family: Arial, sans-serif; padding: 20px;">
          <h2 style="color: #d32f2f;">Redirect URI Mismatch</h2>
          <p>The redirect URI provided does not match any registered redirect URIs for this client.</p>
          <div style="background: #f5f5f5; padding: 10px; margin-top: 10px; border-radius: 4px;">
            <strong>Provided:</strong> <code>${redirect_uri}</code>
          </div>
        </body>
        </html>
      `);
    }

    // Parse and validate scopes
    const requestedScopes = scope ? parseScopes(scope) : [];
    const availableScopes = getAvailableScopes();
    const scopeValidation = validateScopes(requestedScopes, availableScopes);

    if (!scopeValidation.valid) {
      return res.redirect(`${redirect_uri}?error=invalid_scope&error_description=Invalid scopes: ${scopeValidation.invalid.join(', ')}`);
    }

    // Validate OpenID Connect scope requirements
    const oidcValidation = validateOpenIDConnectScopes(requestedScopes);
    if (!oidcValidation.valid) {
      return res.redirect(`${redirect_uri}?error=${oidcValidation.error}&error_description=${oidcValidation.error_description}`);
    }

    // Intersect with client's allowed scopes
    const clientAllowedScopes = parseScopes(client.allowed_scopes);
    const grantedScopes = intersectScopes(requestedScopes, clientAllowedScopes);

    if (grantedScopes.length === 0) {
      return res.redirect(`${redirect_uri}?error=invalid_scope&error_description=No valid scopes requested`);
    }

    // Check if user is logged in (session)
    const sessionId = req.query.session_id || req.cookies?.session_id;
    let userId = null;

    if (sessionId && sessions[sessionId]) {
      userId = sessions[sessionId].userId;
    }

    // Smart flow based on user state
    if (!userId) {
      // User not logged in - show login page
      return res.send(`
        <!DOCTYPE html>
        <html>
        <head>
          <title>Login - DemoOAuth</title>
          <style>
            body { font-family: Arial, sans-serif; max-width: 400px; margin: 50px auto; padding: 20px; }
            input { width: 100%; padding: 10px; margin: 10px 0; box-sizing: border-box; }
            button { width: 100%; padding: 10px; background: #4285f4; color: white; border: none; cursor: pointer; }
            button:hover { background: #357ae8; }
          </style>
        </head>
        <body>
          <h2>Login to DemoOAuth</h2>
          <form method="POST" action="/oauth/login" autocomplete="off" id="login-form">
            <!-- Hidden dummy fields to trick Chrome autofill -->
            <input type="text" style="position: absolute; top: -9999px;" tabindex="-1" autocomplete="off">
            <input type="password" style="position: absolute; top: -9999px;" tabindex="-1" autocomplete="off">
            
            <input type="hidden" name="client_id" value="${client_id}">
            <input type="hidden" name="redirect_uri" value="${redirect_uri}">
            <input type="hidden" name="response_type" value="${response_type}">
            <input type="hidden" name="scope" value="${scope || ''}">
            <input type="hidden" name="state" value="${state || ''}">
            <input type="text" id="usr-${Date.now()}" data-name="username" placeholder="Username" required autocomplete="off" readonly>
            <input type="text" id="pwd-${Date.now()}" data-name="password" placeholder="Password" required autocomplete="off" readonly>
            <button type="submit">Login</button>
          </form>
          <script>
            (function() {
              const form = document.getElementById('login-form');
              const usernameField = form.querySelector('[data-name="username"]');
              const passwordField = form.querySelector('[data-name="password"]');
              
              // Remove readonly after a delay
              setTimeout(() => {
                usernameField.removeAttribute('readonly');
                passwordField.removeAttribute('readonly');
                passwordField.type = 'password';
              }, 100);
              
              // Add name attributes only on focus to avoid Chrome detection
              usernameField.addEventListener('focus', function() {
                this.setAttribute('name', 'username');
                this.removeAttribute('readonly');
              });
              
              passwordField.addEventListener('focus', function() {
                this.setAttribute('name', 'password');
                this.type = 'password';
                this.removeAttribute('readonly');
              });
              
              // Ensure name attributes are set before submit
              form.addEventListener('submit', function(e) {
                usernameField.setAttribute('name', 'username');
                passwordField.setAttribute('name', 'password');
                passwordField.type = 'password';
              });
            })();
          </script>
        </body>
        </html>
      `);
    }

    // User is logged in - check consent
    db.get(
      'SELECT * FROM consents WHERE user_id = ? AND client_id = ? AND revoked = 0',
      [userId, client_id],
      (err, consent) => {
        if (err) {
          return res.redirect(`${redirect_uri}?error=server_error&error_description=Database error`);
        }

        // Check if consent exists and is valid
        if (consent) {
          const consentScopes = parseScopes(consent.granted_scopes);
          const hasAllScopes = grantedScopes.every(s => consentScopes.includes(s));
          const consentExpired = consent.expires_at && new Date(consent.expires_at) < new Date();

          if (hasAllScopes && !consentExpired) {
            // Already consented - skip consent screen, generate code immediately
            return generateAuthorizationCodeAndRedirect(userId, client_id, redirect_uri, grantedScopes, state, res);
          }
        }

        // Show consent screen
        const scopeDescriptions = getScopeDescriptions(grantedScopes);
        const scopeList = scopeDescriptions.map(s => `
          <div style="margin: 10px 0; padding: 10px; border: 1px solid #ddd; border-radius: 4px;">
            <strong>${s.name}</strong>
            <p style="margin: 5px 0; color: #666;">${s.description}</p>
            ${s.note ? `<p style="margin: 5px 0; font-size: 0.9em; color: #888;">${s.note}</p>` : ''}
          </div>
        `).join('');

        return res.send(`
          <!DOCTYPE html>
          <html>
          <head>
            <title>Authorize Application - DemoOAuth</title>
            <style>
              body { font-family: Arial, sans-serif; max-width: 600px; margin: 50px auto; padding: 20px; }
              button { padding: 10px 20px; margin: 5px; cursor: pointer; }
              .approve { background: #4285f4; color: white; border: none; }
              .deny { background: #ea4335; color: white; border: none; }
            </style>
          </head>
          <body>
            <h2>Authorize Application</h2>
            <p><strong>${client.name}</strong> is requesting access to:</p>
            ${scopeList}
            <form method="POST" action="/oauth/consent" style="margin-top: 20px;">
              <input type="hidden" name="client_id" value="${client_id}">
              <input type="hidden" name="redirect_uri" value="${redirect_uri}">
              <input type="hidden" name="scope" value="${formatScopes(grantedScopes)}">
              <input type="hidden" name="state" value="${state || ''}">
              <input type="hidden" name="user_id" value="${userId}">
              <button type="submit" name="action" value="approve" class="approve">Approve</button>
              <button type="submit" name="action" value="deny" class="deny">Deny</button>
            </form>
          </body>
          </html>
        `);
      }
    );
  });
});

/**
 * GET /oauth/logout - Handle logout (Single Sign-Out)
 */
app.get('/oauth/logout', (req, res) => {
  const { post_logout_redirect_uri } = req.query;

  // Clear the session cookie
  res.clearCookie('session_id');

  // Also remove from server-side memory
  const sessionId = req.cookies?.session_id || req.query.session_id;
  if (sessionId && sessions[sessionId]) {
    delete sessions[sessionId];
  }

  if (post_logout_redirect_uri) {
    res.redirect(post_logout_redirect_uri);
  } else {
    res.send(`
      <!DOCTYPE html>
      <html>
      <head>
        <title>Logged Out</title>
        <style>
          body { font-family: 'Inter', sans-serif; display: flex; justify-content: center; align-items: center; height: 100vh; margin: 0; background: #f8f9fa; }
          .card { background: white; padding: 40px; border-radius: 8px; box-shadow: 0 1px 3px rgba(0,0,0,0.1); text-align: center; }
          h1 { color: #4285f4; margin-bottom: 10px; }
          p { color: #5f6368; }
        </style>
      </head>
      <body>
        <div class="card">
          <h1>Logged Out</h1>
          <p>You have been successfully signed out of the Identity Provider.</p>
        </div>
      </body>
      </html>
    `);
  }
});

/**
 * POST /oauth/login - Handle login
 */
app.post('/oauth/login', async (req, res) => {
  const { username, password, client_id, redirect_uri, response_type, scope, state } = req.body;

  if (!username || !password) {
    return res.status(400).send('Username and password required');
  }

  const db = getDB();

  db.get('SELECT * FROM users WHERE username = ?', [username], async (err, user) => {
    if (err || !user) {
      return res.status(401).send('Invalid credentials');
    }

    const isValid = await verifyPassword(password, user.password_hash);
    if (!isValid) {
      return res.status(401).send('Invalid credentials');
    }

    // Create session
    const sessionId = crypto.randomBytes(32).toString('hex');
    sessions[sessionId] = { userId: user.id, createdAt: new Date() };

    // Set persistent session cookie (expires in 24 hours)
    res.cookie('session_id', sessionId, {
      httpOnly: true,
      secure: false, // Set to true if using HTTPS
      maxAge: 24 * 60 * 60 * 1000, // 24 hours
      sameSite: 'lax'
    });

    // Redirect back to authorize
    const params = new URLSearchParams({
      client_id,
      redirect_uri,
      response_type
    });
    if (scope) params.append('scope', scope);
    if (state) params.append('state', state);

    res.redirect(`/oauth/authorize?${params.toString()}`);
  });
});

/**
 * POST /oauth/consent - Handle consent
 */
app.post('/oauth/consent', async (req, res) => {
  const { action, client_id, redirect_uri, scope, state, user_id } = req.body;

  if (action === 'deny') {
    return res.redirect(`${redirect_uri}?error=access_denied&error_description=User denied authorization`);
  }

  // Store consent
  const db = getDB();
  const scopes = parseScopes(scope);
  const expiresAt = new Date(Date.now() + 90 * 24 * 60 * 60 * 1000); // 90 days

  db.run(
    `INSERT OR REPLACE INTO consents (user_id, client_id, granted_scopes, expires_at, revoked)
     VALUES (?, ?, ?, ?, 0)`,
    [user_id, client_id, formatScopes(scopes), expiresAt],
    (err) => {
      if (err) {
        return res.redirect(`${redirect_uri}?error=server_error&error_description=Database error`);
      }

      // Generate authorization code and redirect
      generateAuthorizationCodeAndRedirect(user_id, client_id, redirect_uri, scopes, state, res);
    }
  );
});

/**
 * Generate authorization code and redirect
 */
function generateAuthorizationCodeAndRedirect(userId, clientId, redirectUri, scopes, state, res) {
  const db = getDB();
  const code = generateAuthorizationCode();
  const expiresAt = new Date(Date.now() + AUTH_CODE_EXPIRES_IN * 1000);

  db.run(
    `INSERT INTO authorization_codes (code, client_id, user_id, scopes, redirect_uri, state, expires_at)
     VALUES (?, ?, ?, ?, ?, ?, ?)`,
    [code, clientId, userId, formatScopes(scopes), redirectUri, state || null, expiresAt],
    (err) => {
      if (err) {
        return res.redirect(`${redirectUri}?error=server_error&error_description=Database error`);
      }

      const params = new URLSearchParams({ code });
      if (state) params.append('state', state);
      res.redirect(`${redirectUri}?${params.toString()}`);
    }
  );
}

/**
 * POST /oauth/token - Token endpoint
 */
app.post('/oauth/token', async (req, res) => {
  let { grant_type, code, redirect_uri, client_id, client_secret, refresh_token } = req.body;

  // Support Basic Authentication for client credentials
  const authHeader = req.headers['authorization'];
  if (authHeader && authHeader.startsWith('Basic ') && !client_id) {
    try {
      const base64Credentials = authHeader.split(' ')[1];
      const credentials = Buffer.from(base64Credentials, 'base64').toString('ascii');
      const [id, secret] = credentials.split(':');
      client_id = id;
      client_secret = secret;
    } catch (e) {
      // Ignore parsing errors, fall back to body
    }
  }

  if (!grant_type) {
    return res.status(400).json({
      error: 'invalid_request',
      error_description: 'Missing grant_type'
    });
  }

  const db = getDB();

  if (grant_type === 'authorization_code') {
    // Validate client exists
    db.get('SELECT * FROM clients WHERE client_id = ?', [client_id], async (err, client) => {
      if (err || !client) {
        return res.status(401).json({
          error: 'invalid_client',
          error_description: 'Invalid client credentials'
        });
      }

      // Validate client secret using multi-secret validation
      const secretValid = await validateSecret(db, client_id, client_secret);
      if (!secretValid) {
        return res.status(401).json({
          error: 'invalid_client',
          error_description: 'Invalid client credentials'
        });
      }

      if (!code || !redirect_uri) {
        return res.status(400).json({
          error: 'invalid_request',
          error_description: 'Missing code or redirect_uri'
        });
      }

      // Validate authorization code
      db.get(
        'SELECT * FROM authorization_codes WHERE code = ? AND used = 0',
        [code],
        async (err, authCode) => {
          if (err || !authCode) {
            return res.status(400).json({
              error: 'invalid_grant',
              error_description: 'Invalid or already used authorization code'
            });
          }

          // Check expiration
          if (new Date(authCode.expires_at) < new Date()) {
            return res.status(400).json({
              error: 'invalid_grant',
              error_description: 'Authorization code has expired'
            });
          }

          // Validate redirect URI matches
          if (authCode.redirect_uri !== redirect_uri) {
            return res.status(400).json({
              error: 'invalid_request',
              error_description: 'redirect_uri_mismatch'
            });
          }

          // Mark code as used
          db.run('UPDATE authorization_codes SET used = 1 WHERE code = ?', [code]);

          // Generate tokens
          const accessToken = generateAccessToken();
          const refreshToken = generateRefreshToken();
          const scopes = parseScopes(authCode.scopes);
          const expiresIn = ACCESS_TOKEN_EXPIRES_IN;
          const refreshExpiresIn = REFRESH_TOKEN_EXPIRES_IN;

          // Store tokens
          await storeTokens(accessToken, refreshToken, client_id, authCode.user_id, scopes, expiresIn, refreshExpiresIn);

          // Get user for ID token
          db.get('SELECT * FROM users WHERE id = ?', [authCode.user_id], (err, user) => {
            if (err) {
              return res.status(500).json({ error: 'server_error' });
            }

            // Generate ID token if openid scope present
            let idToken = null;
            if (scopes.includes('openid')) {
              try {
                idToken = generateIDToken(user, client_id, formatScopes(scopes), Math.floor(Date.now() / 1000));
              } catch (tokenErr) {
                console.error('ID Token generation failed:', tokenErr);
                // Continue without ID token if it fails, or handle as error
              }
            }

            const response = {
              access_token: accessToken,
              token_type: 'Bearer',
              expires_in: expiresIn,
              refresh_token: refreshToken,
              scope: formatScopes(scopes)
            };

            if (idToken) {
              response.id_token = idToken;
            }

            res.json(response);
          });
        }
      );
    });
  } else if (grant_type === 'refresh_token') {
    // Validate client exists
    db.get('SELECT * FROM clients WHERE client_id = ?', [client_id], async (err, client) => {
      if (err || !client) {
        return res.status(401).json({
          error: 'invalid_client',
          error_description: 'Invalid client credentials'
        });
      }

      // Validate client secret using multi-secret validation
      const secretValid = await validateSecret(db, client_id, client_secret);
      if (!secretValid) {
        return res.status(401).json({
          error: 'invalid_client',
          error_description: 'Invalid client credentials'
        });
      }

      if (!refresh_token) {
        return res.status(400).json({
          error: 'invalid_request',
          error_description: 'Missing refresh_token'
        });
      }

      // Validate refresh token
      const validation = await validateRefreshToken(refresh_token);

      if (!validation.valid) {
        return res.status(400).json({
          error: validation.error,
          error_description: 'Invalid or expired refresh token'
        });
      }

      // Revoke old tokens
      await revokeAccessToken(validation.access_token);

      // Generate new tokens
      const accessToken = generateAccessToken();
      const newRefreshToken = generateRefreshToken();
      const scopes = parseScopes(validation.scopes);
      const expiresIn = ACCESS_TOKEN_EXPIRES_IN;
      const refreshExpiresIn = REFRESH_TOKEN_EXPIRES_IN;

      // Store new tokens
      await storeTokens(accessToken, newRefreshToken, client_id, validation.user_id, scopes, expiresIn, refreshExpiresIn);

      // Get user for ID token
      db.get('SELECT * FROM users WHERE id = ?', [validation.user_id], (err, user) => {
        if (err) {
          return res.status(500).json({ error: 'server_error' });
        }

        // Generate ID token if openid scope present
        const idToken = scopes.includes('openid')
          ? generateIDToken(user, client_id, formatScopes(scopes), Math.floor(Date.now() / 1000))
          : null;

        const response = {
          access_token: accessToken,
          token_type: 'Bearer',
          expires_in: expiresIn,
          refresh_token: newRefreshToken,
          scope: formatScopes(scopes)
        };

        if (idToken) {
          response.id_token = idToken;
        }

        res.json(response);
      });
    });
  } else {
    return res.status(400).json({
      error: 'unsupported_grant_type',
      error_description: 'Grant type not supported'
    });
  }
});

// ==================== Client Registration ====================

/**
 * POST /api/clients/register - Register new OAuth client
 */
app.post('/api/clients/register', async (req, res) => {
  const { name, redirect_uris, allowed_scopes } = req.body;

  if (!name || !redirect_uris || !Array.isArray(redirect_uris) || redirect_uris.length === 0) {
    return res.status(400).json({
      error: 'invalid_request',
      error_description: 'Missing required fields: name, redirect_uris (array)'
    });
  }

  const db = getDB();
  const clientId = `client_${crypto.randomBytes(16).toString('hex')}`;
  const clientSecret = `secret_${crypto.randomBytes(32).toString('hex')}`;

  // Default allowed scopes if not provided
  const scopes = allowed_scopes && Array.isArray(allowed_scopes)
    ? allowed_scopes
    : getAvailableScopes();

  const scopeValidation = validateScopes(scopes, getAvailableScopes());
  if (!scopeValidation.valid) {
    return res.status(400).json({
      error: 'invalid_scope',
      error_description: `Invalid scopes: ${scopeValidation.invalid.join(', ')}`
    });
  }

  db.get('SELECT id FROM clients WHERE name = ?', [name], (err, existing) => {
    if (err) {
      return res.status(500).json({
        error: 'server_error',
        error_description: 'Failed to verify application name'
      });
    }

    if (existing) {
      return res.status(409).json({
        error: 'invalid_request',
        error_description: 'An application with this name already exists'
      });
    }

    db.run(
      `INSERT INTO clients (client_id, client_secret, name, redirect_uris, allowed_scopes)
       VALUES (?, ?, ?, ?, ?)`,
      [clientId, clientSecret, name, JSON.stringify(redirect_uris), formatScopes(scopes)],
      async function (err) {
        if (err) {
          return res.status(500).json({
            error: 'server_error',
            error_description: 'Failed to register client'
          });
        }

        // Also create the initial secret in client_secrets table
        const { hashSecret } = require('./secret_rotation');
        const secretHash = await hashSecret(clientSecret);

        db.run(
          `INSERT INTO client_secrets (client_id, secret_hash, version, is_active)
           VALUES (?, ?, 1, 1)`,
          [clientId, secretHash],
          (secretErr) => {
            if (secretErr) {
              console.error('Failed to create initial secret in client_secrets:', secretErr);
            }

            res.json({
              client_id: clientId,
              client_secret: clientSecret,
              name,
              redirect_uris,
              allowed_scopes: scopes,
              created_at: new Date().toISOString()
            });
          }
        );
      }
    );
  });
});

/**
 * POST /api/clients/:client_id/rotate-secret - Rotate client secret
 * Requires authentication with current secret
 */
app.post('/api/clients/:client_id/rotate-secret', async (req, res) => {
  const { client_id } = req.params;
  const { client_secret } = req.body;

  if (!client_secret) {
    return res.status(400).json({
      error: 'invalid_request',
      error_description: 'Missing client_secret for authentication'
    });
  }

  const db = getDB();

  // Verify client exists
  db.get('SELECT * FROM clients WHERE client_id = ?', [client_id], async (err, client) => {
    if (err || !client) {
      return res.status(404).json({
        error: 'invalid_client',
        error_description: 'Client not found'
      });
    }

    // Authenticate with current secret
    const secretValid = await validateSecret(db, client_id, client_secret);
    if (!secretValid) {
      return res.status(401).json({
        error: 'invalid_client',
        error_description: 'Invalid client credentials'
      });
    }

    try {
      // Rotate the secret
      const result = await rotateSecret(db, client_id, SECRET_ROTATION_GRACE_PERIOD);

      res.json({
        message: 'Secret rotated successfully',
        client_id,
        new_secret: result.secret,
        version: result.version,
        previous_secret_expires_at: result.previous_secret_expires_at,
        grace_period_seconds: SECRET_ROTATION_GRACE_PERIOD
      });
    } catch (rotateErr) {
      console.error('Secret rotation failed:', rotateErr);
      res.status(500).json({
        error: 'server_error',
        error_description: 'Failed to rotate secret'
      });
    }
  });
});

/**
 * GET /api/clients/:client_id/secrets - List active secrets (metadata only)
 * Requires authentication with current secret
 */
app.get('/api/clients/:client_id/secrets', async (req, res) => {
  const { client_id } = req.params;
  const authHeader = req.headers['authorization'];

  if (!authHeader || !authHeader.startsWith('Basic ')) {
    return res.status(401).json({
      error: 'unauthorized',
      error_description: 'Missing or invalid authorization header'
    });
  }

  try {
    const base64Credentials = authHeader.split(' ')[1];
    const credentials = Buffer.from(base64Credentials, 'base64').toString('ascii');
    const [id, secret] = credentials.split(':');

    if (id !== client_id) {
      return res.status(401).json({
        error: 'invalid_client',
        error_description: 'Client ID mismatch'
      });
    }

    const db = getDB();

    // Verify client exists
    const client = await new Promise((resolve, reject) => {
      db.get('SELECT * FROM clients WHERE client_id = ?', [client_id], (err, row) => {
        if (err) reject(err);
        else resolve(row);
      });
    });

    if (!client) {
      return res.status(404).json({
        error: 'invalid_client',
        error_description: 'Client not found'
      });
    }

    // Authenticate
    const secretValid = await validateSecret(db, client_id, secret);
    if (!secretValid) {
      return res.status(401).json({
        error: 'invalid_client',
        error_description: 'Invalid client credentials'
      });
    }

    // Get active secrets metadata
    const secrets = await getActiveSecrets(db, client_id);

    res.json({
      client_id,
      active_secrets: secrets.map(s => ({
        version: s.version,
        created_at: s.created_at,
        expires_at: s.expires_at,
        status: s.expires_at ? 'expiring' : 'active'
      }))
    });
  } catch (err) {
    console.error('Failed to list secrets:', err);
    res.status(500).json({
      error: 'server_error',
      error_description: 'Failed to retrieve secrets'
    });
  }
});
// ==================== User Management (Admin) ====================

/**
 * POST /api/admin/users/register - Register new user (Admin/Console)
 */
app.post('/api/admin/users/register', async (req, res) => {
  const { username, password, name, email, address, phone } = req.body;

  if (!username || !password) {
    return res.status(400).json({
      error: 'invalid_request',
      error_description: 'Username and password are required'
    });
  }

  const db = getDB();
  const passwordHash = await hashPassword(password);

  db.run(
    `INSERT INTO users (username, password_hash, name, email, address, phone)
     VALUES (?, ?, ?, ?, ?, ?)`,
    [username, passwordHash, name || null, email || null, address || null, phone || null],
    function (err) {
      if (err) {
        if (err.message.includes('UNIQUE constraint failed')) {
          return res.status(409).json({
            error: 'invalid_request',
            error_description: 'Username already exists'
          });
        }
        return res.status(500).json({
          error: 'server_error',
          error_description: 'Failed to create user'
        });
      }

      res.status(201).json({
        id: this.lastID,
        username,
        name,
        email,
        created_at: new Date().toISOString()
      });
    }
  );
});

/**
 * GET /api/admin/users - List all users
 */
app.get('/api/admin/users', (req, res) => {
  const db = getDB();
  db.all('SELECT id, username, name, email, created_at FROM users ORDER BY created_at DESC', (err, users) => {
    if (err) {
      return res.status(500).json({
        error: 'server_error',
        error_description: 'Failed to fetch users'
      });
    }
    res.json(users);
  });
});


// ==================== Protected API Endpoints ====================

/**
 * GET /api/user/profile - Requires profile scope
 */
app.get('/api/user/profile', authenticateToken, requireScope('profile'), (req, res) => {
  const db = getDB();

  db.get('SELECT id, username, name FROM users WHERE id = ?', [req.user.user_id], (err, user) => {
    if (err || !user) {
      return res.status(404).json({ error: 'user_not_found' });
    }

    res.json({
      id: user.id,
      username: user.username,
      name: user.name || user.username,
      credential_type: req.user.credential_type
    });
  });
});

/**
 * GET /api/user/email - Requires email scope
 */
app.get('/api/user/email', authenticateToken, requireScope('email'), (req, res) => {
  const db = getDB();

  db.get('SELECT id, username, email FROM users WHERE id = ?', [req.user.user_id], (err, user) => {
    if (err || !user) {
      return res.status(404).json({ error: 'user_not_found' });
    }

    res.json({
      id: user.id,
      username: user.username,
      email: user.email || null,
      credential_type: req.user.credential_type
    });
  });
});

/**
 * GET /api/user/address - Requires address scope
 */
app.get('/api/user/address', authenticateToken, requireScope('address'), (req, res) => {
  const db = getDB();

  db.get('SELECT id, username, address FROM users WHERE id = ?', [req.user.user_id], (err, user) => {
    if (err || !user) {
      return res.status(404).json({ error: 'user_not_found' });
    }

    res.json({
      id: user.id,
      username: user.username,
      address: user.address || null,
      credential_type: req.user.credential_type
    });
  });
});

/**
 * GET /api/user/phone - Requires phone scope
 */
app.get('/api/user/phone', authenticateToken, requireScope('phone'), (req, res) => {
  const db = getDB();

  db.get('SELECT id, username, phone FROM users WHERE id = ?', [req.user.user_id], (err, user) => {
    if (err || !user) {
      return res.status(404).json({ error: 'user_not_found' });
    }

    res.json({
      id: user.id,
      username: user.username,
      phone: user.phone || null,
      credential_type: req.user.credential_type
    });
  });
});

/**
 * GET /api/user/me - Requires openid scope
 */
app.get('/api/user/me', authenticateToken, requireScope('openid'), (req, res) => {
  const db = getDB();

  db.get('SELECT id, username FROM users WHERE id = ?', [req.user.user_id], (err, user) => {
    if (err || !user) {
      return res.status(404).json({ error: 'user_not_found' });
    }

    res.json({
      sub: user.id.toString(),
      username: user.username,
      credential_type: req.user.credential_type
    });
  });
});

// ==================== OpenID Connect Discovery ====================

/**
 * GET /.well-known/jwks.json - JWKS endpoint
 */
app.get('/.well-known/jwks.json', (req, res) => {
  res.json(getJWKS());
});

/**
 * GET /.well-known/openid-configuration - OIDC Discovery endpoint
 */
app.get('/.well-known/openid-configuration', (req, res) => {
  res.json({
    issuer: 'http://localhost:3001',
    authorization_endpoint: 'http://localhost:3001/oauth/authorize',
    token_endpoint: 'http://localhost:3001/oauth/token',
    jwks_uri: 'http://localhost:3001/.well-known/jwks.json',
    response_types_supported: ['code'],
    grant_types_supported: ['authorization_code', 'refresh_token'],
    scopes_supported: getAvailableScopes(),
    id_token_signing_alg_values_supported: ['RS256'],
    subject_types_supported: ['public']
  });
});

// ==================== Public Config ====================

/**
 * GET /api/config - Public config for demo client
 */
app.get('/api/config', (req, res) => {
  const db = getDB();
  db.get('SELECT client_id, redirect_uris FROM clients ORDER BY created_at DESC LIMIT 1', (err, row) => {
    const config = {
      api_base: `http://localhost:${PORT}`
    };

    if (row) {
      config.client_id = row.client_id;
      try {
        const uris = JSON.parse(row.redirect_uris);
        config.redirect_uri = uris[0];
      } catch (e) { }
    }

    res.json(config);
  });
});

// ==================== Initialize Server ====================

async function startServer() {
  try {
    await initDatabase();

    // Seed demo user
    const db = getDB();
    const demoPassword = await hashPassword('demo123');

    db.run(
      `INSERT OR IGNORE INTO users (username, password_hash, name, email, address, phone) 
       VALUES (?, ?, ?, ?, ?, ?)`,
      ['demo', demoPassword, 'Demo User', 'demo@example.com', '123 Demo St, Demo City', '+1234567890'],
      (err) => {
        if (err) {
          console.error('Error seeding demo user:', err);
        } else {
          console.log('Demo user created: username=demo, password=demo123');
        }
      }
    );

    app.listen(PORT, '0.0.0.0', () => {
      console.log(`OAuth Provider Server running on http://localhost:${PORT}`);

      // key rotation cleanup job (runs every hour)
      setInterval(async () => {
        try {
          const dbData = getDB();
          const deleted = await cleanupExpiredSecrets(dbData);
          if (deleted > 0) {
            console.log(`Cleaned up ${deleted} expired client secret(s)`);
          }
        } catch (err) {
          console.error('Failed to cleanup expired secrets:', err);
        }
      }, 3600000); // 1 hour
    });
  } catch (err) {
    console.error('Failed to start server:', err);
    process.exit(1);
  }
}

startServer();
