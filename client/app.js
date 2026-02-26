/**
 * OAuth Demo Client Application
 */

let API_BASE = 'http://localhost:3001';
let clientCredentials = null;
let tokens = null;
let countdownInterval = null;

// Initialize
document.addEventListener('DOMContentLoaded', () => {
  const path = window.location.pathname;
  const isResultsPage = path.endsWith('results.html');
  const isLoginPage = path.endsWith('login.html');

  if (isResultsPage) {
    fetchConfig(); // Load config for display
    loadStoredData();
    // Logic for results.html
    loadResultsPage();
  } else if (isLoginPage) {
    fetchConfig(); // Load config from backend
    loadStoredData(); // Just to load clientCredentials
    setupEventListeners();

    // Reset session (tokens)
    const resetBtn = document.getElementById('reset-session');
    if (resetBtn) {
      resetBtn.addEventListener('click', () => {
        localStorage.removeItem('oauth_demo_tokens');
        localStorage.removeItem('oauth_demo_api_keys');
        window.location.reload();
      });
    }
  } else {
    // Logic for index.html (Registration)
    const oauthSection = document.getElementById('oauth-section');
    if (oauthSection) {
      oauthSection.classList.remove('show');
    }

    setupEventListeners();
  }

  // Setup cross-window listener for OAuth popups
  window.addEventListener('message', (event) => {
    console.log('[App] Received message from origin:', event.origin);
    console.log('[App] Message data:', event.data);

    // Development fallback: Allow localhost variations
    const isSameOrigin = event.origin === window.location.origin ||
      (event.origin.includes('localhost') && window.location.origin.includes('localhost'));

    if (!isSameOrigin) {
      console.warn('[App] Origin mismatch. Ignoring message.');
      return;
    }

    if (event.data && event.data.type === 'OAUTH_CALLBACK') {
      console.log('[App] Valid OAuth callback received. Processing...');
      const { code, state, error } = event.data;
      processOAuthCallback(code, state, error);
    }
  });
});

/**
 * Special loader for results.html
 */
function loadResultsPage() {
  const stored = localStorage.getItem('oauth_demo_client');
  if (stored) {
    clientCredentials = JSON.parse(stored);
  }

  const storedTokens = localStorage.getItem('oauth_demo_tokens');
  if (storedTokens) {
    tokens = JSON.parse(storedTokens);
  } else {
    // Redirect back to home if no tokens
    window.location.href = '/';
    return;
  }

  const storedKeys = localStorage.getItem('oauth_demo_api_keys');
  if (storedKeys) {
    apiKeys = JSON.parse(storedKeys);
  }

  showResultsData();

  const generateBtn = document.getElementById('generate-api-key-btn');
  if (generateBtn) {
    generateBtn.addEventListener('click', generateAPIKey);
  }

  const refreshBtn = document.getElementById('refresh-tokens-btn');
  if (refreshBtn) {
    refreshBtn.addEventListener('click', refreshTokens);
  }

  const rotateBtn = document.getElementById('rotate-secret-btn');
  if (rotateBtn) {
    rotateBtn.addEventListener('click', rotateClientSecret);
  }

  // Load active secrets
  loadActiveSecrets();

  // Simulate App Logout: clears local tokens only, stays on login page
  const logoutAppBtn = document.getElementById('logout-app-btn');
  if (logoutAppBtn) {
    logoutAppBtn.addEventListener('click', () => {
      localStorage.removeItem('oauth_demo_tokens');
      localStorage.removeItem('oauth_state');
      window.location.href = '/login.html';
    });
  }

  // Logout & Refresh: clears local tokens AND provider session cookie
  const logoutRefreshBtn = document.getElementById('logout-refresh-btn');
  if (logoutRefreshBtn) {
    logoutRefreshBtn.addEventListener('click', () => {
      localStorage.removeItem('oauth_demo_client');
      localStorage.removeItem('oauth_demo_tokens');
      localStorage.removeItem('oauth_state');
      window.location.href = `${API_BASE}/oauth/logout?post_logout_redirect_uri=${encodeURIComponent(window.location.origin + '/login.html')}`;
    });
  }

  // Decode ID token if present
  if (tokens && tokens.id_token) {
    decodeIDToken(tokens.id_token);
  }
  if (tokens) {
    console.log('Tokens loaded from storage');
  }
}

/**
 * Fetch configuration from the backend
 */
async function fetchConfig() {
  try {
    const response = await fetch('/api/config');
    const config = await response.json();

    if (config.client_id) {
      clientCredentials = {
        client_id: config.client_id,
        redirect_uris: [config.redirect_uri]
      };

      API_BASE = config.api_base;

      console.log('[App] Config loaded from backend:', clientCredentials);

      // Update UI
      const loginBtn = document.getElementById('login-button');
      if (loginBtn) {
        loginBtn.style.opacity = '1';
        loginBtn.disabled = false;
      }
      const warning = document.getElementById('no-config-warning');
      if (warning) warning.style.display = 'none';

    } else {
      console.warn('[App] No Client ID found in backend config.');
      const warning = document.getElementById('no-config-warning');
      const loginBtn = document.getElementById('login-button');
      if (warning) warning.style.display = 'block';
      if (loginBtn) {
        loginBtn.style.opacity = '0.5';
        loginBtn.disabled = true;
      }
    }
  } catch (err) {
    console.error('[App] Failed to fetch config:', err);
  }
}

/**
 * Load stored tokens and API keys from localStorage
 */
function loadStoredData() {
  const storedTokens = localStorage.getItem('oauth_demo_tokens');
  if (storedTokens) {
    try {
      tokens = JSON.parse(storedTokens);
    } catch (e) {
      console.error('Failed to parse tokens:', e);
    }
  }

}

function setupEventListeners() {
  const regForm = document.getElementById('registration-form');
  if (regForm) regForm.addEventListener('submit', handleRegistration);

  const loginBtn = document.getElementById('login-button');
  if (loginBtn) loginBtn.addEventListener('click', initiateOAuth);
}

/**
 * Handle app registration
 */
async function handleRegistration(e) {
  e.preventDefault();

  const formData = new FormData(e.target);
  const scopes = Array.from(document.querySelectorAll('input[name="scopes"]:checked')).map(cb => cb.value);

  const data = {
    name: formData.get('name'),
    redirect_uris: [formData.get('redirect_uri')],
    allowed_scopes: scopes
  };

  try {
    const response = await fetch(`${API_BASE}/api/clients/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(data)
    });

    if (!response.ok) {
      const error = await response.json();
      throw new Error(error.error_description || 'Registration failed');
    }

    const result = await response.json();
    clientCredentials = result;
    localStorage.setItem('oauth_demo_client', JSON.stringify(result));

    document.getElementById('registration-result').innerHTML = `
      <div style="background: #f5f5f5; padding: 20px; border-radius: 4px; border: 1px solid #4caf50; color: #333;">
        <h3 style="color: #2e7d32; margin-bottom: 15px; display: flex; align-items: center; gap: 8px;">
          <span style="display: inline-block; width: 24px; height: 24px; background: #4caf50; color: white; border-radius: 50%; text-align: center; line-height: 24px; font-weight: bold;">✓</span>
          Registration Successful
        </h3>
        <div style="background: white; padding: 20px; border-radius: 4px; margin: 15px 0; border: 1px solid #ddd;">
          <h4 style="color: #333; margin-bottom: 15px; border-bottom: 1px solid #e0e0e0; padding-bottom: 10px; font-size: 16px;">Client Credentials</h4>
          
          <div style="margin-bottom: 15px;">
            <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 8px;">
              <strong style="color: #666; min-width: 120px;">Client ID:</strong>
              <div style="flex: 1; display: flex; align-items: center; gap: 8px;">
                <code id="reg-client-id" style="background: #f5f5f5; padding: 8px 12px; border-radius: 4px; color: #d32f2f; font-size: 14px; word-break: break-all; flex: 1; font-weight: 500;">${result.client_id}</code>
                <button onclick="copyToClipboard('reg-client-id', this)" style="padding: 8px 16px; background: #4285f4; color: white; border: none; border-radius: 4px; cursor: pointer; font-size: 12px; white-space: nowrap; transition: all 0.2s;">Copy</button>
              </div>
            </div>
          </div>
          
          <div style="margin-bottom: 15px;">
            <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 8px;">
              <strong style="color: #666; min-width: 120px;">Client Secret:</strong>
              <div style="flex: 1; display: flex; align-items: center; gap: 8px;">
                <code id="reg-client-secret" style="background: #fff3e0; padding: 8px 12px; border-radius: 4px; color: #d32f2f; font-size: 14px; word-break: break-all; flex: 1; font-weight: 500;">${result.client_secret}</code>
                <button onclick="copyToClipboard('reg-client-secret', this)" style="padding: 8px 16px; background: #4285f4; color: white; border: none; border-radius: 4px; cursor: pointer; font-size: 12px; white-space: nowrap; transition: background 0.2s;">Copy</button>
              </div>
            </div>
          </div>
          
          <div style="margin-bottom: 15px; padding: 12px; background: #f5f5f5; border-radius: 4px;">
            <strong style="color: #666; display: block; margin-bottom: 8px;">Allowed Scopes:</strong>
            <div style="display: flex; flex-wrap: wrap; gap: 6px;">
              ${result.allowed_scopes.map(scope => `<span style="background: #e3f2fd; color: #1976d2; padding: 4px 8px; border-radius: 12px; font-size: 12px; font-weight: 500;">${scope}</span>`).join('')}
            </div>
          </div>
          
          <div style="margin-bottom: 15px; padding: 12px; background: #f5f5f5; border-radius: 4px;">
            <strong style="color: #666; display: block; margin-bottom: 8px;">Redirect URIs:</strong>
            <div style="display: flex; flex-wrap: wrap; gap: 6px;">
              ${result.redirect_uris.map(uri => `<code style="background: white; color: #333; padding: 4px 8px; border-radius: 4px; font-size: 12px;">${uri}</code>`).join('')}
            </div>
          </div>
        </div>

        <div style="background: #e3f2fd; padding: 20px; border-radius: 8px; margin-top: 20px; border: 1px solid #2196f3; text-align: center;">
          <h4 style="color: #0d47a1; margin-bottom: 10px;">Application Registered Successfully!</h4>
          <p style="color: #333; margin-bottom: 20px;">Your developer credentials are active. You can now test the user login experience.</p>
          <a href="/login.html" class="primary-button" style="text-decoration: none; display: inline-block; padding: 12px 24px;">Go to Application Login</a>
        </div>
      </div>
    `;
  } catch (error) {
    let errorMessage = error instanceof Error ? error.message : String(error);
    if (errorMessage.includes('exists')) {
      errorMessage = '<strong>Conflict:</strong> This application name is already taken. Please choose a different name.';
    }

    document.getElementById('registration-result').innerHTML = `
      <div style="background: #ffebee; border: 1px solid #c62828; color: #c62828; padding: 15px; border-radius: 4px; margin: 15px 0;">
        <strong style="color: #c62828;">Registration Error:</strong> 
        <span style="color: #333; margin-left: 5px;">${errorMessage}</span>
      </div>
    `;
  }
}

/**
 * Generate state for CSRF protection
 */
function generateState() {
  return Math.random().toString(36).substring(2, 15) + Math.random().toString(36).substring(2, 15);
}

/**
 * Initiate OAuth flow via popup
 */
async function initiateOAuth() {
  if (!clientCredentials) {
    alert('Please register your application first');
    return;
  }

  const statusEl = document.getElementById('oauth-status');
  if (statusEl) {
    statusEl.innerHTML = '<p style="color: #4285f4;">Checking connectivity to Provider...</p>';
  }

  // Pre-flight connectivity check
  try {
    const checkResponse = await fetch(`${API_BASE}/api/user/profile`, {
      method: 'GET',
      mode: 'cors',
      headers: { 'X-Health-Check': 'true' } // Custom header for pinging
    }).catch(e => { throw new Error('Connection refused'); });
  } catch (err) {
    console.error('[App] Provider unreachable:', err);
    if (statusEl) {
      statusEl.innerHTML = `
        <div style="background: #ffebee; border: 1px solid #c62828; color: #c62828; padding: 15px; border-radius: 4px; margin: 15px 0;">
          <strong style="color: #c62828;">Connection Error:</strong> 
          <span style="color: #333; margin-left: 5px;">Cannot connect to OAuth Provider at ${API_BASE}. 
          Please ensure <code>backend/server.js</code> is running on port 3001.</span>
        </div>`;
    }
    return;
  }

  // "SSO" Like Flow: If we already have valid tokens, just go to results
  if (tokens && tokens.expires_at && tokens.expires_at > Date.now()) {
    console.log('Valid tokens found. Redirecting to results page immediately.');
    window.location.href = '/results.html';
    return;
  }

  const scopes = ['openid', 'profile', 'email', 'offline_access'];
  const redirectUri = encodeURIComponent(clientCredentials.redirect_uris[0]);
  const scope = encodeURIComponent(scopes.join(' '));
  const state = generateState();

  localStorage.setItem('oauth_state', state);

  const authUrl = `${API_BASE}/oauth/authorize?` +
    `client_id=${clientCredentials.client_id}&` +
    `redirect_uri=${redirectUri}&` +
    `response_type=code&` +
    `scope=${scope}&` +
    `state=${state}`;

  // Center the popup window
  const width = 600;
  const height = 750;
  const left = (window.innerWidth / 2) - (width / 2) + window.screenX;
  const top = (window.innerHeight / 2) - (height / 2) + window.screenY;

  const popup = window.open(
    authUrl,
    'DemoOAuthAuthorization',
    `width=${width},height=${height},left=${left},top=${top},status=no,resizable=yes,scrollbars=yes`
  );

  if (statusEl) {
    statusEl.innerHTML = '<p style="color: #4285f4;">Authorization window opened. Please complete the flow there.</p>';
  }

  // Monitor popup closure
  const popupTimer = setInterval(() => {
    if (popup.closed) {
      clearInterval(popupTimer);
      // Only clear if we didn't start the token exchange
      if (localStorage.getItem('oauth_state') === state) {
        console.log('[App] Popup closed by user before completion.');
        if (statusEl) {
          statusEl.innerHTML = '<p style="color: #666;">Authorization was cancelled or the window was closed.</p>';
        }
        localStorage.removeItem('oauth_state');
      }
    }
  }, 1000);
}

/**
 * Handle OAuth callback data (from popup or URL)
 */
async function processOAuthCallback(code, state, error) {
  console.log('[App] processOAuthCallback called with:', { hasCode: !!code, state, hasError: !!error });

  if (error) {
    console.error('OAuth Error Received:', error);
    const statusEl = document.getElementById('oauth-status');
    if (statusEl) {
      statusEl.innerHTML = `<div style="color: #d32f2f; margin-top: 10px;"><strong>Authorization Error:</strong> ${error}</div>`;
    }
    return;
  }

  if (!code) {
    console.warn('[App] No code received in callback');
    return;
  }

  // Verify state
  const storedState = localStorage.getItem('oauth_state');
  console.log('[App] Verifying state. Received:', state, 'Stored:', storedState);

  if (!storedState || state !== storedState) {
    console.error('Security Error: State mismatch or missing.');
    const statusEl = document.getElementById('oauth-status');
    if (statusEl) {
      statusEl.innerHTML = '<div style="color: #d32f2f; margin-top: 10px;"><strong>Security Error:</strong> Session verification failed (state mismatch). Please try again.</div>';
    }
    return;
  }

  localStorage.removeItem('oauth_state');

  const statusEl = document.getElementById('oauth-status');
  if (statusEl) {
    statusEl.innerHTML = '<p style="color: #34a853;">Code received! Exchanging for tokens...</p>';
  }

  try {
    console.log('[App] Exchanging code for tokens...');
    await exchangeCodeForTokens(code);
    console.log('[App] Token exchange successful! Redirecting to results...');
  } catch (err) {
    console.error('[App] Token Exchange Error:', err);
    if (statusEl) {
      statusEl.innerHTML = `<div style="color: #d32f2f; margin-top: 10px;"><strong>Exchange Failed:</strong> ${err.message}</div>`;
    }
  }
}

/**
 * Exchange authorization code for tokens
 */
async function exchangeCodeForTokens(code) {
  const response = await fetch('/api/token-proxy', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      code: code
      // client_id, client_secret, and redirect_uri are handled by the backend proxy
    })
  });

  if (!response.ok) {
    const error = await response.json();
    throw new Error(error.error_description || 'Token exchange failed');
  }

  const tokenData = await response.json();
  tokenData.expires_at = Date.now() + (tokenData.expires_in * 1000);
  tokens = tokenData;
  localStorage.setItem('oauth_demo_tokens', JSON.stringify(tokenData));

  // Redirect to results page
  window.location.href = '/results.html';
}

/**
 * Decode ID token
 */
function decodeIDToken(idToken) {
  try {
    const parts = idToken.split('.');
    const payload = JSON.parse(atob(parts[1]));

    const idTokenEl = document.getElementById('id-token');
    const idTokenClaimsEl = document.getElementById('id-token-claims');
    const idTokenCardEl = document.getElementById('id-token-card');

    if (idTokenEl) idTokenEl.textContent = idToken;
    if (idTokenClaimsEl) idTokenClaimsEl.textContent = JSON.stringify(payload, null, 2);
    if (idTokenCardEl) idTokenCardEl.style.display = 'block';
  } catch (error) {
    console.error('Failed to decode ID token:', error);
  }
}

/**
 * Show results data on results.html
 */
function showResultsData() {
  if (!tokens) return;

  const resultsSection = document.getElementById('results-section');
  if (resultsSection) {
    resultsSection.style.display = 'block';
  }

  const accessTokenEl = document.getElementById('access-token');
  const refreshTokenEl = document.getElementById('refresh-token');
  const grantedScopesEl = document.getElementById('granted-scopes');

  if (accessTokenEl) accessTokenEl.textContent = tokens.access_token;
  if (refreshTokenEl) refreshTokenEl.textContent = tokens.refresh_token;

  if (grantedScopesEl) {
    const scopes = tokens.scope ? tokens.scope.split(' ') : [];
    grantedScopesEl.innerHTML = scopes
      .map(scope => `<span class="scope-badge">${scope}</span>`)
      .join('');
  }

  // Display client credentials
  if (clientCredentials) {
    const credsDiv = document.getElementById('client-credentials-display');
    if (credsDiv) {
      credsDiv.innerHTML = `
        <div style="display: grid; gap: 15px;">
          <div>
            <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 8px;">
              <strong style="color: #666; min-width: 140px;">Client ID:</strong>
              <div style="flex: 1; display: flex; align-items: center; gap: 8px;">
                <code id="results-client-id" style="background: #f5f5f5; padding: 8px 12px; border-radius: 4px; color: #d32f2f; font-size: 14px; word-break: break-all; flex: 1; font-weight: 500;">${clientCredentials.client_id}</code>
                <button onclick="copyToClipboard('results-client-id', this)" style="padding: 8px 16px; background: #4285f4; color: white; border: none; border-radius: 4px; cursor: pointer; font-size: 12px; white-space: nowrap;">Copy</button>
              </div>
            </div>
          </div>
          
          <div>
            <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 8px;">
              <strong style="color: #666; min-width: 140px;">Client Secret:</strong>
              <div style="flex: 1; display: flex; align-items: center; gap: 8px;">
                <code id="results-client-secret" style="background: #fff3e0; padding: 8px 12px; border-radius: 4px; color: #d32f2f; font-size: 14px; word-break: break-all; flex: 1; font-weight: 500;">${clientCredentials.client_secret}</code>
                <button onclick="copyToClipboard('results-client-secret', this)" style="padding: 8px 16px; background: #4285f4; color: white; border: none; border-radius: 4px; cursor: pointer; font-size: 12px; white-space: nowrap;">Copy</button>
              </div>
            </div>
          </div>
        </div>
      `;
    }
  }

  startTokenCountdown();
}

/**
 * Token expiration countdown timer
 */
function startTokenCountdown() {
  if (countdownInterval) clearInterval(countdownInterval);

  const statusEl = document.getElementById('expiration-status');
  const timerEl = document.getElementById('countdown-timer');
  const timeTextEl = document.getElementById('expiration-time-text');
  const statusTextEl = document.getElementById('token-status-text');

  if (!statusEl || !timerEl || !tokens || !tokens.expires_at) return;

  statusEl.style.display = 'block';

  const updateTimer = () => {
    const now = Date.now();
    const timeLeft = Math.max(0, tokens.expires_at - now);

    if (timeLeft === 0) {
      timerEl.textContent = '00:00';
      statusTextEl.textContent = 'EXPIRED';
      statusTextEl.style.color = '#d32f2f';
      statusEl.style.background = '#ffebee';
      statusEl.style.borderColor = '#c62828';
      clearInterval(countdownInterval);

      console.log('Token expired. Attempting automatic refresh...');
      refreshTokens().catch(err => console.error('Auto-refresh failed:', err));
      return;
    }

    const minutes = Math.floor(timeLeft / 60000);
    const seconds = Math.floor((timeLeft % 60000) / 1000);
    timerEl.textContent = `${minutes.toString().padStart(2, '0')}:${seconds.toString().padStart(2, '0')}`;
    if (timeTextEl) timeTextEl.textContent = new Date(tokens.expires_at).toLocaleTimeString();

    statusTextEl.textContent = 'Active';
    statusTextEl.style.color = '#2e7d32';
    statusEl.style.background = '#e3f2fd';
    statusEl.style.borderColor = '#2196f3';
  };

  updateTimer();
  countdownInterval = setInterval(updateTimer, 1000);
}



/**
 * Test API endpoint
 */
async function testAPI(endpoint) {
  const resultsDiv = document.getElementById('api-results');
  if (!resultsDiv) return;
  resultsDiv.innerHTML = '<p>Testing...</p>';

  let credential = null;
  let credentialType = '';

  if (tokens && tokens.access_token) {
    credential = tokens.access_token;
    credentialType = 'Bearer';
  } else {
    resultsDiv.innerHTML = '<p class="api-result error">No credentials available</p>';
    return;
  }

  try {
    const headers = {};
    headers['Authorization'] = `Bearer ${credential}`;

    const response = await fetch(`${API_BASE}/api/user/${endpoint}`, { headers });
    const data = await response.json();

    if (!response.ok) {
      if (response.status === 401) {
        if (data.error === 'access_token_expired') {
          await refreshTokens();
          return testAPI(endpoint);
        }
      }

      resultsDiv.innerHTML = `
        <div class="api-result error">
          <strong>Error ${response.status}:</strong>
          <pre>${JSON.stringify(data, null, 2)}</pre>
        </div>
      `;
      return;
    }

    resultsDiv.innerHTML = `
      <div class="api-result">
        <strong>Success:</strong>
        <pre>${JSON.stringify(data, null, 2)}</pre>
      </div>
    `;
  } catch (error) {
    resultsDiv.innerHTML = `
      <div class="api-result error">
        <strong>Error:</strong> ${error.message}
      </div>
    `;
  }
}

/**
 * Refresh access token
 */
async function refreshTokens() {
  if (!tokens || !tokens.refresh_token) {
    alert('No refresh token available. Please log in again.');
    window.location.href = '/';
    return;
  }

  try {
    const response = await fetch('/api/refresh-proxy', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        refresh_token: tokens.refresh_token
        // client_id and client_secret are handled by the backend proxy
      })
    });

    if (!response.ok) {
      const contentType = response.headers.get('content-type');
      if (contentType && contentType.includes('text/html')) {
        throw new Error('Server returned an error page (HTML).');
      }
      const errorData = await response.json().catch(() => ({}));
      throw new Error(errorData.error_description || errorData.error || `Refresh failed with status ${response.status}`);
    }

    const tokenData = await response.json();
    tokens = {
      ...tokens,
      ...tokenData,
      expires_at: Date.now() + (tokenData.expires_in * 1000)
    };

    localStorage.setItem('oauth_demo_tokens', JSON.stringify(tokens));
    if (tokens.id_token) decodeIDToken(tokens.id_token);
    showResultsData();

    const resultsDiv = document.getElementById('api-results');
    if (resultsDiv) resultsDiv.innerHTML = '<p style="color: #2e7d32; font-weight: bold;">Tokens refreshed successfully!</p>';
  } catch (err) {
    console.error('Refresh Failed:', err);
    alert(`Token Refresh Failed: ${err.message}`);
    if (err.message && err.message.includes('invalid_grant')) {
      localStorage.removeItem('oauth_demo_tokens');
      window.location.href = '/';
    }
  }
}

/**
 * Copy to clipboard with visual feedback
 */
function copyToClipboard(elementId, buttonElement) {
  const element = document.getElementById(elementId);
  if (!element) return;
  const text = element.textContent || '';
  if (!text) return;

  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(text).then(() => showCopyFeedback(buttonElement));
  } else {
    const textArea = document.createElement('textarea');
    textArea.value = text;
    textArea.style.position = 'fixed';
    textArea.style.left = '-9999px';
    document.body.appendChild(textArea);
    textArea.select();
    try {
      if (document.execCommand('copy')) showCopyFeedback(buttonElement);
    } catch (err) {
      console.error('Fallback copy failed', err);
    }
    document.body.removeChild(textArea);
  }
}

function showCopyFeedback(buttonElement) {
  if (!buttonElement) return;
  const originalText = buttonElement.textContent;
  buttonElement.textContent = 'Copied!';
  buttonElement.style.background = '#4caf50';
  buttonElement.disabled = true;

  let toast = document.getElementById('copy-toast');
  if (!toast) {
    toast = document.createElement('div');
    toast.id = 'copy-toast';
    toast.style.cssText = 'position:fixed;top:20px;right:20px;background:#4caf50;color:white;padding:12px 20px;border-radius:4px;z-index:10000;transition:opacity 0.3s;';
    document.body.appendChild(toast);
  }
  toast.textContent = 'Copied to clipboard!';
  toast.style.display = 'block';
  toast.style.opacity = '1';

  setTimeout(() => {
    buttonElement.textContent = originalText;
    buttonElement.style.background = '';
    buttonElement.disabled = false;
  }, 2000);

  setTimeout(() => {
    toast.style.opacity = '0';
    setTimeout(() => { toast.style.display = 'none'; }, 300);
  }, 3000);
}

/**
 * Rotate client secret
 */
async function rotateClientSecret() {
  const rotateBtn = document.getElementById('rotate-secret-btn');
  if (rotateBtn) {
    rotateBtn.disabled = true;
    rotateBtn.textContent = 'Rotating...';
  }

  try {
    const response = await fetch('/api/rotate-secret-proxy', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' }
    });

    if (!response.ok) {
      const error = await response.json();
      throw new Error(error.error_description || 'Secret rotation failed');
    }

    const result = await response.json();

    // Refresh the active secrets display
    loadActiveSecrets();

    // Show inline success feedback
    const listEl = document.getElementById('active-secrets-list');
    if (listEl) {
      const notice = document.createElement('div');
      notice.style.cssText = 'padding: 10px; background: #e8f5e9; color: #2e7d32; border-radius: 4px; margin-bottom: 10px; font-size: 0.9em;';
      notice.innerHTML = `Secret rotated to <strong>version ${result.version}</strong>. Previous secret valid until ${result.previous_secret_expires_at ? new Date(result.previous_secret_expires_at).toLocaleString() : 'N/A'}.`;
      listEl.prepend(notice);
      setTimeout(() => notice.remove(), 8000);
    }
  } catch (err) {
    console.error('Secret rotation failed:', err);
    const listEl = document.getElementById('active-secrets-list');
    if (listEl) {
      const notice = document.createElement('div');
      notice.style.cssText = 'padding: 10px; background: #ffebee; color: #c62828; border-radius: 4px; margin-bottom: 10px; font-size: 0.9em;';
      notice.textContent = `Rotation failed: ${err.message}`;
      listEl.prepend(notice);
      setTimeout(() => notice.remove(), 8000);
    }
  } finally {
    if (rotateBtn) {
      rotateBtn.disabled = false;
      rotateBtn.textContent = 'Rotate Client Secret';
    }
  }
}

/**
 * Load active secrets metadata
 */
async function loadActiveSecrets() {
  const listEl = document.getElementById('active-secrets-list');
  if (!listEl) return;

  try {
    const response = await fetch('/api/secrets-proxy');

    if (!response.ok) throw new Error('Failed to load secrets');

    const data = await response.json();

    if (data.active_secrets && data.active_secrets.length > 0) {
      listEl.innerHTML = data.active_secrets.map(s => `
        <div style="padding: 8px 12px; margin-bottom: 8px; background: ${s.status === 'expiring' ? '#fff3e0' : '#e8f5e9'}; border-radius: 4px; border-left: 3px solid ${s.status === 'expiring' ? '#ff9800' : '#4caf50'};">
          <div style="display: flex; justify-content: space-between; align-items: center;">
            <strong>Version ${s.version}</strong>
            <span style="font-size: 0.8em; padding: 2px 8px; border-radius: 12px; background: ${s.status === 'expiring' ? '#ff9800' : '#4caf50'}; color: white;">${s.status}</span>
          </div>
          <div style="font-size: 0.8em; color: #666; margin-top: 4px;">
            Created: ${new Date(s.created_at).toLocaleString()}
            ${s.expires_at ? `<br>Expires: ${new Date(s.expires_at).toLocaleString()}` : ''}
          </div>
        </div>
      `).join('');
    } else {
      listEl.innerHTML = '<p style="color: #999;">No active secrets found.</p>';
    }
  } catch (err) {
    console.error('Failed to load active secrets:', err);
    listEl.innerHTML = '<p style="color: #999;">Could not load secrets.</p>';
  }
}

// Make functions available globally
window.testAPI = testAPI;
window.copyToClipboard = copyToClipboard;