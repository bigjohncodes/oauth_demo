# OAuth 2.0 Provider System with OpenID Connect

A complete OAuth 2.0 provider implementation with OpenID Connect support, following Google's authentication pattern. This system demonstrates OAuth authentication, programmatic API key generation, and automatic token refresh.

## Features

- **OAuth 2.0 Authorization Code Flow** - Standard OAuth 2.0 implementation
- **OpenID Connect (OIDC)** - ID token generation with JWT signing
- **Google's Authentication Pattern** - OAuth access token OR API key (OAuth takes priority)
- **Programmatic API Key Generation** - Generate API keys using access tokens
- **Automatic Token Refresh** - Automatic refresh and API key regeneration on failures
- **Scope-Based Authorization** - OpenID Connect standard scopes (openid, profile, email, address, phone, offline_access)
- **Smart OAuth Flow** - Skips login/consent if already authenticated and consented
- **JWKS Endpoint** - Public key distribution for ID token verification
- **OIDC Discovery** - Standard OpenID Connect discovery endpoint

## Architecture

### Backend (Node.js/Express)
- OAuth 2.0 authorization and token endpoints
- OpenID Connect ID token generation
- API key generation and management
- Protected API endpoints with scope-based access control
- SQLite database for persistence

### Frontend (Vanilla HTML/JS)
- App registration form
- OAuth authorization flow
- Token and API key management
- API call demonstration interface
- Automatic refresh handling

## Setup Instructions

### Prerequisites
- Node.js (v14 or higher)
- npm

### Quick Start

1. **Terminal 1 - Start Backend:**
   ```bash
   cd backend
   npm install
   npm start
   ```

2. **Terminal 2 - Start Client:**
   ```bash
   cd client
   npm install
   npm start
   ```

3. **Open Browser:**
   - Navigate to `http://localhost:3000`

### Installation

1. **Install backend dependencies:**
   ```bash
   cd backend
   npm install
   ```

2. **Start the backend server:**
   ```bash
   npm start
   ```
   The server will start on `http://localhost:3001`

3. **Start the client server:**
   ```bash
   cd client
   npm install
   npm start
   ```
   The client will start on `http://localhost:3000`

4. **Open in browser:**
   - Navigate to `http://localhost:3000`

## Demo Flow

### 1. Register Your Application

1. Open the client frontend
2. Fill in the registration form:
   - **Application Name**: Your app name
   - **Redirect URI**: `http://localhost:3000/callback`
   - **Allowed Scopes**: Select scopes (openid, profile, email, etc.)
3. Click "Register Application"
4. Save your `client_id` and `client_secret`

### 2. OAuth Authentication

1. Click "Login with DemoOAuth"
2. You'll be redirected to the provider's login page
3. Login with demo credentials:
   - **Username**: `demo`
   - **Password**: `demo123`
4. Review and approve the consent screen
5. You'll be redirected back with tokens

### 3. View Results

After OAuth, you'll see:
- **Access Token** - Short-lived (1 hour) token for API calls
- **Refresh Token** - Long-lived (6 months) token for renewal
- **ID Token** (JWT) - If `openid` scope was granted, shows decoded claims
- **Granted Scopes** - List of approved scopes
- **API Keys** - Automatically generated API keys

### 4. Test API Calls

Use the test buttons to call protected endpoints:
- `/api/user/profile` - Requires `profile` scope
- `/api/user/email` - Requires `email` scope
- `/api/user/address` - Requires `address` scope
- `/api/user/phone` - Requires `phone` scope
- `/api/user/me` - Requires `openid` scope

The system automatically:
- Uses OAuth token if available (priority)
- Falls back to API key if OAuth token expired
- Refreshes tokens and regenerates API keys on expiration

## API Endpoints

### OAuth Endpoints

- `GET /oauth/authorize` - Authorization endpoint
- `POST /oauth/token` - Token endpoint (authorization_code, refresh_token grants)
- `GET /.well-known/jwks.json` - JWKS endpoint
- `GET /.well-known/openid-configuration` - OIDC Discovery endpoint

### Client Registration

- `POST /api/clients/register` - Register new OAuth client

### API Key Management

- `POST /api/keys` - Generate API key (requires access token)
- `GET /api/keys` - List user's API keys

### Protected API Endpoints

All endpoints accept **EITHER** OAuth access token (Authorization: Bearer) **OR** API key (X-API-Key header). OAuth token takes priority if both provided.

- `GET /api/user/profile` - Requires `profile` scope
- `GET /api/user/email` - Requires `email` scope
- `GET /api/user/address` - Requires `address` scope
- `GET /api/user/phone` - Requires `phone` scope
- `GET /api/user/me` - Requires `openid` scope

## Authentication Pattern (Google's Approach)

This system implements Google's authentication pattern:

- **OAuth OR API Key** - Not both required
- **OAuth Priority** - If both provided, OAuth token is used and API key is ignored
- **Independent Expiration** - Each credential has its own lifecycle
- **Automatic Fallback** - If OAuth token expires, system falls back to API key (if provided)

### Example Request Headers

**Using OAuth Token:**
```
Authorization: Bearer {access_token}
```

**Using API Key:**
```
X-API-Key: {api_key}
```

**Both Provided (OAuth takes priority):**
```
Authorization: Bearer {access_token}
X-API-Key: {api_key}
```
→ OAuth token is used, API key is ignored

## OpenID Connect Scopes

### Standard Scopes

- **`openid`** - Required for OpenID Connect. Provides `sub` (user identifier) and basic claims only. Does NOT include email, name, or profile data.
- **`profile`** - Access to profile information (name, picture, etc.). Must be requested separately.
- **`email`** - Access to email address. Must be requested separately.
- **`address`** - Access to address information. Must be requested separately.
- **`phone`** - Access to phone number. Must be requested separately.
- **`offline_access`** - Request refresh tokens for long-lived access.

### Important Notes

- `openid` scope alone only provides `sub` and basic authentication claims
- To get email, you must request both `openid` AND `email` scopes
- To get profile data, you must request both `openid` AND `profile` scopes
- This follows OpenID Connect privacy-by-default principles

## Security Features

- **Redirect URI Validation** - Exact match required, prevents redirect URI attacks
- **State Parameter** - CSRF protection in OAuth flow
- **Single-Use Authorization Codes** - Codes expire in 10 minutes and can only be used once
- **Token Expiration** - Access tokens (1 hour), Refresh tokens (6 months), API keys (60 days)
- **Independent Credential Lifecycles** - API keys remain valid even after access token expires
- **Secure Storage** - Passwords and API keys hashed with bcrypt
- **Scope Validation** - Strict scope checking on all protected endpoints

## Database Schema

- `clients` - OAuth client credentials
- `users` - User accounts
- `scopes` - Scope definitions
- `consents` - User consent records
- `authorization_codes` - Temporary authorization codes
- `tokens` - Access and refresh tokens
- `api_keys` - Generated API keys

## Development

### Project Structure

```
oauth-demo/
├── backend/
│   ├── server.js          # Main server file
│   ├── database.js        # Database setup
│   ├── auth.js            # Authentication helpers
│   ├── scopes.js          # Scope configuration
│   ├── jwks.js            # JWKS management
│   ├── package.json
│   └── oauth.db           # SQLite database (generated)
├── client/
│   ├── index.html         # Frontend HTML
│   ├── app.js             # Frontend JavaScript
│   └── styles.css         # Frontend styles
└── README.md
```

## Demo Credentials

- **Username**: `demo`
- **Password**: `demo123`

## License

MIT
