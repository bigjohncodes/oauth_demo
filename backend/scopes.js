/**
 * OpenID Connect Standard Scopes Configuration
 * Based on RFC 7662 and OpenID Connect Core 1.0
 */

const SCOPES = {
  openid: {
    name: "OpenID Connect",
    description: "Authenticate using OpenID Connect (provides unique user ID only - no email or profile data)",
    category: "Authentication",
    is_required: true,
    is_default: true,
    note: "This scope alone only provides 'sub' (user identifier) and basic authentication claims. You must also request 'profile' or 'email' scopes to get user details."
  },
  profile: {
    name: "Profile Information",
    description: "Access your profile information (name, picture, username, etc.) - REQUIRED to get name/picture in ID token",
    category: "User Information",
    is_default: true,
    note: "Must be requested separately from 'openid'. Without this scope, ID token will NOT contain name, picture, or profile data."
  },
  email: {
    name: "Email Address",
    description: "Access your email address - REQUIRED to get email in ID token",
    category: "User Information",
    is_default: true,
    note: "Must be requested separately from 'openid'. Without this scope, ID token will NOT contain email address."
  },
  address: {
    name: "Address",
    description: "Access your address information",
    category: "User Information",
    is_default: false
  },
  phone: {
    name: "Phone Number",
    description: "Access your phone number",
    category: "User Information",
    is_default: false
  },
  offline_access: {
    name: "Offline Access",
    description: "Access your information when you're not present (refresh tokens)",
    category: "Authentication",
    is_default: false
  }
};

/**
 * Parse space-separated scope string to array
 */
function parseScopes(scopeString) {
  if (!scopeString || typeof scopeString !== 'string') {
    return [];
  }
  return scopeString.trim().split(/\s+/).filter(s => s.length > 0);
}

/**
 * Convert scope array to space-separated string (OAuth 2.0 standard format)
 */
function formatScopes(scopeArray) {
  if (!Array.isArray(scopeArray)) {
    return '';
  }
  return scopeArray.filter(s => s && typeof s === 'string').join(' ');
}

/**
 * Validate requested scopes against available scopes
 */
function validateScopes(requestedScopes, availableScopes = Object.keys(SCOPES)) {
  const invalid = requestedScopes.filter(scope => !availableScopes.includes(scope));
  return {
    valid: invalid.length === 0,
    invalid,
    validScopes: requestedScopes.filter(scope => availableScopes.includes(scope))
  };
}

/**
 * Get intersection of requested scopes and allowed scopes
 */
function intersectScopes(requestedScopes, allowedScopes) {
  if (!Array.isArray(requestedScopes) || !Array.isArray(allowedScopes)) {
    return [];
  }
  return requestedScopes.filter(scope => allowedScopes.includes(scope));
}

/**
 * Get scope descriptions for consent screen
 */
function getScopeDescriptions(scopes) {
  if (!Array.isArray(scopes)) {
    scopes = parseScopes(scopes);
  }
  return scopes.map(scope => SCOPES[scope] || {
    name: scope,
    description: `Access to ${scope}`,
    category: "Other"
  });
}

/**
 * Validate OpenID Connect scope requirements
 * If other OIDC scopes are requested, 'openid' must be present
 */
function validateOpenIDConnectScopes(scopes) {
  if (!Array.isArray(scopes)) {
    scopes = parseScopes(scopes);
  }
  
  const oidcScopes = ['profile', 'email', 'address', 'phone'];
  const hasOidcScopes = scopes.some(scope => oidcScopes.includes(scope));
  const hasOpenid = scopes.includes('openid');
  
  if (hasOidcScopes && !hasOpenid) {
    return {
      valid: false,
      error: "invalid_scope",
      error_description: "The 'openid' scope is required when requesting OpenID Connect scopes (profile, email, address, phone)"
    };
  }
  
  return { valid: true };
}

/**
 * Get all available scopes
 */
function getAvailableScopes() {
  return Object.keys(SCOPES);
}

/**
 * Get scope definition
 */
function getScope(scopeName) {
  return SCOPES[scopeName] || null;
}

module.exports = {
  SCOPES,
  parseScopes,
  formatScopes,
  validateScopes,
  intersectScopes,
  getScopeDescriptions,
  validateOpenIDConnectScopes,
  getAvailableScopes,
  getScope
};
