import axios from 'axios';

const AUTH0_DOMAIN = process.env.AUTH0_DOMAIN || '';
const AUTH0_CLIENT_ID = process.env.AUTH0_CLIENT_ID || '';
const AUTH0_CLIENT_SECRET = process.env.AUTH0_CLIENT_SECRET || '';
const AUTH0_AUDIENCE = process.env.AUTH0_AUDIENCE || `https://${AUTH0_DOMAIN}/api/v2/`;

export interface TokenVaultResponse {
  access_token: string;
  expires_in: number;
  token_type: string;
  scope?: string;
}

export interface Auth0ManagementToken {
  access_token: string;
  expires_in: number;
}

/**
 * Get Auth0 Management API token
 * Used for Token Vault operations
 */
export async function getManagementToken(): Promise<Auth0ManagementToken> {
  const response = await axios.post(`https://${AUTH0_DOMAIN}/oauth/token`, {
    grant_type: 'client_credentials',
    client_id: AUTH0_CLIENT_ID,
    client_secret: AUTH0_CLIENT_SECRET,
    audience: AUTH0_AUDIENCE
  });
  return response.data;
}

/**
 * Exchange user token for external service token via Auth0 Token Vault
 * This is the core Token Vault operation - RFC 8693 token exchange
 * 
 * @param userAccessToken - The authenticated user's Auth0 access token
 * @param targetService - The external service (e.g., 'github', 'slack', 'google')
 * @param scopes - The specific scopes needed (must be subset of granted scopes)
 */
export async function exchangeTokenVault(
  userAccessToken: string,
  targetService: string,
  scopes: string[]
): Promise<TokenVaultResponse> {
  // Auth0 Token Vault uses token exchange (RFC 8693)
  // The agent presents the user's Auth0 token and requests an external service token
  const response = await axios.post(`https://${AUTH0_DOMAIN}/oauth/token`, {
    grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange',
    client_id: AUTH0_CLIENT_ID,
    client_secret: AUTH0_CLIENT_SECRET,
    subject_token: userAccessToken,
    subject_token_type: 'urn:ietf:params:oauth:token-type:access_token',
    requested_token_type: 'urn:ietf:params:oauth:token-type:access_token',
    audience: targetService,
    scope: scopes.join(' ')
  });
  return response.data;
}

/**
 * Verify a user's Auth0 JWT token
 */
export async function verifyUserToken(token: string): Promise<{ sub: string; email?: string }> {
  const response = await axios.get(`https://${AUTH0_DOMAIN}/userinfo`, {
    headers: { Authorization: `Bearer ${token}` }
  });
  return { sub: response.data.sub, email: response.data.email };
}

/**
 * Get user's connected accounts (Token Vault connections)
 */
export async function getUserConnections(userId: string, managementToken: string): Promise<string[]> {
  const response = await axios.get(
    `https://${AUTH0_DOMAIN}/api/v2/users/${userId}`,
    { headers: { Authorization: `Bearer ${managementToken}` } }
  );
  
  const identities = response.data.identities || [];
  return identities
    .filter((id: { connection: string; provider: string }) => id.provider !== 'auth0')
    .map((id: { connection: string; provider: string }) => id.connection);
}

/**
 * Check if Auth0 is configured
 */
export function isConfigured(): boolean {
  return !!(AUTH0_DOMAIN && AUTH0_CLIENT_ID && AUTH0_CLIENT_SECRET);
}
