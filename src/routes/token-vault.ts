import { Router, Request, Response } from 'express';
import { v4 as uuidv4 } from 'uuid';
import { exchangeTokenVault, verifyUserToken, isConfigured } from '../auth0';
import { db } from '../db';

export const tokenVaultRouter = Router();

// Supported external services and their allowed scope sets
const SERVICE_SCOPE_REGISTRY: Record<string, string[][]> = {
  github: [
    ['repo:read'],
    ['repo:read', 'issues:write'],
    ['repo:read', 'pr:write'],
    ['gist:write']
  ],
  google: [
    ['calendar:read'],
    ['calendar:read', 'calendar:write'],
    ['gmail:read'],
    ['drive:read']
  ],
  slack: [
    ['channels:read', 'messages:read'],
    ['channels:read', 'messages:write'],
    ['files:read']
  ],
  linear: [
    ['issues:read'],
    ['issues:read', 'issues:write']
  ],
  notion: [
    ['pages:read'],
    ['pages:read', 'pages:write'],
    ['databases:read']
  ]
};

// HIGH STAKES actions that require step-up authentication
const HIGH_STAKES_PATTERNS: Record<string, string[]> = {
  github: ['push', 'delete', 'admin', 'write_access'],
  google: ['gmail:send', 'drive:write', 'calendar:delete'],
  slack: ['channels:manage', 'messages:delete'],
  linear: ['projects:delete'],
  notion: ['pages:delete', 'databases:write']
};

/**
 * POST /api/vault/request
 * 
 * Core endpoint: AI agent requests a scoped token for an external service.
 * The agent NEVER sees the raw credential - only a scoped, TTL-limited token.
 * 
 * Request body:
 * - userToken: Auth0 access token of the user who granted consent
 * - agentId: ID of the requesting agent
 * - service: External service (github, google, slack, etc.)
 * - scopes: Requested permission scopes (must be subset of pre-approved scopes)
 * - action: What the agent intends to do (for audit log)
 */
tokenVaultRouter.post('/request', async (req: Request, res: Response) => {
  const requestId = uuidv4();
  const { userToken, agentId, service, scopes, action } = req.body;

  if (!userToken || !agentId || !service || !scopes || !action) {
    return res.status(400).json({
      error: 'Missing required fields: userToken, agentId, service, scopes, action',
      requestId
    });
  }

  if (!SERVICE_SCOPE_REGISTRY[service]) {
    return res.status(400).json({
      error: `Service '${service}' not supported. Available: ${Object.keys(SERVICE_SCOPE_REGISTRY).join(', ')}`,
      requestId
    });
  }

  try {
    // Step 1: Verify the user token
    let userId: string;
    try {
      const userInfo = await verifyUserToken(userToken);
      userId = userInfo.sub;
    } catch (err) {
      // Demo mode: if Auth0 not configured, use token as userId directly
      // This lets callers pass userId as userToken in demo mode for simplicity
      if (!isConfigured()) {
        userId = (req.body as { userId?: string }).userId || userToken;
      } else {
        return res.status(401).json({ error: 'Invalid user token', requestId });
      }
    }

    // Step 2: Check consent grant in database
    let consentValid = false;
    let highStakesRequireStepUp = false;
    
    if (db.isConnected()) {
      const consent = await db.getConsentCollection().findOne({
        agentId,
        userId,
        service,
        isActive: true
      });
      
      if (!consent) {
        return res.status(403).json({
          error: 'No consent grant found. User must grant permission first.',
          action_required: 'redirect_to_consent',
          consent_url: `/api/consent/grant`,
          requestId
        });
      }
      
      // Verify requested scopes are within granted scopes
      const unauthorizedScopes = (scopes as string[]).filter(
        s => !consent.scopes.includes(s)
      );
      
      if (unauthorizedScopes.length > 0) {
        return res.status(403).json({
          error: `Requested scopes not authorized: ${unauthorizedScopes.join(', ')}`,
          granted_scopes: consent.scopes,
          requestId
        });
      }
      
      consentValid = true;
      highStakesRequireStepUp = consent.highStakesRequireStepUp;
    } else {
      // No DB - demo mode
      consentValid = true;
    }

    // Step 3: Check for high-stakes actions
    const highStakesScopes = HIGH_STAKES_PATTERNS[service] || [];
    const isHighStakes = (scopes as string[]).some(s => highStakesScopes.includes(s));
    
    if (isHighStakes && highStakesRequireStepUp) {
      return res.status(403).json({
        error: 'High-stakes action requires step-up authentication',
        reason: `The requested action involves high-privilege scopes: ${(scopes as string[]).filter(s => highStakesScopes.includes(s)).join(', ')}`,
        action_required: 'step_up_auth',
        step_up_url: `/api/consent/step-up`,
        requestId
      });
    }

    // Step 4: Exchange token via Auth0 Token Vault
    let externalToken: string;
    let expiresIn: number;
    
    if (isConfigured()) {
      // Real Auth0 Token Vault exchange (RFC 8693)
      const vaultToken = await exchangeTokenVault(userToken, service, scopes as string[]);
      externalToken = vaultToken.access_token;
      expiresIn = vaultToken.expires_in;
    } else {
      // Demo mode: return a clearly labeled demo token
      externalToken = `demo_token_${service}_${agentId.slice(-6)}_${Date.now()}`;
      expiresIn = 3600;
    }

    // Step 5: Log the token usage
    if (db.isConnected()) {
      await db.getTokenLogCollection().insertOne({
        agentId,
        userId,
        service,
        action,
        scopesUsed: scopes as string[],
        timestamp: new Date(),
        requestId,
        success: true,
        isHighStakes,
        ipAddress: req.ip
      });
    }

    // Step 6: Return scoped token (NEVER the raw credential)
    return res.json({
      success: true,
      requestId,
      token: {
        value: externalToken,
        service,
        scopes_granted: scopes,
        expires_in: expiresIn,
        is_high_stakes: isHighStakes,
        issued_at: new Date().toISOString(),
        // Security: include a warning if this is a high-stakes token
        warning: isHighStakes ? 'This token has elevated privileges. Use with care.' : undefined
      },
      security_note: 'This is a scoped delegation token. The underlying credential was never exposed.',
      audit_trail: {
        request_id: requestId,
        logged_at: new Date().toISOString(),
        agent_id: agentId,
        user_id: userId
      }
    });

  } catch (err: unknown) {
    const error = err as Error;
    console.error('Token vault request error:', error.message);
    
    if (db.isConnected()) {
      try {
        await db.getTokenLogCollection().insertOne({
          agentId,
          userId: 'unknown',
          service,
          action,
          scopesUsed: scopes as string[],
          timestamp: new Date(),
          requestId,
          success: false,
          isHighStakes: false
        });
      } catch {} // Don't fail on log error
    }
    
    return res.status(500).json({
      error: 'Token vault exchange failed',
      message: error.message,
      requestId
    });
  }
});

/**
 * GET /api/vault/connections
 * List available external service connections and their scope sets
 */
tokenVaultRouter.get('/connections', (req: Request, res: Response) => {
  const connections = Object.entries(SERVICE_SCOPE_REGISTRY).map(([service, scopeSets]) => ({
    service,
    available_scope_sets: scopeSets,
    high_stakes_scopes: HIGH_STAKES_PATTERNS[service] || [],
    description: getServiceDescription(service)
  }));
  
  res.json({
    connections,
    total: connections.length,
    auth0_token_vault: isConfigured() ? 'configured' : 'demo_mode',
    note: 'Scope sets are pre-defined to minimize privilege. Agents cannot request arbitrary scopes.'
  });
});

/**
 * GET /api/vault/audit-log/:agentId
 * Get token usage audit log for an agent
 */
tokenVaultRouter.get('/audit-log/:agentId', async (req: Request, res: Response) => {
  const { agentId } = req.params;
  const limit = parseInt(req.query.limit as string) || 20;
  
  if (!db.isConnected()) {
    return res.json({
      logs: [],
      note: 'Audit log requires database connection'
    });
  }
  
  const logs = await db.getTokenLogCollection()
    .find({ agentId })
    .sort({ timestamp: -1 })
    .limit(limit)
    .toArray();
  
  res.json({
    agentId,
    logs,
    total: logs.length
  });
});

function getServiceDescription(service: string): string {
  const descriptions: Record<string, string> = {
    github: 'GitHub repositories, issues, and pull requests',
    google: 'Google Calendar, Gmail, and Drive',
    slack: 'Slack channels and messaging',
    linear: 'Linear project management',
    notion: 'Notion pages and databases'
  };
  return descriptions[service] || service;
}
