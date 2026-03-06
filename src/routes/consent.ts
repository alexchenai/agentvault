import { Router, Request, Response } from 'express';
import { db } from '../db';
import { v4 as uuidv4 } from 'uuid';

export const consentRouter = Router();

/**
 * POST /api/consent/grant
 * User explicitly grants an agent permission to access a service on their behalf.
 * This is the consent model - explicit opt-in required for every agent+service pair.
 * 
 * Request body:
 * - userId: The user granting permission
 * - agentId: The agent being granted access
 * - service: External service (github, slack, etc.)
 * - scopes: List of allowed scopes
 * - expiresInDays: Optional TTL (default: 30 days)
 * - highStakesRequireStepUp: Whether high-stakes actions need re-auth (default: true)
 */
consentRouter.post('/grant', async (req: Request, res: Response) => {
  const {
    userId,
    agentId,
    service,
    scopes,
    expiresInDays = 30,
    highStakesRequireStepUp = true
  } = req.body;

  if (!userId || !agentId || !service || !scopes) {
    return res.status(400).json({
      error: 'Missing required fields: userId, agentId, service, scopes'
    });
  }

  if (!Array.isArray(scopes) || scopes.length === 0) {
    return res.status(400).json({
      error: 'scopes must be a non-empty array'
    });
  }

  const expiresAt = new Date();
  expiresAt.setDate(expiresAt.getDate() + expiresInDays);

  const consentGrant = {
    userId,
    agentId,
    service,
    scopes,
    grantedAt: new Date(),
    expiresAt,
    isActive: true,
    highStakesRequireStepUp
  };

  if (db.isConnected()) {
    // Upsert: replace any existing consent grant for this agent+user+service
    await db.getConsentCollection().replaceOne(
      { agentId, userId, service },
      consentGrant,
      { upsert: true }
    );
  }

  return res.json({
    success: true,
    grant: {
      ...consentGrant,
      id: uuidv4() // Would be the MongoDB _id in real impl
    },
    message: `Agent ${agentId} now has delegated access to ${service} for user ${userId}`,
    expires_at: expiresAt.toISOString(),
    security_note: 'The agent will only receive scoped, TTL-limited tokens - never the raw credential.',
    user_control: {
      revoke_url: 'DELETE /api/consent/revoke',
      audit_url: 'GET /api/consent/audit',
      note: 'You can revoke this permission at any time. All token requests are logged.'
    }
  });
});

/**
 * DELETE /api/consent/revoke
 * User revokes an agent's access to a service.
 * Takes effect immediately - next token request will be denied.
 */
consentRouter.delete('/revoke', async (req: Request, res: Response) => {
  const { userId, agentId, service } = req.body;

  if (!userId || !agentId || !service) {
    return res.status(400).json({
      error: 'Missing required fields: userId, agentId, service'
    });
  }

  if (db.isConnected()) {
    const result = await db.getConsentCollection().updateOne(
      { agentId, userId, service },
      { $set: { isActive: false } }
    );
    
    if (result.matchedCount === 0) {
      return res.status(404).json({
        error: 'No active consent grant found for this agent+service combination'
      });
    }
  }

  return res.json({
    success: true,
    message: `Access revoked. Agent ${agentId} can no longer access ${service} for user ${userId}.`,
    effect: 'immediate',
    note: 'Any cached tokens will be rejected. The agent will receive a 403 on next request.'
  });
});

/**
 * GET /api/consent/status
 * Check what an agent is currently authorized to access.
 * Designed for both users (to review grants) and agents (to self-check permissions).
 */
consentRouter.get('/status', async (req: Request, res: Response) => {
  const { agentId, userId } = req.query;

  if (!agentId && !userId) {
    return res.status(400).json({
      error: 'Provide at least one of: agentId, userId'
    });
  }

  if (!db.isConnected()) {
    return res.json({
      grants: [],
      note: 'Status requires database connection. No grants recorded in demo mode.'
    });
  }

  const query: Record<string, unknown> = { isActive: true };
  if (agentId) query.agentId = agentId;
  if (userId) query.userId = userId;

  const grants = await db.getConsentCollection().find(query).toArray();

  return res.json({
    grants: grants.map(g => ({
      agentId: g.agentId,
      userId: g.userId,
      service: g.service,
      scopes: g.scopes,
      grantedAt: g.grantedAt,
      expiresAt: g.expiresAt,
      highStakesRequireStepUp: g.highStakesRequireStepUp
    })),
    total: grants.length
  });
});

/**
 * GET /api/consent/audit
 * Full audit log: what has each agent done with delegated access?
 */
consentRouter.get('/audit', async (req: Request, res: Response) => {
  const { userId, agentId, limit = '50' } = req.query;

  if (!db.isConnected()) {
    return res.json({ logs: [], note: 'Audit log requires database connection' });
  }

  const query: Record<string, unknown> = {};
  if (userId) query.userId = userId;
  if (agentId) query.agentId = agentId;

  const logs = await db.getTokenLogCollection()
    .find(query)
    .sort({ timestamp: -1 })
    .limit(parseInt(limit as string))
    .toArray();

  return res.json({
    logs: logs.map(l => ({
      agentId: l.agentId,
      service: l.service,
      action: l.action,
      scopesUsed: l.scopesUsed,
      timestamp: l.timestamp,
      success: l.success,
      isHighStakes: l.isHighStakes,
      requestId: l.requestId
    })),
    total: logs.length,
    message: 'Full audit trail of all agent credential usage'
  });
});
