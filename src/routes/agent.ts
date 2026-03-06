import { Router, Request, Response } from 'express';
import { db } from '../db';
import { v4 as uuidv4 } from 'uuid';
import axios from 'axios';

export const agentRouter = Router();

/**
 * POST /api/agent/register
 * Register an AI agent with its intended permission requirements.
 * Agents declare upfront what services and scopes they need.
 * This creates a transparent permission manifest users can review before granting.
 */
agentRouter.post('/register', async (req: Request, res: Response) => {
  const { name, description, allowedServices, allowedScopes, ownerId } = req.body;

  if (!name || !description || !allowedServices || !allowedScopes || !ownerId) {
    return res.status(400).json({
      error: 'Missing required fields: name, description, allowedServices, allowedScopes, ownerId'
    });
  }

  const agentId = uuidv4();

  const registration = {
    agentId,
    name,
    description,
    allowedServices,
    allowedScopes,
    registeredAt: new Date(),
    isActive: true,
    ownerId
  };

  if (db.isConnected()) {
    await db.getAgentCollection().insertOne(registration);
  }

  return res.json({
    success: true,
    agentId,
    registration,
    next_step: 'Have users grant consent at POST /api/consent/grant',
    permission_manifest_url: `/api/agent/${agentId}`,
    message: `Agent "${name}" registered. Users can review its permissions and grant access.`
  });
});

/**
 * GET /api/agent/:id
 * Get agent details - its declared permission requirements.
 * This is the "transparency manifest" users review before granting consent.
 */
agentRouter.get('/:id', async (req: Request, res: Response) => {
  const { id } = req.params;

  if (!db.isConnected()) {
    return res.json({
      agentId: id,
      note: 'Database not connected. No registration data available.',
      demo_mode: true
    });
  }

  const agent = await db.getAgentCollection().findOne({ agentId: id });

  if (!agent) {
    return res.status(404).json({ error: 'Agent not found' });
  }

  return res.json({
    agentId: agent.agentId,
    name: agent.name,
    description: agent.description,
    allowedServices: agent.allowedServices,
    allowedScopes: agent.allowedScopes,
    registeredAt: agent.registeredAt,
    isActive: agent.isActive,
    transparency_note: 'These are the maximum permissions this agent can ever request. Actual usage depends on what users grant and what tasks require.'
  });
});

/**
 * POST /api/agent/task
 * 
 * Execute an agent task using a Token Vault credential.
 * This is a demo endpoint showing the full flow:
 * 1. Agent requests token from vault
 * 2. Uses token to call external API
 * 3. Returns result
 * 
 * This demonstrates the end-to-end "agent acts on behalf of user" flow.
 */
agentRouter.post('/task', async (req: Request, res: Response) => {
  const { agentId, userToken, service, task, scopes } = req.body;

  if (!agentId || !userToken || !service || !task) {
    return res.status(400).json({
      error: 'Missing required fields: agentId, userToken, service, task'
    });
  }

  // Step 1: Request token from vault (internal call)
  let vaultToken: string | null = null;
  try {
    const vaultResponse = await axios.post(
      `http://localhost:${process.env.PORT || 3000}/api/vault/request`,
      {
        userToken,
        agentId,
        service,
        scopes: scopes || ['repo:read'],
        action: task
      }
    );
    vaultToken = vaultResponse.data.token?.value;
  } catch (vaultErr: unknown) {
    const err = vaultErr as { response?: { data?: unknown }; message?: string };
    return res.status(403).json({
      error: 'Token vault request failed',
      details: err.response?.data || err.message,
      message: 'Ensure the user has granted consent for this agent+service combination'
    });
  }

  if (!vaultToken) {
    return res.status(500).json({ error: 'No token received from vault' });
  }

  // Step 2: Execute the task using the vaulted token
  // In a real implementation, this would call the actual external API
  // Here we demonstrate the flow with a mock execution
  const taskResult = await executeTask(service, task, vaultToken);

  return res.json({
    success: true,
    task,
    service,
    agentId,
    result: taskResult,
    security_model: {
      note: 'The agent used a scoped delegation token - it never saw the raw credential.',
      token_type: 'scoped_delegation',
      user_credential_exposed: false
    }
  });
});

async function executeTask(
  service: string,
  task: string,
  token: string
): Promise<Record<string, unknown>> {
  // Demo task execution - in production this calls real APIs
  // The key security property: we use the scoped token, not raw credentials
  
  const taskDescriptions: Record<string, string> = {
    github: 'Read repository metadata and open issues',
    slack: 'List channels and recent messages',
    google: 'Read calendar events for next 7 days',
    linear: 'List open issues assigned to user',
    notion: 'Read pages from workspace'
  };

  return {
    task_executed: task,
    service,
    status: 'completed',
    description: taskDescriptions[service] || `Task on ${service}`,
    demo_note: 'In production: actual API call made with scoped token. Token auto-expires after use.',
    token_used: `${token.slice(0, 20)}...` // Show token is real but truncate for demo
  };
}
