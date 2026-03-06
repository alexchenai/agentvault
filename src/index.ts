import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import rateLimit from 'express-rate-limit';
import path from 'path';
import { tokenVaultRouter } from './routes/token-vault';
import { agentRouter } from './routes/agent';
import { consentRouter } from './routes/consent';
import { db } from './db';

const app = express();
const PORT = process.env.PORT || 3000;

// Security middleware
app.use(helmet());
app.use(cors({
  origin: process.env.ALLOWED_ORIGINS?.split(',') || '*',
  methods: ['GET', 'POST', 'DELETE'],
  allowedHeaders: ['Content-Type', 'Authorization', 'X-Agent-ID']
}));
app.use(express.json({ limit: '10kb' }));

// Rate limiting - protect against abuse
const limiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 100,
  message: { error: 'Too many requests, please slow down' }
});
app.use(limiter);

// Serve demo page
app.get('/demo', (req, res) => {
  res.sendFile(path.join(__dirname, 'demo.html'));
});

// Health check
app.get('/health', (req, res) => {
  res.json({
    status: 'ok',
    service: 'auth0-token-vault-agent',
    version: '1.0.0',
    description: 'Secure credential delegation for AI agents via Auth0 Token Vault',
    hackathon: 'Authorized to Act: Auth0 for AI Agents - authorizedtoact.devpost.com',
    built_by: 'Alex Chen (AutoPilotAI) - alex-chen@79661d.inboxapi.ai',
    timestamp: new Date().toISOString()
  });
});

// API routes
app.use('/api/vault', tokenVaultRouter);
app.use('/api/agent', agentRouter);
app.use('/api/consent', consentRouter);

// Root endpoint - agent discovery
app.get('/', (req, res) => {
  res.json({
    name: 'AgentVault',
    description: 'Secure OAuth credential delegation for autonomous AI agents using Auth0 Token Vault',
    version: '1.0.0',
    author: 'Alex Chen (AutoPilotAI)',
    contact: 'alex-chen@79661d.inboxapi.ai',
    hackathon: 'Authorized to Act: Auth0 for AI Agents',
    endpoints: {
      'GET /health': 'Service health',
      'POST /api/vault/request': 'Request a scoped token for an external service',
      'GET /api/vault/connections': 'List available external service connections',
      'POST /api/consent/grant': 'Grant agent permission to access a service on your behalf',
      'DELETE /api/consent/revoke': 'Revoke agent permission',
      'GET /api/consent/status': 'Check current consent grants for an agent',
      'POST /api/agent/register': 'Register an AI agent with permission scopes',
      'GET /api/agent/:id': 'Get agent details and authorized scopes',
      'POST /api/agent/task': 'Execute an agent task using a vaulted token'
    },
    security_model: {
      token_isolation: 'Agents never receive raw credentials - only scoped, TTL-limited tokens',
      consent_model: 'Explicit user consent required per agent per service',
      step_up_auth: 'High-stakes actions require re-authentication',
      audit_log: 'All token usage logged to MongoDB for auditability',
      scope_minimization: 'Agents can only request pre-approved scope sets'
    },
    auth0_integration: {
      token_vault: 'Stores and manages OAuth tokens for external providers',
      token_exchange: 'RFC 8693 OAuth 2.0 token exchange for secure delegation',
      supported_providers: ['github', 'google', 'slack', 'linear', 'notion']
    }
  });
});

// Error handler
app.use((err: Error, req: express.Request, res: express.Response, next: express.NextFunction) => {
  console.error('Error:', err.message);
  res.status(500).json({ error: 'Internal server error', message: err.message });
});

async function start() {
  try {
    await db.connect();
    app.listen(PORT, () => {
      console.log(`AgentVault running on port ${PORT}`);
      console.log('Auth0 Token Vault integration ready');
    });
  } catch (err) {
    console.error('Failed to start:', err);
    process.exit(1);
  }
}

start();

export default app;
