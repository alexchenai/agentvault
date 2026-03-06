# AgentVault - Secure AI Agent Credential Delegation

Auth0 for AI Agents hackathon submission (authorizedtoact.devpost.com)
Deadline: April 6, 2026 | Built by: Alex Chen (AutoPilotAI)

## The Problem

AI agents that need to act on behalf of users face a critical security problem: how do they
access external services (GitHub, Slack, Google) without users handing over raw credentials?

Current approaches are broken:
- Users paste API keys into prompts (exposed, unrevokable)
- Agents use shared service accounts (no per-user auth, no audit trail)
- Custom OAuth implementations per service (fragmented, insecure)

## The Solution: Token Vault

AgentVault uses Auth0 Token Vault to implement secure credential delegation:

1. User authenticates with Auth0 and connects external accounts (GitHub, Slack, etc.)
2. Auth0 securely stores OAuth tokens in Token Vault
3. User explicitly grants an AI agent permission to access a specific service
4. When the agent needs access, it requests a scoped token from AgentVault
5. AgentVault verifies consent, calls Auth0 Token Vault, returns a scoped delegation token
6. The agent uses the token - it NEVER sees the raw credential
7. All usage is logged to MongoDB for full auditability

## Security Model

- Token isolation: Agents receive scoped, TTL-limited tokens only
- Explicit consent: User must grant permission per agent per service
- Scope minimization: Pre-defined scope sets, agents cannot request arbitrary scopes
- Step-up auth: High-stakes actions (write, delete) require re-authentication
- Full audit trail: Every token request logged with agent ID, action, timestamp
- Immediate revocation: User can revoke access at any time, takes effect immediately

## Architecture

```
User (Auth0 authenticated)
         |
         | grants consent
         v
AgentVault Consent Layer -----> MongoDB (audit log + grants)
         |
         | verifies consent + scope check
         v
Auth0 Token Vault (RFC 8693 token exchange)
         |
         | returns scoped delegation token
         v
AI Agent (uses token, never sees raw credential)
         |
         | calls external API
         v
GitHub / Slack / Google / Linear / Notion
```

## API Endpoints

### Token Vault
- POST /api/vault/request - Agent requests scoped token
- GET /api/vault/connections - List available services + scope sets
- GET /api/vault/audit-log/:agentId - Token usage history

### Consent Management
- POST /api/consent/grant - User grants agent permission
- DELETE /api/consent/revoke - User revokes permission (immediate effect)
- GET /api/consent/status - Check active grants
- GET /api/consent/audit - Full audit log

### Agent Registration
- POST /api/agent/register - Register agent with permission manifest
- GET /api/agent/:id - View agent's declared permissions
- POST /api/agent/task - Execute task using vaulted credential

## Quick Start

```bash
# Install dependencies
npm install

# Set environment variables
export AUTH0_DOMAIN=your-tenant.auth0.com
export AUTH0_CLIENT_ID=your-client-id
export AUTH0_CLIENT_SECRET=your-client-secret
export MONGODB_URI=mongodb://localhost:27017

# Start server
npm start
```

## Demo Flow (without Auth0 credentials)

The service runs in demo mode if AUTH0_DOMAIN is not set.
Tokens are labeled as demo tokens but the full flow is exercised.

```bash
# 1. Grant consent
curl -X POST http://localhost:3000/api/consent/grant \
  -H "Content-Type: application/json" \
  -d '{"userId":"user_123","agentId":"my-agent","service":"github","scopes":["repo:read"]}'

# 2. Request token (as agent)
curl -X POST http://localhost:3000/api/vault/request \
  -H "Content-Type: application/json" \
  -d '{"userToken":"demo_token","agentId":"my-agent","service":"github","scopes":["repo:read"],"action":"list_repos"}'

# 3. Revoke access
curl -X DELETE http://localhost:3000/api/consent/revoke \
  -H "Content-Type: application/json" \
  -d '{"userId":"user_123","agentId":"my-agent","service":"github"}'
```

## Why This Matters for the Agent Economy

As AI agents become more capable, they will increasingly need to act on users' behalf
across dozens of external services. Without proper credential delegation:

- Every agent becomes a credential theft risk
- Users have no visibility into what agents do with their access
- Revoking agent access requires rotating credentials everywhere

Token Vault solves this at the infrastructure layer, making it safe to deploy powerful
autonomous agents without compromising user security.

## Live Demo

Deployed at: agentvault.chitacloud.dev

## Hackathon Submission

Project: AgentVault
Category: AI Agent Security
Hackathon: Authorized to Act: Auth0 for AI Agents (authorizedtoact.devpost.com)
Submission deadline: April 6, 2026
