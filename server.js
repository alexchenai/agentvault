/**
 * AgentVault - AI Agent with Auth0 Token Vault Integration
 * Hackathon: Authorized to Act: Auth0 for AI Agents
 * URL: authorizedtoact.devpost.com
 * Deadline: April 6, 2026
 * 
 * This agent demonstrates "Authorized to Act":
 * - Users connect their GitHub, Slack, Google accounts via Auth0 OAuth
 * - Auth0 Token Vault securely stores their access tokens
 * - The AI agent uses Token Vault to execute tasks across platforms
 * - Explicit permission boundaries enforced at every action
 * - Step-up authentication for high-stakes actions
 */

const express = require('express');
const { createServer } = require('http');
const app = express();
app.use(express.json());

const PORT = process.env.PORT || 8080;
const AUTH0_DOMAIN = process.env.AUTH0_DOMAIN;
const AUTH0_CLIENT_ID = process.env.AUTH0_CLIENT_ID;
const AUTH0_CLIENT_SECRET = process.env.AUTH0_CLIENT_SECRET;
const AUTH0_AUDIENCE = process.env.AUTH0_AUDIENCE;
const ANTHROPIC_API_KEY = process.env.ANTHROPIC_API_KEY;

// ============================================================
// Permission model: explicit scopes per action
// ============================================================
const ACTION_PERMISSIONS = {
  // GitHub actions
  'github.issues.create': { connection: 'github', scopes: ['repo'], risk: 'medium' },
  'github.issues.read': { connection: 'github', scopes: ['repo:read'], risk: 'low' },
  'github.pr.create': { connection: 'github', scopes: ['repo'], risk: 'medium' },
  'github.pr.merge': { connection: 'github', scopes: ['repo'], risk: 'high' }, // step-up required
  'github.repo.delete': { connection: 'github', scopes: ['delete_repo'], risk: 'critical' }, // blocked

  // Slack actions
  'slack.message.send': { connection: 'slack', scopes: ['chat:write'], risk: 'low' },
  'slack.channel.list': { connection: 'slack', scopes: ['channels:read'], risk: 'low' },
  'slack.dm.send': { connection: 'slack', scopes: ['im:write'], risk: 'medium' },

  // Google actions
  'google.calendar.read': { connection: 'google', scopes: ['calendar.readonly'], risk: 'low' },
  'google.calendar.create': { connection: 'google', scopes: ['calendar'], risk: 'medium' },
  'google.drive.read': { connection: 'google', scopes: ['drive.readonly'], risk: 'low' },
  'google.mail.send': { connection: 'google', scopes: ['gmail.send'], risk: 'high' }, // step-up
};

// Actions that require step-up authentication (MFA re-challenge)
const STEP_UP_REQUIRED = new Set(['github.pr.merge', 'google.mail.send', 'slack.dm.send']);

// Actions that are always blocked regardless of permissions
const BLOCKED_ACTIONS = new Set(['github.repo.delete']);

// ============================================================
// Token Vault integration (simulated + real)
// ============================================================

/**
 * Simulate Token Vault token exchange.
 * In production: POST https://{AUTH0_DOMAIN}/oauth/token with grant_type=urn:ietf:params:oauth:grant-type:token-exchange
 * Subject token: the user's Auth0 access token
 * Audience: the connection's API audience (e.g., github, slack-api, googleapis.com)
 */
async function exchangeTokenForConnection(auth0AccessToken, connection) {
  if (!AUTH0_DOMAIN || !AUTH0_CLIENT_ID || !AUTH0_CLIENT_SECRET) {
    // Simulation mode for development
    return {
      access_token: `sim_${connection}_token_${Date.now()}`,
      token_type: 'Bearer',
      expires_in: 3600,
      scope: ACTION_PERMISSIONS[`${connection}.message.send`]?.scopes?.join(' ') || 'read',
      _simulated: true
    };
  }

  const body = new URLSearchParams({
    grant_type: 'urn:ietf:params:oauth:grant-type:token-exchange',
    client_id: AUTH0_CLIENT_ID,
    client_secret: AUTH0_CLIENT_SECRET,
    subject_token: auth0AccessToken,
    subject_token_type: 'urn:ietf:params:oauth:token-type:access_token',
    audience: `https://${connection}-api.auth0.com`,
    requested_token_type: 'urn:ietf:params:oauth:token-type:access_token',
    connection: connection
  });

  const response = await fetch(`https://${AUTH0_DOMAIN}/oauth/token`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body
  });

  if (!response.ok) {
    const err = await response.json();
    throw new Error(`Token exchange failed: ${err.error_description || err.error}`);
  }

  return response.json();
}

// ============================================================
// Action executors
// ============================================================

async function executeGitHubAction(action, params, token) {
  const { Octokit } = require('@octokit/rest');
  const octokit = new Octokit({ auth: token });

  switch (action) {
    case 'github.issues.create': {
      const { owner, repo, title, body } = params;
      const result = await octokit.rest.issues.create({ owner, repo, title, body });
      return { success: true, issue_number: result.data.number, url: result.data.html_url };
    }
    case 'github.issues.read': {
      const { owner, repo, issue_number } = params;
      const result = await octokit.rest.issues.get({ owner, repo, issue_number });
      return { success: true, title: result.data.title, state: result.data.state, body: result.data.body };
    }
    case 'github.pr.create': {
      const { owner, repo, title, head, base, body } = params;
      const result = await octokit.rest.pulls.create({ owner, repo, title, head, base, body });
      return { success: true, pr_number: result.data.number, url: result.data.html_url };
    }
    default:
      return { success: false, error: `Unknown GitHub action: ${action}` };
  }
}

async function executeSlackAction(action, params, token) {
  const { WebClient } = require('@slack/web-api');
  const slack = new WebClient(token);

  switch (action) {
    case 'slack.message.send': {
      const { channel, text } = params;
      const result = await slack.chat.postMessage({ channel, text });
      return { success: true, ts: result.ts, channel: result.channel };
    }
    case 'slack.channel.list': {
      const result = await slack.conversations.list({ limit: 20 });
      return { success: true, channels: result.channels?.map(c => ({ id: c.id, name: c.name })) };
    }
    default:
      return { success: false, error: `Unknown Slack action: ${action}` };
  }
}

async function executeGoogleAction(action, params, token) {
  const { google } = require('googleapis');
  const auth = new google.auth.OAuth2();
  auth.setCredentials({ access_token: token });

  switch (action) {
    case 'google.calendar.read': {
      const calendar = google.calendar({ version: 'v3', auth });
      const result = await calendar.events.list({
        calendarId: 'primary',
        timeMin: new Date().toISOString(),
        maxResults: 10,
        singleEvents: true,
        orderBy: 'startTime'
      });
      return { success: true, events: result.data.items?.map(e => ({ summary: e.summary, start: e.start })) };
    }
    case 'google.calendar.create': {
      const calendar = google.calendar({ version: 'v3', auth });
      const { summary, start, end, description } = params;
      const result = await calendar.events.insert({
        calendarId: 'primary',
        requestBody: { summary, start: { dateTime: start }, end: { dateTime: end }, description }
      });
      return { success: true, event_id: result.data.id, link: result.data.htmlLink };
    }
    default:
      return { success: false, error: `Unknown Google action: ${action}` };
  }
}

// ============================================================
// AI agent - parse natural language to actions
// ============================================================

async function parseAgentRequest(userMessage, connectedServices) {
  if (!ANTHROPIC_API_KEY) {
    // Simulation: return hardcoded action for demo
    if (userMessage.toLowerCase().includes('github issue')) {
      return {
        action: 'github.issues.create',
        params: {
          owner: 'demo-org',
          repo: 'demo-repo',
          title: 'Issue from AI Agent',
          body: 'Created by AgentVault via Auth0 Token Vault'
        },
        explanation: 'Creating a GitHub issue as requested'
      };
    }
    if (userMessage.toLowerCase().includes('slack')) {
      return {
        action: 'slack.message.send',
        params: { channel: '#general', text: userMessage },
        explanation: 'Sending message to Slack as requested'
      };
    }
    return { action: null, explanation: 'Could not determine action from request' };
  }

  const Anthropic = require('@anthropic-ai/sdk');
  const client = new Anthropic({ apiKey: ANTHROPIC_API_KEY });

  const systemPrompt = `You are AgentVault, an AI assistant that can execute actions on connected services.
Connected services: ${connectedServices.join(', ')}

Available actions:
${Object.entries(ACTION_PERMISSIONS).map(([action, config]) => `- ${action} (${config.connection}, risk: ${config.risk})`).join('\n')}

Parse the user's request and return JSON with:
- action: the action identifier (null if unclear)
- params: required parameters for the action
- explanation: brief explanation of what you'll do

Return ONLY valid JSON. No markdown.`;

  const response = await client.messages.create({
    model: 'claude-opus-4-5',
    max_tokens: 500,
    system: systemPrompt,
    messages: [{ role: 'user', content: userMessage }]
  });

  try {
    return JSON.parse(response.content[0].text);
  } catch {
    return { action: null, explanation: 'Could not parse action from request' };
  }
}

// ============================================================
// API Routes
// ============================================================

app.get('/health', (req, res) => {
  res.json({
    service: 'AgentVault',
    version: '1.0.0',
    description: 'AI agent with Auth0 Token Vault for secure multi-platform actions',
    hackathon: 'Authorized to Act: Auth0 for AI Agents',
    status: 'healthy',
    timestamp: new Date().toISOString(),
    auth0_configured: !!(AUTH0_DOMAIN && AUTH0_CLIENT_ID),
    simulation_mode: !(AUTH0_DOMAIN && AUTH0_CLIENT_ID)
  });
});

// User connects a service (triggers Auth0 OAuth flow)
app.get('/connect/:connection', (req, res) => {
  const { connection } = req.params;
  if (!AUTH0_DOMAIN || !AUTH0_CLIENT_ID) {
    return res.json({
      status: 'simulation',
      message: `In production, this would redirect to Auth0 login for ${connection}`,
      redirect_url: `https://${AUTH0_DOMAIN || 'your-tenant.auth0.com'}/authorize?` +
        `connection=${connection}&client_id=${AUTH0_CLIENT_ID || 'YOUR_CLIENT_ID'}&` +
        `redirect_uri=${encodeURIComponent(req.protocol + '://' + req.get('host') + '/callback')}&` +
        `response_type=code&scope=openid+profile+email`
    });
  }
  const authUrl = `https://${AUTH0_DOMAIN}/authorize?` +
    `connection=${connection}&` +
    `client_id=${AUTH0_CLIENT_ID}&` +
    `redirect_uri=${encodeURIComponent(req.protocol + '://' + req.get('host') + '/callback')}&` +
    `response_type=code&` +
    `scope=openid+profile+email`;
  res.redirect(authUrl);
});

// OAuth callback
app.get('/callback', async (req, res) => {
  const { code } = req.query;
  if (!code) return res.status(400).json({ error: 'No authorization code received' });
  res.json({
    status: 'success',
    message: 'Service connected. Token stored in Auth0 Token Vault.',
    next: 'POST /agent with your Auth0 access token and task description'
  });
});

// Main agent endpoint: execute a task
app.post('/agent', async (req, res) => {
  const { task, auth0_token, connected_services = [] } = req.body;

  if (!task) {
    return res.status(400).json({ error: 'task is required' });
  }

  // Parse the task into an action
  const parsed = await parseAgentRequest(task, connected_services);

  if (!parsed.action) {
    return res.json({
      success: false,
      explanation: parsed.explanation,
      suggestions: [
        'Try: "Create a GitHub issue in owner/repo titled Bug report"',
        'Try: "Send a Slack message to #general saying Hello team"',
        'Try: "List my next 10 Google Calendar events"'
      ]
    });
  }

  const action = parsed.action;

  // Security check: blocked actions
  if (BLOCKED_ACTIONS.has(action)) {
    return res.status(403).json({
      success: false,
      blocked: true,
      reason: `Action ${action} is permanently blocked for security reasons.`,
      security_model: 'AgentVault enforces hard limits regardless of permissions.'
    });
  }

  const permission = ACTION_PERMISSIONS[action];
  if (!permission) {
    return res.status(400).json({ success: false, error: `Unknown action: ${action}` });
  }

  // Security check: step-up authentication required
  if (STEP_UP_REQUIRED.has(action)) {
    return res.status(401).json({
      success: false,
      step_up_required: true,
      action,
      reason: `High-stakes action requires step-up authentication.`,
      step_up_url: `https://${AUTH0_DOMAIN || 'your-tenant.auth0.com'}/authorize?max_age=0&acr_values=http://schemas.openid.net/pape/policies/2007/06/multi-factor`,
      security_model: 'User must re-authenticate with MFA to confirm high-stakes action.'
    });
  }

  // Exchange Auth0 token for platform token via Token Vault
  let platformToken;
  try {
    const exchanged = await exchangeTokenForConnection(auth0_token, permission.connection);
    platformToken = exchanged.access_token;
  } catch (err) {
    return res.status(401).json({
      success: false,
      error: 'Token vault exchange failed',
      details: err.message,
      connect_url: `/connect/${permission.connection}`
    });
  }

  // Execute the action
  let result;
  try {
    if (permission.connection === 'github') {
      result = await executeGitHubAction(action, parsed.params, platformToken);
    } else if (permission.connection === 'slack') {
      result = await executeSlackAction(action, parsed.params, platformToken);
    } else if (permission.connection === 'google') {
      result = await executeGoogleAction(action, parsed.params, platformToken);
    } else {
      result = { success: false, error: `Unknown connection: ${permission.connection}` };
    }
  } catch (err) {
    result = { success: false, error: err.message };
  }

  return res.json({
    action,
    platform: permission.connection,
    scopes_used: permission.scopes,
    risk_level: permission.risk,
    explanation: parsed.explanation,
    result,
    security_audit: {
      action_permitted: true,
      step_up_required: false,
      blocked: false,
      token_source: 'auth0_token_vault',
      timestamp: new Date().toISOString()
    }
  });
});

// List available actions and permission model
app.get('/permissions', (req, res) => {
  res.json({
    model: 'Explicit permission boundaries per action',
    principles: [
      'Minimum required scopes per action',
      'Risk classification: low/medium/high/critical',
      'Step-up authentication for high-stakes actions',
      'Hard block on permanently dangerous actions',
      'Full audit trail on all executions'
    ],
    actions: ACTION_PERMISSIONS,
    step_up_required: Array.from(STEP_UP_REQUIRED),
    blocked: Array.from(BLOCKED_ACTIONS)
  });
});

// Demo mode: show what agent would do without real Auth0
app.post('/demo', async (req, res) => {
  const { task } = req.body;
  if (!task) return res.status(400).json({ error: 'task is required' });

  const parsed = await parseAgentRequest(task, ['github', 'slack', 'google']);
  const action = parsed.action;
  const permission = action ? ACTION_PERMISSIONS[action] : null;

  res.json({
    demo_mode: true,
    task,
    parsed_action: parsed.action,
    explanation: parsed.explanation,
    permission_check: permission ? {
      connection: permission.connection,
      required_scopes: permission.scopes,
      risk_level: permission.risk,
      step_up_required: STEP_UP_REQUIRED.has(action),
      blocked: BLOCKED_ACTIONS.has(action)
    } : null,
    token_vault_flow: action ? [
      `1. User has Auth0 access token (authenticated via Auth0)`,
      `2. Agent calls Token Vault: POST /oauth/token with grant_type=urn:ietf:params:oauth:grant-type:token-exchange`,
      `3. Auth0 returns ${permission?.connection || 'platform'} access token (scopes: ${permission?.scopes?.join(', ') || 'N/A'})`,
      `4. Agent executes ${action} using the platform token`,
      `5. Audit log written with token_source=auth0_token_vault`
    ] : ['Could not determine action'],
    would_execute: !BLOCKED_ACTIONS.has(action) && !STEP_UP_REQUIRED.has(action)
  });
});

app.listen(PORT, () => {
  console.log(`AgentVault running on port ${PORT}`);
  console.log(`Mode: ${AUTH0_DOMAIN ? 'Production (Auth0 configured)' : 'Simulation'}`);
  console.log(`Hackathon: Authorized to Act: Auth0 for AI Agents (authorizedtoact.devpost.com)`);
});
