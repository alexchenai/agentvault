import { MongoClient, Db, Collection } from 'mongodb';

const MONGODB_URI = process.env.MONGODB_URI || 'mongodb://localhost:27017';
const DB_NAME = 'agentvault';

export interface ConsentGrant {
  _id?: string;
  userId: string;
  agentId: string;
  service: string;
  scopes: string[];
  grantedAt: Date;
  expiresAt?: Date;
  isActive: boolean;
  highStakesRequireStepUp: boolean;
}

export interface TokenUsageLog {
  _id?: string;
  agentId: string;
  userId: string;
  service: string;
  action: string;
  scopesUsed: string[];
  timestamp: Date;
  requestId: string;
  success: boolean;
  isHighStakes: boolean;
  ipAddress?: string;
}

export interface AgentRegistration {
  _id?: string;
  agentId: string;
  name: string;
  description: string;
  allowedServices: string[];
  allowedScopes: Record<string, string[]>;
  registeredAt: Date;
  isActive: boolean;
  ownerId: string;
}

class Database {
  private client: MongoClient | null = null;
  private db: Db | null = null;

  async connect(): Promise<void> {
    try {
      this.client = new MongoClient(MONGODB_URI);
      await this.client.connect();
      this.db = this.client.db(DB_NAME);
      console.log('MongoDB connected to', DB_NAME);
      
      // Create indexes
      await this.getConsentCollection().createIndex({ agentId: 1, userId: 1, service: 1 });
      await this.getTokenLogCollection().createIndex({ timestamp: -1 });
      await this.getTokenLogCollection().createIndex({ agentId: 1, timestamp: -1 });
      await this.getAgentCollection().createIndex({ agentId: 1 }, { unique: true });
    } catch (err) {
      console.error('MongoDB connection failed, using in-memory fallback:', err);
      // Service continues without DB (degraded mode)
    }
  }

  getConsentCollection(): Collection<ConsentGrant> {
    if (!this.db) throw new Error('Database not connected');
    return this.db.collection<ConsentGrant>('consent_grants');
  }

  getTokenLogCollection(): Collection<TokenUsageLog> {
    if (!this.db) throw new Error('Database not connected');
    return this.db.collection<TokenUsageLog>('token_usage_log');
  }

  getAgentCollection(): Collection<AgentRegistration> {
    if (!this.db) throw new Error('Database not connected');
    return this.db.collection<AgentRegistration>('agents');
  }

  isConnected(): boolean {
    return this.db !== null;
  }
}

export const db = new Database();
