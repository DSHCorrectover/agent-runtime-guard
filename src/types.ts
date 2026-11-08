// JSON-RPC 2.0 base types
export interface JsonRpcRequest {
  jsonrpc: '2.0';
  id?: string | number;
  method: string;
  params?: unknown;
}

export interface JsonRpcResponse {
  jsonrpc: '2.0';
  id?: string | number;
  result?: unknown;
  error?: JsonRpcError;
}

export interface JsonRpcError {
  code: number;
  message: string;
  data?: unknown;
}

export type JsonRpcMessage = JsonRpcRequest | JsonRpcResponse;

// MCP behavior categories
export type BehaviorCategory = 'tool_invocation' | 'resource_access' | 'prompt_interaction';

export type RiskLevel = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';

export interface BehaviorEvent {
  id: string;
  sessionId: string;
  timestamp: number;
  category: BehaviorCategory;
  method: string;
  params: unknown;
  result?: unknown;
  error?: JsonRpcError;
  durationMs?: number;
  fingerprint: string;
}

export interface AnomalyEvent {
  id: string;
  sessionId: string;
  timestamp: number;
  type: 'behavior_drift' | 'unexpected_tool_call' | 'data_access_pattern' | 'policy_violation';
  riskLevel: RiskLevel;
  description: string;
  details: Record<string, unknown>;
  relatedBehaviorIds: string[];
}

export interface BehaviorProfile {
  sessionId: string;
  createdAt: number;
  updatedAt: number;
  methods: Map<string, MethodStats>;
  categories: Map<BehaviorCategory, number>;
  totalEvents: number;
  baselineFingerprint: string;
}

export interface MethodStats {
  count: number;
  avgDurationMs: number;
  lastSeen: number;
  paramHashes: string[];
}

export interface BehaviorReport {
  sessionId: string;
  generatedAt: number;
  profile: BehaviorProfileSummary;
  anomalies: AnomalyEvent[];
  riskLevel: RiskLevel;
  summary: string;
}

export interface BehaviorProfileSummary {
  sessionId: string;
  totalEvents: number;
  methodsUsed: string[];
  categories: Record<BehaviorCategory, number>;
  duration: number;
  baselineFingerprint: string;
}

export interface GuardConfig {
  enableAnomalyDetection: boolean;
  enableFingerprinting: boolean;
  anomalyThresholds: AnomalyThresholds;
  logLevel: 'debug' | 'info' | 'warn' | 'error';
}

export interface AnomalyThresholds {
  // Max standard deviations from mean before flagging
  driftSigma: number;
  // Max calls to a method not seen in baseline
  maxUnexpectedCalls: number;
  // Max unique resource access patterns
  maxResourcePatterns: number;
}

export interface LogEntry {
  timestamp: string;
  level: string;
  sessionId: string;
  type: string;
  data: Record<string, unknown>;
}

export interface PendingRequest {
  method: string;
  params: unknown;
  sentAt: number;
}

export type GuardEventType = 'behavior_captured' | 'anomaly_detected' | 'policy_violation';

export interface GuardEvent {
  type: GuardEventType;
  data: BehaviorEvent | AnomalyEvent;
}
