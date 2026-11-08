import { EventEmitter } from 'events';
import { createHash } from 'crypto';
import {
  BehaviorEvent,
  BehaviorCategory,
  GuardConfig,
  GuardEvent,
  GuardEventType,
  JsonRpcRequest,
  JsonRpcResponse,
  AnomalyEvent,
  BehaviorReport,
  RiskLevel,
} from './types';
import { Interceptor } from './interceptor';
import { Analyzer } from './analyzer';
import { Logger } from './logger';

const DEFAULT_CONFIG: GuardConfig = {
  enableAnomalyDetection: true,
  enableFingerprinting: true,
  anomalyThresholds: {
    driftSigma: 2.0,
    maxUnexpectedCalls: 5,
    maxResourcePatterns: 50,
  },
  logLevel: 'info',
};

/**
 * Agent Runtime Guard - sits between AI clients and MCP servers
 * to capture runtime behavior evidence with zero-trust monitoring.
 */
export class Guard extends EventEmitter {
  private interceptor: Interceptor;
  private analyzer: Analyzer;
  private logger: Logger;
  private config: GuardConfig;
  private behaviorLog: Map<string, BehaviorEvent[]> = new Map();
  private activeSessions: Set<string> = new Set();

  constructor(config?: Partial<GuardConfig>) {
    super();
    this.config = { ...DEFAULT_CONFIG, ...config };
    this.logger = new Logger(this.config.logLevel);
    this.interceptor = new Interceptor(this.logger);
    this.analyzer = new Analyzer(this.logger, this.config.anomalyThresholds);

    this.setupInterceptorHandlers();
  }

  private setupInterceptorHandlers(): void {
    // When a request comes through, create a behavior event
    this.interceptor.on('request', (intercepted) => {
      const { sessionId, message, category } = intercepted;
      const request = message as JsonRpcRequest;

      const event: BehaviorEvent = {
        id: Analyzer.generateId(),
        sessionId,
        timestamp: intercepted.timestamp,
        category: category ?? 'tool_invocation',
        method: request.method,
        params: request.params ?? null,
        fingerprint: this.computeEventFingerprint(sessionId, request.method, category, request.params),
      };

      this.recordBehavior(sessionId, event);
    });

    // When a response comes through, update the behavior event with results
    this.interceptor.on('response', (intercepted, meta: { method: string; category: BehaviorCategory; durationMs?: number }) => {
      const { sessionId, message } = intercepted;
      const response = message as JsonRpcResponse;

      const events = this.behaviorLog.get(sessionId) ?? [];
      // Find the matching request event (last one with same method)
      const matchEvent = [...events].reverse().find(
        (e) => e.method === meta.method && e.result === undefined && e.error === undefined
      );

      if (matchEvent) {
        matchEvent.result = response.result ?? null;
        matchEvent.error = response.error;
        matchEvent.durationMs = meta.durationMs;

        // Re-log with complete data
        this.logger.info(sessionId, 'behavior.complete', {
          eventId: matchEvent.id,
          method: matchEvent.method,
          category: matchEvent.category,
          durationMs: matchEvent.durationMs,
          hasError: !!matchEvent.error,
        });

        // Run anomaly detection on completed round-trip
        if (this.config.enableAnomalyDetection) {
          const anomalies = this.analyzer.detectAnomalies(matchEvent);
          for (const anomaly of anomalies) {
            this.emitAnomaly(sessionId, anomaly);
          }
        }

        this.emitEvent('behavior_captured', matchEvent);
      }
    });
  }

  /**
   * Start monitoring a new session.
   */
  startSession(sessionId: string): void {
    this.activeSessions.add(sessionId);
    this.behaviorLog.set(sessionId, []);
    this.logger.info(sessionId, 'session.start', { sessionId });
  }

  /**
   * Process a raw message from client to server (request direction).
   */
  processClientMessage(sessionId: string, raw: string | Buffer): void {
    if (!this.activeSessions.has(sessionId)) {
      this.startSession(sessionId);
    }
    this.interceptor.processRaw(sessionId, raw);
  }

  /**
   * Process a raw message from server to client (response direction).
   */
  processServerMessage(sessionId: string, raw: string | Buffer): void {
    if (!this.activeSessions.has(sessionId)) {
      this.startSession(sessionId);
    }
    this.interceptor.processRaw(sessionId, raw);
  }

  /**
   * Process a typed request directly.
   */
  processRequest(sessionId: string, request: JsonRpcRequest): void {
    if (!this.activeSessions.has(sessionId)) {
      this.startSession(sessionId);
    }
    this.interceptor.processRequest(sessionId, request);
  }

  /**
   * Process a typed response directly.
   */
  processResponse(sessionId: string, response: JsonRpcResponse): void {
    if (!this.activeSessions.has(sessionId)) {
      this.startSession(sessionId);
    }
    this.interceptor.processResponse(sessionId, response);
  }

  /**
   * End a session and generate final report.
   */
  endSession(sessionId: string): BehaviorReport {
    this.activeSessions.delete(sessionId);
    this.interceptor.clearPending();

    const report = this.analyzer.generateReport(sessionId);

    this.logger.info(sessionId, 'session.end', {
      totalEvents: report.profile.totalEvents,
      anomalyCount: report.anomalies.length,
      riskLevel: report.riskLevel,
    });

    return report;
  }

  /**
   * Get current risk level for a session.
   */
  getRiskLevel(sessionId: string): RiskLevel {
    return this.analyzer.computeRiskLevel(sessionId);
  }

  /**
   * Get behavior report for a session without ending it.
   */
  getReport(sessionId: string): BehaviorReport {
    return this.analyzer.generateReport(sessionId);
  }

  /**
   * Get all captured behavior events for a session.
   */
  getBehaviorLog(sessionId: string): BehaviorEvent[] {
    return this.behaviorLog.get(sessionId) ?? [];
  }

  /**
   * Get all anomalies for a session.
   */
  getAnomalies(sessionId: string): AnomalyEvent[] {
    return this.analyzer.getAnomalies(sessionId);
  }

  /**
   * Check if a session is active.
   */
  isSessionActive(sessionId: string): boolean {
    return this.activeSessions.has(sessionId);
  }

  /**
   * Get count of active sessions.
   */
  get activeSessionCount(): number {
    return this.activeSessions.size;
  }

  /**
   * Shut down the guard and close all log streams.
   */
  shutdown(): void {
    for (const sessionId of this.activeSessions) {
      this.endSession(sessionId);
    }
    this.logger.close();
    this.removeAllListeners();
  }

  // --- Private helpers ---

  private recordBehavior(sessionId: string, event: BehaviorEvent): void {
    const events = this.behaviorLog.get(sessionId) ?? [];
    events.push(event);
    this.behaviorLog.set(sessionId, events);

    // Update analyzer profile
    this.analyzer.updateProfile(event);

    this.logger.debug(sessionId, 'behavior.recorded', {
      eventId: event.id,
      method: event.method,
      category: event.category,
    });
  }

  private computeEventFingerprint(
    sessionId: string,
    method: string,
    category?: BehaviorCategory,
    params?: unknown
  ): string {
    if (!this.config.enableFingerprinting) return '';

    const data = `${sessionId}:${category ?? ''}:${method}:${JSON.stringify(params ?? '')}`;
    return createHash('sha256').update(data).digest('hex');
  }

  private emitAnomaly(sessionId: string, anomaly: AnomalyEvent): void {
    this.logger.warn(sessionId, 'anomaly.detected', {
      anomalyId: anomaly.id,
      type: anomaly.type,
      riskLevel: anomaly.riskLevel,
      description: anomaly.description,
    });

    this.emitEvent('anomaly_detected', anomaly);

    // Policy violations are a special type of anomaly
    if (anomaly.riskLevel === 'HIGH' || anomaly.riskLevel === 'CRITICAL') {
      this.emitEvent('policy_violation', anomaly);
    }
  }

  private emitEvent(type: GuardEventType, data: BehaviorEvent | AnomalyEvent): void {
    const event: GuardEvent = { type, data };
    this.emit(type, event);
    this.emit('event', event);
  }
}
