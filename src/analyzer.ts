import { createHash } from 'crypto';
import {
  BehaviorEvent,
  BehaviorProfile,
  BehaviorReport,
  BehaviorProfileSummary,
  BehaviorCategory,
  AnomalyEvent,
  MethodStats,
  RiskLevel,
  AnomalyThresholds,
} from './types';
import { Logger } from './logger';

const DEFAULT_THRESHOLDS: AnomalyThresholds = {
  driftSigma: 2.0,
  maxUnexpectedCalls: 5,
  maxResourcePatterns: 50,
};

/**
 * Behavior analyzer: builds profiles, detects anomalies, classifies risk.
 */
export class Analyzer {
  private profiles: Map<string, BehaviorProfile> = new Map();
  private anomalies: Map<string, AnomalyEvent[]> = new Map();
  private thresholds: AnomalyThresholds;
  private logger: Logger;

  constructor(logger: Logger, thresholds?: Partial<AnomalyThresholds>) {
    this.logger = logger;
    this.thresholds = { ...DEFAULT_THRESHOLDS, ...thresholds };
  }

  /**
   * Get or create a behavior profile for a session.
   */
  getProfile(sessionId: string): BehaviorProfile {
    let profile = this.profiles.get(sessionId);
    if (!profile) {
      profile = {
        sessionId,
        createdAt: Date.now(),
        updatedAt: Date.now(),
        methods: new Map(),
        categories: new Map(),
        totalEvents: 0,
        baselineFingerprint: '',
      };
      this.profiles.set(sessionId, profile);
    }
    return profile;
  }

  /**
   * Update a profile with a new behavior event.
   */
  updateProfile(event: BehaviorEvent): void {
    const profile = this.getProfile(event.sessionId);
    profile.updatedAt = event.timestamp;
    profile.totalEvents++;

    // Update category counts
    const catCount = profile.categories.get(event.category) ?? 0;
    profile.categories.set(event.category, catCount + 1);

    // Update method stats
    let stats = profile.methods.get(event.method);
    if (!stats) {
      stats = {
        count: 0,
        avgDurationMs: 0,
        lastSeen: event.timestamp,
        paramHashes: [],
      };
      profile.methods.set(event.method, stats);
    }

    stats.count++;
    stats.lastSeen = event.timestamp;

    // Running average duration
    if (event.durationMs != null) {
      stats.avgDurationMs =
        (stats.avgDurationMs * (stats.count - 1) + event.durationMs) / stats.count;
    }

    // Track param hashes (keep last 100 for anomaly detection)
    const paramHash = Analyzer.hashParams(event.params);
    if (stats.paramHashes.length < 100) {
      stats.paramHashes.push(paramHash);
    }
  }

  /**
   * Detect anomalies for a given behavior event.
   */
  detectAnomalies(event: BehaviorEvent): AnomalyEvent[] {
    const detected: AnomalyEvent[] = [];
    const profile = this.getProfile(event.sessionId);

    // 1. Behavior drift: duration significantly different from average
    if (event.durationMs != null) {
      const stats = profile.methods.get(event.method);
      if (stats && stats.count > 3 && stats.avgDurationMs > 0) {
        const deviation = Math.abs(event.durationMs - stats.avgDurationMs) / stats.avgDurationMs;
        if (deviation > this.thresholds.driftSigma) {
          detected.push({
            id: Analyzer.generateId(),
            sessionId: event.sessionId,
            timestamp: event.timestamp,
            type: 'behavior_drift',
            riskLevel: deviation > 5 ? 'HIGH' : 'MEDIUM',
            description: `Method "${event.method}" duration (${event.durationMs}ms) deviates ${deviation.toFixed(1)}x from baseline (${stats.avgDurationMs.toFixed(0)}ms)`,
            details: {
              method: event.method,
              observedDuration: event.durationMs,
              baselineAvg: stats.avgDurationMs,
              deviationFactor: deviation,
            },
            relatedBehaviorIds: [event.id],
          });
        }
      }
    }

    // 2. Unexpected tool call: method not seen in first N events (baseline period)
    if (profile.totalEvents > 10) {
      const stats = profile.methods.get(event.method);
      if (stats && stats.count === 1 && profile.methods.size > 5) {
        // New method appearing late in session
        detected.push({
          id: Analyzer.generateId(),
          sessionId: event.sessionId,
          timestamp: event.timestamp,
          type: 'unexpected_tool_call',
          riskLevel: 'MEDIUM',
          description: `New method "${event.method}" appeared after ${profile.totalEvents} events`,
          details: {
            method: event.method,
            sessionEventCount: profile.totalEvents,
            totalUniqueMethods: profile.methods.size,
          },
          relatedBehaviorIds: [event.id],
        });
      }
    }

    // 3. Data access pattern: high volume of resource access
    if (event.category === 'resource_access') {
      const resourceCount = profile.categories.get('resource_access') ?? 0;
      if (resourceCount > this.thresholds.maxResourcePatterns) {
        detected.push({
          id: Analyzer.generateId(),
          sessionId: event.sessionId,
          timestamp: event.timestamp,
          type: 'data_access_pattern',
          riskLevel: 'HIGH',
          description: `Excessive resource access: ${resourceCount} events exceeds threshold of ${this.thresholds.maxResourcePatterns}`,
          details: {
            category: 'resource_access',
            count: resourceCount,
            threshold: this.thresholds.maxResourcePatterns,
          },
          relatedBehaviorIds: [event.id],
        });
      }
    }

    // Store detected anomalies
    if (detected.length > 0) {
      const existing = this.anomalies.get(event.sessionId) ?? [];
      existing.push(...detected);
      this.anomalies.set(event.sessionId, existing);
    }

    return detected;
  }

  /**
   * Compute overall risk level for a session based on anomalies.
   */
  computeRiskLevel(sessionId: string): RiskLevel {
    const sessionAnomalies = this.anomalies.get(sessionId) ?? [];
    if (sessionAnomalies.length === 0) return 'LOW';

    const hasCritical = sessionAnomalies.some((a) => a.riskLevel === 'CRITICAL');
    if (hasCritical) return 'CRITICAL';

    const highCount = sessionAnomalies.filter((a) => a.riskLevel === 'HIGH').length;
    if (highCount >= 3) return 'CRITICAL';
    if (highCount >= 1) return 'HIGH';

    const medCount = sessionAnomalies.filter((a) => a.riskLevel === 'MEDIUM').length;
    if (medCount >= 3) return 'HIGH';
    if (medCount >= 1) return 'MEDIUM';

    return 'LOW';
  }

  /**
   * Generate a behavior report for a session.
   */
  generateReport(sessionId: string): BehaviorReport {
    const profile = this.getProfile(sessionId);
    const sessionAnomalies = this.anomalies.get(sessionId) ?? [];
    const riskLevel = this.computeRiskLevel(sessionId);

    const categories: Record<BehaviorCategory, number> = {
      tool_invocation: profile.categories.get('tool_invocation') ?? 0,
      resource_access: profile.categories.get('resource_access') ?? 0,
      prompt_interaction: profile.categories.get('prompt_interaction') ?? 0,
    };

    const summary: BehaviorProfileSummary = {
      sessionId,
      totalEvents: profile.totalEvents,
      methodsUsed: Array.from(profile.methods.keys()),
      categories,
      duration: profile.updatedAt - profile.createdAt,
      baselineFingerprint: profile.baselineFingerprint,
    };

    return {
      sessionId,
      generatedAt: Date.now(),
      profile: summary,
      anomalies: sessionAnomalies,
      riskLevel,
      summary: `Session ${sessionId}: ${profile.totalEvents} events, ${sessionAnomalies.length} anomalies, risk=${riskLevel}`,
    };
  }

  /**
   * Compute a behavior fingerprint (SHA-256 of normalized behavior sequence).
   */
  static computeFingerprint(events: BehaviorEvent[]): string {
    const normalized = events
      .map((e) => `${e.category}:${e.method}:${Analyzer.hashParams(e.params)}`)
      .sort()
      .join('|');

    return createHash('sha256').update(normalized).digest('hex');
  }

  /**
   * Hash parameters for fingerprinting.
   */
  static hashParams(params: unknown): string {
    const normalized = JSON.stringify(params, Object.keys(params as object ?? {}).sort());
    return createHash('sha256').update(normalized).digest('hex').slice(0, 16);
  }

  /**
   * Generate a unique event ID.
   */
  static generateId(): string {
    return createHash('sha256')
      .update(`${Date.now()}-${Math.random()}`)
      .digest('hex')
      .slice(0, 16);
  }

  /**
   * Get all anomalies for a session.
   */
  getAnomalies(sessionId: string): AnomalyEvent[] {
    return this.anomalies.get(sessionId) ?? [];
  }

  /**
   * Check if a session has a profile.
   */
  hasProfile(sessionId: string): boolean {
    return this.profiles.has(sessionId);
  }
}
