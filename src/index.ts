export { Guard } from './guard';
export { Interceptor } from './interceptor';
export { Analyzer } from './analyzer';
export { Logger } from './logger';
export * from './types';

import { Guard } from './guard';
import { GuardConfig } from './types';

/**
 * Create a new Agent Runtime Guard instance.
 */
export function createGuard(config?: Partial<GuardConfig>): Guard {
  return new Guard(config);
}

/**
 * Main entry point - demonstrates basic usage.
 */
function main(): void {
  const guard = createGuard({
    logLevel: 'info',
    enableAnomalyDetection: true,
    enableFingerprinting: true,
  });

  // Listen for events
  guard.on('behavior_captured', (event) => {
    console.log(`[behavior] ${event.data.method} captured`);
  });

  guard.on('anomaly_detected', (event) => {
    console.log(`[anomaly] ${event.data.type}: ${event.data.description}`);
  });

  guard.on('policy_violation', (event) => {
    console.log(`[policy] VIOLATION (${event.data.riskLevel}): ${event.data.description}`);
  });

  // Start a monitoring session
  const sessionId = 'demo-session-001';
  guard.startSession(sessionId);

  console.log(`Agent Runtime Guard v0.1.0 initialized`);
  console.log(`Session "${sessionId}" active. Monitoring MCP traffic...`);
  console.log(`Use processClientMessage() and processServerMessage() to feed traffic.`);

  // Example: simulate MCP traffic
  guard.processRequest(sessionId, {
    jsonrpc: '2.0',
    id: 1,
    method: 'tools/call',
    params: { name: 'read_file', arguments: { path: '/etc/passwd' } },
  });

  guard.processResponse(sessionId, {
    jsonrpc: '2.0',
    id: 1,
    result: { content: [{ type: 'text', text: 'root:x:0:0:...' }] },
  });

  const report = guard.endSession(sessionId);
  console.log(`\nSession Report: ${report.summary}`);
  console.log(`Risk Level: ${report.riskLevel}`);

  guard.shutdown();
}

// Run if executed directly
if (require.main === module) {
  main();
}
