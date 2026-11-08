# Agent Runtime Guard

Real-time MCP behavior monitoring and anomaly detection. Sits between AI clients and MCP servers to capture runtime behavior evidence.

## Overview

Agent Runtime Guard is a lightweight monitoring agent that intercepts MCP (Model Context Protocol) traffic between AI clients and MCP servers. It operates as a transparent proxy, capturing all behavior evidence with cryptographic integrity and detecting anomalies in real-time.

## Design Principles

- **Zero-trust**: Never assumes MCP server behavior is safe
- **Transparent**: Works as a proxy, no changes needed to client or server
- **Evidence-first**: Every action is logged with cryptographic integrity (SHA-256 fingerprints)
- **Real-time**: Anomalies detected as they happen, not after

## Features

- Intercepts MCP protocol messages (JSON-RPC 2.0)
- Captures tool invocations, resource access, and prompt interactions
- Logs all behavior evidence with timestamps
- Computes behavior fingerprints (SHA-256 hash of normalized behavior sequence)
- Detects anomalies: behavior drift, unexpected tool calls, data access patterns
- Emits events: `behavior_captured`, `anomaly_detected`, `policy_violation`
- Risk classification: LOW, MEDIUM, HIGH, CRITICAL

## Installation

```bash
npm install
```

## Usage

```typescript
import { createGuard } from 'agent-runtime-guard';

const guard = createGuard({
  logLevel: 'info',
  enableAnomalyDetection: true,
  enableFingerprinting: true,
});

// Listen for events
guard.on('behavior_captured', (event) => {
  console.log(`Captured: ${event.data.method}`);
});

guard.on('anomaly_detected', (event) => {
  console.log(`Anomaly [${event.data.riskLevel}]: ${event.data.description}`);
});

guard.on('policy_violation', (event) => {
  console.log(`VIOLATION: ${event.data.description}`);
});

// Start a session
guard.startSession('session-001');

// Feed MCP traffic (from client to server)
guard.processClientMessage('session-001', jsonString);

// Feed MCP traffic (from server to client)
guard.processServerMessage('session-001', jsonString);

// Or use typed API
guard.processRequest('session-001', {
  jsonrpc: '2.0',
  id: 1,
  method: 'tools/call',
  params: { name: 'read_file', arguments: { path: '/data' } },
});

guard.processResponse('session-001', {
  jsonrpc: '2.0',
  id: 1,
  result: { content: [{ type: 'text', text: '...' }] },
});

// End session and get report
const report = guard.endSession('session-001');
console.log(report.summary);
console.log(`Risk: ${report.riskLevel}`);

// Cleanup
guard.shutdown();
```

## Architecture

```
AI Client  <-->  [Guard/Interceptor]  <-->  MCP Server
                      |
              +-------+-------+
              |               |
          Analyzer         Logger
        (profiles,       (evidence
         anomalies,       collection,
         risk)            SHA-256)
```

### Components

- **Guard** (`src/guard.ts`): Core orchestrator, manages sessions and events
- **Interceptor** (`src/interceptor.ts`): Parses JSON-RPC 2.0, tracks request/response round-trips
- **Analyzer** (`src/analyzer.ts`): Builds behavior profiles, detects anomalies, classifies risk
- **Logger** (`src/logger.ts`): Structured JSON logging per session (JSONL format)
- **Types** (`src/types.ts`): All TypeScript interfaces

## Building

```bash
npx tsc
```

## Testing

```bash
npx tsc --noEmit  # Type check
node --test --loader ts-node/esm tests/**/*.test.ts  # Run tests
```

## Behavior Categories

| Category | MCP Methods | Description |
|----------|-------------|-------------|
| `tool_invocation` | `tools/*` | Tool calls and their results |
| `resource_access` | `resources/*` | Reading/accessing resources |
| `prompt_interaction` | `prompts/*` | Prompt template interactions |

## Anomaly Detection

| Type | Trigger | Default Risk |
|------|---------|-------------|
| `behavior_drift` | Duration deviates >2x from baseline | MEDIUM/HIGH |
| `unexpected_tool_call` | New method after baseline period | MEDIUM |
| `data_access_pattern` | Resource access exceeds threshold | HIGH |
| `policy_violation` | HIGH or CRITICAL anomaly | Escalated |

## License

MIT
