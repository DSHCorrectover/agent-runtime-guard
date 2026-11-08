import { describe, it, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { Guard } from '../src/guard';
import { Interceptor } from '../src/interceptor';
import { Analyzer } from '../src/analyzer';
import { Logger } from '../src/logger';
import { JsonRpcRequest, JsonRpcResponse, BehaviorEvent } from '../src/types';

describe('Interceptor', () => {
  let logger: Logger;
  let interceptor: Interceptor;

  beforeEach(() => {
    logger = new Logger('error', '/tmp/guard-test-logs');
    interceptor = new Interceptor(logger);
  });

  it('should parse valid JSON-RPC 2.0 request', () => {
    const raw = JSON.stringify({
      jsonrpc: '2.0',
      id: 1,
      method: 'tools/call',
      params: { name: 'test' },
    });
    const msg = interceptor.parseMessage(raw);
    assert.ok(msg);
    assert.equal(msg.jsonrpc, '2.0');
  });

  it('should reject invalid JSON', () => {
    const msg = interceptor.parseMessage('not json');
    assert.equal(msg, null);
  });

  it('should reject non-2.0 jsonrpc', () => {
    const raw = JSON.stringify({ jsonrpc: '1.0', method: 'test' });
    const msg = interceptor.parseMessage(raw);
    assert.equal(msg, null);
  });

  it('should classify tool methods', () => {
    assert.equal(Interceptor.classifyMethod('tools/call'), 'tool_invocation');
    assert.equal(Interceptor.classifyMethod('tools/list'), 'tool_invocation');
  });

  it('should classify resource methods', () => {
    assert.equal(Interceptor.classifyMethod('resources/read'), 'resource_access');
    assert.equal(Interceptor.classifyMethod('resources/list'), 'resource_access');
  });

  it('should classify prompt methods', () => {
    assert.equal(Interceptor.classifyMethod('prompts/get'), 'prompt_interaction');
    assert.equal(Interceptor.classifyMethod('prompts/list'), 'prompt_interaction');
  });

  it('should track pending requests', () => {
    const request: JsonRpcRequest = {
      jsonrpc: '2.0',
      id: 42,
      method: 'tools/call',
      params: { name: 'test' },
    };
    interceptor.processRequest('sess-1', request);
    assert.equal(interceptor.pendingCount, 1);

    const response: JsonRpcResponse = {
      jsonrpc: '2.0',
      id: 42,
      result: { ok: true },
    };
    interceptor.processResponse('sess-1', response);
    assert.equal(interceptor.pendingCount, 0);
  });
});

describe('Analyzer', () => {
  let logger: Logger;
  let analyzer: Analyzer;

  beforeEach(() => {
    logger = new Logger('error', '/tmp/guard-test-logs');
    analyzer = new Analyzer(logger);
  });

  it('should create profile on first access', () => {
    const profile = analyzer.getProfile('test-session');
    assert.equal(profile.sessionId, 'test-session');
    assert.equal(profile.totalEvents, 0);
  });

  it('should update profile with events', () => {
    const event: BehaviorEvent = {
      id: 'evt-1',
      sessionId: 'test-session',
      timestamp: Date.now(),
      category: 'tool_invocation',
      method: 'tools/call',
      params: { name: 'read_file' },
      fingerprint: 'abc123',
    };
    analyzer.updateProfile(event);
    const profile = analyzer.getProfile('test-session');
    assert.equal(profile.totalEvents, 1);
    assert.equal(profile.categories.get('tool_invocation'), 1);
  });

  it('should compute LOW risk for clean sessions', () => {
    const risk = analyzer.computeRiskLevel('empty-session');
    assert.equal(risk, 'LOW');
  });

  it('should generate behavior report', () => {
    analyzer.getProfile('report-session');
    const report = analyzer.generateReport('report-session');
    assert.equal(report.sessionId, 'report-session');
    assert.equal(report.riskLevel, 'LOW');
    assert.ok(report.summary.includes('report-session'));
  });

  it('should compute deterministic fingerprints', () => {
    const events: BehaviorEvent[] = [
      {
        id: 'e1', sessionId: 's', timestamp: 1, category: 'tool_invocation',
        method: 'tools/call', params: { name: 'a' }, fingerprint: '',
      },
      {
        id: 'e2', sessionId: 's', timestamp: 2, category: 'resource_access',
        method: 'resources/read', params: { uri: 'file:///x' }, fingerprint: '',
      },
    ];
    const fp1 = Analyzer.computeFingerprint(events);
    const fp2 = Analyzer.computeFingerprint(events);
    assert.equal(fp1, fp2);
    assert.equal(fp1.length, 64); // SHA-256 hex
  });
});

describe('Guard', () => {
  let guard: Guard;

  beforeEach(() => {
    guard = new Guard({ logLevel: 'error' });
  });

  it('should start and track sessions', () => {
    guard.startSession('sess-1');
    assert.ok(guard.isSessionActive('sess-1'));
    assert.equal(guard.activeSessionCount, 1);
  });

  it('should end sessions and produce report', () => {
    guard.startSession('sess-1');
    const report = guard.endSession('sess-1');
    assert.ok(!guard.isSessionActive('sess-1'));
    assert.equal(report.sessionId, 'sess-1');
  });

  it('should capture behavior from typed requests/responses', () => {
    const sessionId = 'capture-test';
    guard.startSession(sessionId);

    const request: JsonRpcRequest = {
      jsonrpc: '2.0',
      id: 1,
      method: 'tools/call',
      params: { name: 'list_files', arguments: { path: '/' } },
    };
    guard.processRequest(sessionId, request);

    const response: JsonRpcResponse = {
      jsonrpc: '2.0',
      id: 1,
      result: { content: [{ type: 'text', text: 'file1.txt\nfile2.txt' }] },
    };
    guard.processResponse(sessionId, response);

    const log = guard.getBehaviorLog(sessionId);
    assert.equal(log.length, 1);
    assert.equal(log[0].method, 'tools/call');
    assert.ok(log[0].result);
  });

  it('should capture behavior from raw messages', () => {
    const sessionId = 'raw-test';
    guard.startSession(sessionId);

    const rawReq = JSON.stringify({
      jsonrpc: '2.0',
      id: 10,
      method: 'resources/read',
      params: { uri: 'file:///etc/hosts' },
    });
    guard.processClientMessage(sessionId, rawReq);

    const rawRes = JSON.stringify({
      jsonrpc: '2.0',
      id: 10,
      result: { contents: [{ uri: 'file:///etc/hosts', text: '127.0.0.1 localhost' }] },
    });
    guard.processServerMessage(sessionId, rawRes);

    const log = guard.getBehaviorLog(sessionId);
    assert.equal(log.length, 1);
    assert.equal(log[0].category, 'resource_access');
  });

  it('should emit behavior_captured events', (_, done) => {
    const sessionId = 'event-test';
    guard.startSession(sessionId);

    guard.on('behavior_captured', () => {
      done();
    });

    guard.processRequest(sessionId, {
      jsonrpc: '2.0',
      id: 1,
      method: 'tools/call',
      params: {},
    });
    guard.processResponse(sessionId, {
      jsonrpc: '2.0',
      id: 1,
      result: {},
    });
  });

  it('should compute risk level', () => {
    guard.startSession('risk-test');
    const risk = guard.getRiskLevel('risk-test');
    assert.equal(risk, 'LOW');
  });

  it('should shutdown cleanly', () => {
    guard.startSession('s1');
    guard.startSession('s2');
    guard.shutdown();
    assert.equal(guard.activeSessionCount, 0);
  });

  it('should auto-start session on first message', () => {
    assert.ok(!guard.isSessionActive('auto-session'));
    guard.processRequest('auto-session', {
      jsonrpc: '2.0',
      id: 1,
      method: 'tools/call',
      params: {},
    });
    assert.ok(guard.isSessionActive('auto-session'));
  });
});
