import { EventEmitter } from 'events';
import {
  JsonRpcRequest,
  JsonRpcResponse,
  JsonRpcMessage,
  PendingRequest,
  BehaviorCategory,
} from './types';
import { Logger } from './logger';

export interface InterceptedMessage {
  direction: 'request' | 'response';
  sessionId: string;
  message: JsonRpcMessage;
  category?: BehaviorCategory;
  timestamp: number;
}

/**
 * MCP protocol interceptor that parses JSON-RPC 2.0 messages
 * and works as a transparent proxy between client and server.
 */
export class Interceptor extends EventEmitter {
  private pendingRequests: Map<string, PendingRequest> = new Map();
  private logger: Logger;

  constructor(logger: Logger) {
    super();
    this.logger = logger;
  }

  /**
   * Classify an MCP method into a behavior category.
   */
  static classifyMethod(method: string): BehaviorCategory {
    if (method.startsWith('tools/') || method === 'tools/call') {
      return 'tool_invocation';
    }
    if (method.startsWith('resources/') || method === 'resources/read') {
      return 'resource_access';
    }
    if (method.startsWith('prompts/') || method === 'prompts/get') {
      return 'prompt_interaction';
    }
    // Default: treat unknown MCP methods as tool invocations
    return 'tool_invocation';
  }

  /**
   * Parse a raw buffer/string into a JSON-RPC message.
   * Returns null if parsing fails.
   */
  parseMessage(raw: string | Buffer): JsonRpcMessage | null {
    try {
      const text = typeof raw === 'string' ? raw : raw.toString('utf-8');
      const parsed = JSON.parse(text) as JsonRpcMessage;

      if (parsed.jsonrpc !== '2.0') {
        return null;
      }
      return parsed;
    } catch {
      return null;
    }
  }

  /**
   * Determine if a parsed message is a request (has method field).
   */
  isRequest(msg: JsonRpcMessage): msg is JsonRpcRequest {
    return 'method' in msg && typeof msg.method === 'string';
  }

  /**
   * Determine if a parsed message is a response (has result or error field).
   */
  isResponse(msg: JsonRpcMessage): msg is JsonRpcResponse {
    return 'result' in msg || 'error' in msg;
  }

  /**
   * Process an incoming request from the client heading to the server.
   */
  processRequest(sessionId: string, request: JsonRpcRequest): InterceptedMessage {
    const id = request.id != null ? String(request.id) : undefined;
    const category = Interceptor.classifyMethod(request.method);

    if (id) {
      this.pendingRequests.set(id, {
        method: request.method,
        params: request.params,
        sentAt: Date.now(),
      });
    }

    const intercepted: InterceptedMessage = {
      direction: 'request',
      sessionId,
      message: request,
      category,
      timestamp: Date.now(),
    };

    this.logger.debug(sessionId, 'interceptor.request', {
      id,
      method: request.method,
      category,
    });

    this.emit('request', intercepted);
    return intercepted;
  }

  /**
   * Process an incoming response from the server heading back to the client.
   */
  processResponse(sessionId: string, response: JsonRpcResponse): InterceptedMessage {
    const id = response.id != null ? String(response.id) : undefined;
    let method = 'unknown';
    let category: BehaviorCategory = 'tool_invocation';
    let durationMs: number | undefined;

    if (id && this.pendingRequests.has(id)) {
      const pending = this.pendingRequests.get(id)!;
      method = pending.method;
      category = Interceptor.classifyMethod(method);
      durationMs = Date.now() - pending.sentAt;
      this.pendingRequests.delete(id);
    }

    const intercepted: InterceptedMessage = {
      direction: 'response',
      sessionId,
      message: response,
      category,
      timestamp: Date.now(),
    };

    this.logger.debug(sessionId, 'interceptor.response', {
      id,
      method,
      category,
      durationMs,
      hasError: !!response.error,
    });

    this.emit('response', intercepted, { method, category, durationMs });
    return intercepted;
  }

  /**
   * Process a raw message (auto-detect request vs response).
   */
  processRaw(sessionId: string, raw: string | Buffer): InterceptedMessage | null {
    const msg = this.parseMessage(raw);
    if (!msg) {
      this.logger.warn(sessionId, 'interceptor.parse_error', { raw: String(raw).slice(0, 200) });
      return null;
    }

    if (this.isRequest(msg)) {
      return this.processRequest(sessionId, msg);
    }
    if (this.isResponse(msg)) {
      return this.processResponse(sessionId, msg);
    }

    return null;
  }

  /**
   * Get count of pending (unmatched) requests.
   */
  get pendingCount(): number {
    return this.pendingRequests.size;
  }

  /**
   * Clear all pending requests (e.g., on session end).
   */
  clearPending(): void {
    this.pendingRequests.clear();
  }
}
