import { LogEntry } from './types';
import { createWriteStream, WriteStream, mkdirSync, existsSync } from 'fs';
import { join } from 'path';

export class Logger {
  private streams: Map<string, WriteStream> = new Map();
  private level: string;
  private logDir: string;

  private static readonly LEVELS: Record<string, number> = {
    debug: 0,
    info: 1,
    warn: 2,
    error: 3,
  };

  constructor(level: string = 'info', logDir: string = './logs') {
    this.level = level;
    this.logDir = logDir;
    if (!existsSync(logDir)) {
      mkdirSync(logDir, { recursive: true });
    }
  }

  private shouldLog(level: string): boolean {
    return (Logger.LEVELS[level] ?? 1) >= (Logger.LEVELS[this.level] ?? 1);
  }

  private getStream(sessionId: string): WriteStream {
    let stream = this.streams.get(sessionId);
    if (!stream) {
      const filePath = join(this.logDir, `session-${sessionId}.jsonl`);
      stream = createWriteStream(filePath, { flags: 'a' });
      this.streams.set(sessionId, stream);
    }
    return stream;
  }

  log(level: string, sessionId: string, type: string, data: Record<string, unknown>): void {
    if (!this.shouldLog(level)) return;

    const entry: LogEntry = {
      timestamp: new Date().toISOString(),
      level,
      sessionId,
      type,
      data,
    };

    const line = JSON.stringify(entry) + '\n';
    this.getStream(sessionId).write(line);

    // Also write to stdout for real-time monitoring
    if (level === 'error' || level === 'warn') {
      process.stderr.write(line);
    }
  }

  debug(sessionId: string, type: string, data: Record<string, unknown>): void {
    this.log('debug', sessionId, type, data);
  }

  info(sessionId: string, type: string, data: Record<string, unknown>): void {
    this.log('info', sessionId, type, data);
  }

  warn(sessionId: string, type: string, data: Record<string, unknown>): void {
    this.log('warn', sessionId, type, data);
  }

  error(sessionId: string, type: string, data: Record<string, unknown>): void {
    this.log('error', sessionId, type, data);
  }

  close(): void {
    for (const stream of this.streams.values()) {
      stream.end();
    }
    this.streams.clear();
  }
}
