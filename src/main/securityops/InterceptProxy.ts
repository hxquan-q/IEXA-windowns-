// =============================================================================
// Local interception proxy
//
// A loopback-only forward proxy for authorized web testing. Plain HTTP requests
// are forwarded and recorded (headers redacted); CONNECT is tunneled byte-for-byte
// without breaking TLS, so no certificate is forged and no other user's traffic is
// intercepted. Every request host must be covered by the live engagement scope.
// The proxy never changes the system proxy, listens only on 127.0.0.1 and can be
// stopped at any time.
// =============================================================================
import * as http from 'http';
import * as https from 'https';
import * as net from 'net';
import type { EngagementScopeStore } from './EngagementScope';
import type { TrafficStore } from './TrafficStore';

const MAX_CAPTURE = 65_536;
const MAX_BODY = 4_096;
const HOP_HEADERS = new Set(['proxy-connection', 'proxy-authorization', 'connection', 'keep-alive', 'transfer-encoding', 'upgrade']);

export class InterceptProxy {
  private server?: http.Server;
  private address?: string;
  private readonly sockets = new Set<net.Socket>();
  constructor(private readonly scopes: EngagementScopeStore, private readonly traffic: TrafficStore, private readonly rootSessionId: string) {}

  async start(): Promise<{ address: string; port: number }> {
    if (this.server && this.address) return { address: this.address, port: Number(new URL(this.address).port) };
    const server = http.createServer((request, response) => void this.handle(request, response));
    server.on('connect', (request, socket, head) => this.tunnel(request, socket as net.Socket, head));
    server.on('connection', socket => { this.sockets.add(socket); socket.on('close', () => this.sockets.delete(socket)); });
    server.on('clientError', (_error, socket) => socket.destroy());
    await new Promise<void>((resolve, reject) => {
      server.once('error', reject);
      server.listen(0, '127.0.0.1', () => { server.off('error', reject); resolve(); });
    });
    this.server = server;
    const details = server.address() as net.AddressInfo;
    this.address = `http://127.0.0.1:${details.port}`;
    return { address: this.address, port: details.port };
  }

  status(): { running: boolean; address?: string } {
    return { running: !!this.server, ...(this.address ? { address: this.address } : {}) };
  }

  async stop(): Promise<void> {
    const server = this.server;
    this.server = undefined;
    this.address = undefined;
    for (const socket of this.sockets) socket.destroy();
    this.sockets.clear();
    if (server) await new Promise<void>(resolve => server.close(() => resolve()));
  }

  private async handle(request: http.IncomingMessage, response: http.ServerResponse): Promise<void> {
    let url: URL;
    try {
      if (!/^https?:\/\//i.test(String(request.url || ''))) throw new Error('absolute URL required');
      url = new URL(String(request.url));
    } catch {
      response.writeHead(400, { 'content-type': 'text/plain; charset=utf-8' });
      response.end('代理需要绝对 URL；请把浏览器/客户端显式配置为使用该代理。');
      return;
    }
    try { this.scopes.authorize(url.hostname, 'web'); }
    catch (error) {
      const text = (error as Error).message;
      response.writeHead(403, { 'content-type': 'text/plain; charset=utf-8' });
      response.end(text);
      this.traffic.append({ sessionId: this.trafficSession(), method: request.method || 'GET', url: url.toString(), status: 403, requestHeaders: request.headers, responseHeaders: { 'content-type': 'text/plain' }, source: 'proxy', responseBody: text });
      return;
    }
    const headers: Record<string, string | string[]> = {};
    for (const [name, value] of Object.entries(request.headers)) if (!HOP_HEADERS.has(name.toLowerCase()) && value !== undefined) headers[name] = value;
    let requestBody = '';
    let requestBytes = 0;
    request.on('data', chunk => {
      requestBytes += chunk.length;
      if (requestBody.length < MAX_CAPTURE) requestBody += chunk.toString('utf8').slice(0, MAX_CAPTURE - requestBody.length);
    });
    const transport = url.protocol === 'https:' ? https : http;
    const upstream = transport.request({
      method: request.method, hostname: url.hostname, port: url.port || (url.protocol === 'https:' ? 443 : 80),
      path: `${url.pathname}${url.search}`, headers, rejectUnauthorized: false, timeout: 15_000,
    }, (answer) => {
      let responseBody = '';
      const responseHeaders: Record<string, string | string[]> = {};
      for (const [name, value] of Object.entries(answer.headers)) if (!HOP_HEADERS.has(name.toLowerCase()) && value !== undefined) responseHeaders[name] = value;
      response.writeHead(answer.statusCode || 502, answer.statusMessage, responseHeaders);
      answer.on('data', chunk => {
        if (responseBody.length < MAX_CAPTURE) responseBody += chunk.toString('utf8').slice(0, MAX_CAPTURE - responseBody.length);
      });
      answer.pipe(response);
      answer.on('end', () => {
        this.traffic.append({ sessionId: this.trafficSession(), method: request.method || 'GET', url: url.toString(), status: answer.statusCode || 0,
          requestHeaders: request.headers, responseHeaders: answer.headers, requestBody: requestBody.slice(0, MAX_BODY), responseBody: responseBody.slice(0, MAX_BODY), source: 'proxy' });
      });
    });
    upstream.on('timeout', () => upstream.destroy(new Error('上游超时')));
    upstream.on('error', error => {
      if (!response.headersSent) { response.writeHead(502, { 'content-type': 'text/plain; charset=utf-8' }); response.end(`上游请求失败：${error.message}`); }
      else response.destroy();
    });
    request.on('end', () => {
      void requestBytes;
      if (!upstream.destroyed) upstream.end();
    });
    request.pipe(upstream);
  }

  private tunnel(request: http.IncomingMessage, socket: net.Socket, head: Buffer): void {
    const authority = String(request.url || '');
    const separator = authority.lastIndexOf(':');
    const host = separator > 0 ? authority.slice(0, separator) : authority;
    const port = Number(separator > 0 ? authority.slice(separator + 1) : '443');
    if (!host || !Number.isInteger(port) || port < 1 || port > 65_535) { socket.end('HTTP/1.1 400 Bad Request\r\n\r\n'); return; }
    try { this.scopes.authorize(host, 'web'); }
    catch (error) { socket.end(`HTTP/1.1 403 Forbidden\r\n\r\n${(error as Error).message}`); return; }
    const upstream = net.connect(port, host, () => {
      socket.write('HTTP/1.1 200 Connection Established\r\nProxy-Agent: IEXA\r\n\r\n');
      if (head.length) upstream.write(head);
      upstream.pipe(socket); socket.pipe(upstream);
    });
    upstream.on('error', () => socket.destroy());
    socket.on('error', () => upstream.destroy());
    socket.on('close', () => upstream.destroy());
  }

  private trafficSession(): string { return this.rootSessionId; }
}
