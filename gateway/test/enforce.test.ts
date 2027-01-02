import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
process.env.ML_MODE = 'enforce';
process.env.ML_TIMEOUT_MS = '50';
test('enforcement blocks detections and returns 503 when classifier fails', async () => {
  const { default: app } = await import('../src/index');
  const upstream = http.createServer((_req, res) => res.end('should not reach'));
  upstream.listen(0, '127.0.0.1'); await new Promise<void>(r => upstream.once('listening', r));
  const server = app.listen(0, '127.0.0.1'); await new Promise<void>(r => server.once('listening', r));
  const port = (server.address() as any).port; let mode = 'attack'; const logs: any[] = []; const original = global.fetch;
  global.fetch = (async (url: any, options: any) => {
    if (String(url).includes('/classify')) { if (mode === 'down') throw new Error('offline'); return Response.json({ is_malicious: true, label: 'sqli', confidence: .99 }); }
    if (String(url).includes('/api/logs')) logs.push(JSON.parse(options.body));
    if (String(url).includes('/api/apps/app-1')) return Response.json({ status: 'running', targetUrl: `http://127.0.0.1:${(upstream.address() as any).port}` });
    return Response.json({});
  }) as typeof fetch;
  const hit = () => new Promise<number>((resolve, reject) => http.get({ hostname: '127.0.0.1', port, path: '/apps/app-1/' }, res => { res.resume(); res.on('end', () => resolve(res.statusCode!)); }).on('error', reject));
  try { assert.equal(await hit(), 403); await new Promise<void>(r => setImmediate(r)); assert.equal(logs[0].action, 'BLOCKED'); mode = 'down'; assert.equal(await hit(), 503); }
  finally { global.fetch = original; await new Promise<void>(r => server.close(() => r())); await new Promise<void>(r => upstream.close(() => r())); }
});
