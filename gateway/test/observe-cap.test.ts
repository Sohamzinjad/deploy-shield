import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
process.env.ML_MODE = 'observe';
process.env.OBSERVE_LOG_MAX_PER_MINUTE = '1';
test('observation log cap drops subsequent writes and exposes a counter', async () => {
  const { default: app } = await import('../src/index');
  const upstream = http.createServer((_req, res) => res.end('ok'));
  upstream.listen(0, '127.0.0.1'); await new Promise<void>(r => upstream.once('listening', r));
  const server = app.listen(0, '127.0.0.1'); await new Promise<void>(r => server.once('listening', r));
  const port = (server.address() as any).port;
  let logs = 0;
  const original = global.fetch;
  global.fetch = (async (url: any) => {
    if (String(url).includes('/classify')) return Response.json({ is_malicious: true, label: 'sqli', confidence: 0.99 });
    if (String(url).includes('/api/logs')) logs++;
    if (String(url).includes('/api/apps/app-1')) return Response.json({ status: 'running', targetUrl: `http://127.0.0.1:${(upstream.address() as any).port}` });
    return Response.json({});
  }) as typeof fetch;
  const hit = () => new Promise<number>((resolve, reject) => http.get({ hostname: '127.0.0.1', port, path: '/apps/app-1/' }, res => { res.resume(); res.on('end', () => resolve(res.statusCode!)); }).on('error', reject));
  try {
    assert.equal(await hit(), 200); assert.equal(await hit(), 200);
    await new Promise<void>(r => setImmediate(r));
    assert.equal(logs, 1);
    const stats = await new Promise<any>((resolve, reject) => http.get({ hostname: '127.0.0.1', port, path: '/api/stats' }, res => { let data = ''; res.on('data', c => data += c); res.on('end', () => resolve(JSON.parse(data))); }).on('error', reject));
    assert.equal(stats.observed_dropped, 1);
  } finally { global.fetch = original; await new Promise<void>(r => server.close(() => r())); await new Promise<void>(r => upstream.close(() => r())); }
});
