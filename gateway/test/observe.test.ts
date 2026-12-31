import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';

process.env.ML_MODE = 'observe';
process.env.ML_TIMEOUT_MS = '50';
test('observation mode forwards requests on detections and classifier failures', async () => {
  const { default: app } = await import('../src/index');
  const upstream = http.createServer((_req, res) => res.end('upstream reached'));
  upstream.listen(0, '127.0.0.1');
  await new Promise<void>(resolve => upstream.once('listening', resolve));
  const upstreamPort = (upstream.address() as any).port;
  const server = app.listen(0, '127.0.0.1');
  await new Promise<void>(resolve => server.once('listening', resolve));
  const port = (server.address() as any).port;
  const original = global.fetch;
  let mode = 'attack';
  let received: any;
  global.fetch = (async (url: any, options: any) => {
    if (String(url).includes('/classify')) {
      received = JSON.parse(options.body);
      if (mode === 'unavailable') throw new Error('offline');
      if (mode === 'invalid') return new Response('{}');
      if (mode === 'timeout') return await new Promise((_, reject) => options.signal.addEventListener('abort', () => reject(new Error('timeout'))));
      return Response.json({ is_malicious: true, label: 'sqli', confidence: 0.99 });
    }
    if (String(url).includes('/api/apps/app-1')) return Response.json({ status: 'running', targetUrl: `http://127.0.0.1:${upstreamPort}` });
    return Response.json({});
  }) as typeof fetch;
  const request = () => new Promise<number>((resolve, reject) => {
    const req = http.request({ hostname: '127.0.0.1', port, path: '/unknown?q=1', method: 'POST', headers: { 'content-type': 'application/json', 'user-agent': 'test' } }, res => { res.resume(); res.on('end', () => resolve(res.statusCode!)); });
    req.on('error', reject); req.end('{"value":"hello"}');
  });
  const proxyRequest = () => new Promise<string>((resolve, reject) => {
    http.get({ hostname: '127.0.0.1', port, path: '/apps/app-1/hello' }, res => {
      let body = ''; res.on('data', chunk => body += chunk); res.on('end', () => resolve(`${res.statusCode}:${body}`));
    }).on('error', reject);
  });
  try {
    for (mode of ['attack', 'unavailable', 'invalid', 'timeout']) assert.equal(await request(), 404);
    assert.equal(received.url, '/unknown?q=1');
    assert.equal(received.body, '{"value":"hello"}');
    assert.equal(received.headers['user-agent'], 'test');
    for (mode of ['attack', 'unavailable', 'invalid', 'timeout']) assert.equal(await proxyRequest(), '200:upstream reached');
  } finally {
    global.fetch = original;
    await new Promise<void>(resolve => server.close(() => resolve()));
    await new Promise<void>(resolve => upstream.close(() => resolve()));
  }
});
