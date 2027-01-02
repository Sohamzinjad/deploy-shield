import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { gzipSync } from 'node:zlib';

process.env.ML_MODE = 'observe';
process.env.INTERNAL_SERVICE_TOKEN = 'test-gateway-token';
process.env.ML_TIMEOUT_MS = '50';
process.env.GATEWAY_MAX_BODY_BYTES = '4096';
process.env.ML_MAX_BODY_BYTES = '64';
test('observation mode forwards requests on detections and classifier failures', async () => {
  const { default: app } = await import('../src/index');
  const upstream = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', chunk => chunks.push(Buffer.from(chunk)));
    req.on('end', () => res.end(req.method === 'GET' ? 'upstream reached' : Buffer.concat(chunks)));
  });
  upstream.listen(0, '127.0.0.1');
  await new Promise<void>(resolve => upstream.once('listening', resolve));
  const upstreamPort = (upstream.address() as any).port;
  const server = app.listen(0, '127.0.0.1');
  await new Promise<void>(resolve => server.once('listening', resolve));
  const port = (server.address() as any).port;
  const original = global.fetch;
  const originalWarn = console.warn;
  const warnings: string[] = [];
  console.warn = (...args: unknown[]) => { warnings.push(args.map(String).join(' ')); };
  let mode = 'attack';
  let received: any;
  const securityLogs: Array<{ payload: any; token: string }> = [];
  let logBehavior = 'ok';
  global.fetch = (async (url: any, options: any) => {
    if (String(url).includes('/classify')) {
      received = JSON.parse(options.body);
      if (mode === 'unavailable') throw new Error('offline');
      if (mode === 'invalid') return new Response('{}');
      if (mode === 'timeout') return await new Promise((_, reject) => options.signal.addEventListener('abort', () => reject(new Error('timeout'))));
      return Response.json({ is_malicious: true, label: 'sqli', confidence: 0.99 });
    }
    if (String(url).includes('/api/logs')) {
      securityLogs.push({ payload: JSON.parse(options.body), token: options.headers['X-Internal-Service-Token'] });
      if (logBehavior === 'fail') throw new Error('api offline');
      if (logBehavior === 'hang') return await new Promise((_, reject) => options.signal.addEventListener('abort', () => reject(new Error('log timeout'))));
      return Response.json({});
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
  const proxyBody = (body: string, contentType?: string) => new Promise<string>((resolve, reject) => {
    const req = http.request({ hostname: '127.0.0.1', port, path: '/apps/app-1/api?q=1', method: 'POST',
      headers: { ...(contentType ? { 'content-type': contentType } : {}), 'user-agent': '<script>alert(1)</script>',
        accept: 'application/json', authorization: 'secret', cookie: 'session=secret' } }, res => {
      let data = ''; res.on('data', chunk => data += chunk); res.on('end', () => resolve(data));
    });
    req.on('error', reject); req.end(body);
  });
  const proxyBytes = (body: Buffer, headers: Record<string, string>) => new Promise<{status: number, body: Buffer}>((resolve, reject) => {
    const req = http.request({ hostname: '127.0.0.1', port, path: '/apps/app-1/api', method: 'POST', headers }, res => {
      const chunks: Buffer[] = []; res.on('data', chunk => chunks.push(Buffer.from(chunk)));
      res.on('end', () => resolve({status: res.statusCode!, body: Buffer.concat(chunks)}));
    });
    req.on('error', reject);
    req.write(body.subarray(0, Math.floor(body.length / 2)));
    req.end(body.subarray(Math.floor(body.length / 2)));
  });
  try {
    for (mode of ['attack', 'unavailable', 'invalid', 'timeout']) assert.equal(await request(), 404);
    const config = await new Promise<any>((resolve, reject) => http.get({ hostname: '127.0.0.1', port, path: '/config' }, res => { let data = ''; res.on('data', c => data += c); res.on('end', () => resolve(JSON.parse(data))); }).on('error', reject));
    assert.equal(config.mlMode, 'observe');
    assert.equal(received.url, '/unknown?q=1');
    assert.equal(received.body, '{"value":"hello"}');
    assert.equal(received.headers['user-agent'], 'test');
    for (mode of ['attack', 'unavailable', 'invalid', 'timeout']) assert.equal(await proxyRequest(), '200:upstream reached');
    await new Promise<void>(resolve => setImmediate(resolve));
    assert.equal(securityLogs.filter(row => row.payload.action === 'WOULD_BLOCK').length, 2);
    assert.ok(securityLogs.filter(row => row.payload.action === 'WOULD_BLOCK').every(row => row.token === 'test-gateway-token'));
    assert.equal(securityLogs.filter(row => row.payload.action === 'CLASSIFIER_UNAVAILABLE').length, 1);
    mode = 'attack'; logBehavior = 'fail';
    assert.equal(await proxyRequest(), '200:upstream reached');
    logBehavior = 'hang';
    assert.equal(await proxyRequest(), '200:upstream reached');
    mode = 'attack'; logBehavior = 'ok';
    for (const [body, type] of [['{ "x": "a&b" }', 'application/json'], ['x=a%26b&x=c', 'application/x-www-form-urlencoded']]) {
      assert.equal(await proxyBody(body, type), body);
      assert.equal(received.body, body);
      assert.equal(received.headers['user-agent'], '<script>alert(1)</script>');
      assert.equal(received.headers.accept, 'application/json');
      assert.equal(received.headers.authorization, undefined);
      assert.equal(received.headers.cookie, undefined);
    }
    assert.equal(await proxyBody('binary payload', 'application/octet-stream'), 'binary payload');
    assert.equal(received.body, '');
    assert.equal(await proxyBody('plain untyped body'), 'plain untyped body');
    assert.equal(received.body, 'plain untyped body');
    const longBody = Buffer.from('x'.repeat(200));
    const longResponse = await proxyBytes(longBody, { 'content-type': 'text/plain' });
    assert.equal(longResponse.status, 200);
    assert.deepEqual(longResponse.body, longBody);
    assert.equal(received.body, 'x'.repeat(64));
    assert.ok(warnings.some(message => message.includes('inspection truncated')));
    const zipped = gzipSync(Buffer.from('{"test":"compressed"}'));
    const gzipResponse = await proxyBytes(zipped, { 'content-type': 'application/json', 'content-encoding': 'gzip' });
    assert.equal(gzipResponse.status, 200);
    assert.deepEqual(gzipResponse.body, zipped);
    assert.equal(received.body, '');
    assert.ok(warnings.some(message => message.includes('Compressed body forwarded')));
    const oversized = await proxyBytes(Buffer.alloc(4097, 120), { 'content-type': 'text/plain' });
    assert.equal(oversized.status, 413);
  } finally {
    global.fetch = original;
    console.warn = originalWarn;
    await new Promise<void>(resolve => server.close(() => resolve()));
    await new Promise<void>(resolve => upstream.close(() => resolve()));
  }
});
