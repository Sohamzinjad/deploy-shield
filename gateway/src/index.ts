import express, { Request, Response, NextFunction } from 'express';
import proxy from 'express-http-proxy';
import crypto from 'crypto';

const app = express();
const PORT = process.env.PORT || 8000;
const ML_SERVICE_URL = process.env.ML_SERVICE_URL || 'http://ml-service:8000';
const API_SERVER_URL = process.env.API_SERVER_URL || 'http://api-server:5000';
const INTERNAL_SERVICE_TOKEN = process.env.INTERNAL_SERVICE_TOKEN || '';
const JWT_SECRET = process.env.JWT_SECRET || 'development-only-change-me';
const FRONTEND_ORIGIN = process.env.FRONTEND_ORIGIN || 'http://localhost:3000';
let CONFIDENCE_THRESHOLD = parseFloat(process.env.CONFIDENCE_THRESHOLD || '0.8');
const ML_MODE = process.env.ML_MODE || 'observe';
const OBSERVE_LOG_MAX_PER_MINUTE = Number(process.env.OBSERVE_LOG_MAX_PER_MINUTE || 600);
if (!Number.isSafeInteger(OBSERVE_LOG_MAX_PER_MINUTE) || OBSERVE_LOG_MAX_PER_MINUTE < 0) throw new Error('OBSERVE_LOG_MAX_PER_MINUTE must be a non-negative integer');
let observeWindowStartedAt = Date.now();
let observeLogsInWindow = 0;
let observedDropped = 0;
let lastClassifierUnavailableLogAt = 0;

function postSecurityLog(payload: Record<string, unknown>): void {
  void Promise.resolve().then(() => fetch(`${API_SERVER_URL}/api/logs`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-Internal-Service-Token': INTERNAL_SERVICE_TOKEN },
    body: JSON.stringify(payload),
    signal: AbortSignal.timeout(1000)
  })).then((response) => {
    if (!response.ok) console.warn(`[Gateway Warning] Failed logging security event: api-server returned HTTP ${response.status}`);
  }).catch((err: any) => console.warn('[Gateway Warning] Failed logging security event:', err?.message || err));
}

function logObservedDetection(req: Request, label: string, confidence: number): void {
  const now = Date.now();
  if (now - observeWindowStartedAt >= 60_000) { observeWindowStartedAt = now; observeLogsInWindow = 0; }
  if (observeLogsInWindow >= OBSERVE_LOG_MAX_PER_MINUTE) { observedDropped++; return; }
  observeLogsInWindow++;
  postSecurityLog({ timestamp: new Date().toISOString(), clientIp: req.ip || req.socket.remoteAddress || '127.0.0.1', method: req.method, path: req.originalUrl, attackType: label.toUpperCase(), confidence, action: 'WOULD_BLOCK' });
}

function logClassifierUnavailable(req: Request): void {
  const now = Date.now();
  if (now - lastClassifierUnavailableLogAt < 30_000) return;
  lastClassifierUnavailableLogAt = now;
  postSecurityLog({ timestamp: new Date().toISOString(), clientIp: req.ip || req.socket.remoteAddress || '127.0.0.1', method: req.method, path: req.originalUrl, attackType: 'CLASSIFIER_ERROR', confidence: 0, action: 'CLASSIFIER_UNAVAILABLE' });
}
if (!['observe', 'enforce'].includes(ML_MODE)) throw new Error('ML_MODE must be observe or enforce');
const ML_TIMEOUT_MS = Number(process.env.ML_TIMEOUT_MS || 2000);
if (!Number.isFinite(ML_TIMEOUT_MS) || ML_TIMEOUT_MS <= 0) throw new Error('ML_TIMEOUT_MS must be positive');
const MAX_BODY_BYTES = Number(process.env.GATEWAY_MAX_BODY_BYTES || 10 * 1024 * 1024);
const MAX_INSPECTION_BYTES = Number(process.env.ML_MAX_BODY_BYTES || 64 * 1024);
if (!Number.isSafeInteger(MAX_BODY_BYTES) || MAX_BODY_BYTES < 1 || MAX_BODY_BYTES > 100 * 1024 * 1024 ||
    !Number.isSafeInteger(MAX_INSPECTION_BYTES) || MAX_INSPECTION_BYTES < 1 || MAX_INSPECTION_BYTES > MAX_BODY_BYTES || MAX_INSPECTION_BYTES > 65536) {
  throw new Error('Invalid body limits: ML_MAX_BODY_BYTES <= 65536 and <= GATEWAY_MAX_BODY_BYTES <= 104857600');
}

// ── Latency tracking ─────────────────────────────────────────────────────────
const MAX_LATENCY_SAMPLES = 1000;
const latencySamples: number[] = [];
let totalRequests = 0;

function recordLatency(ms: number): void {
  latencySamples.push(ms);
  if (latencySamples.length > MAX_LATENCY_SAMPLES) latencySamples.shift();
  totalRequests++;
}

function percentile(sorted: number[], p: number): number {
  if (sorted.length === 0) return 0;
  const idx = Math.ceil((p / 100) * sorted.length) - 1;
  return sorted[Math.max(0, idx)];
}

function getLatencyStats(): { p50_ms: number; p95_ms: number; request_count: number } {
  const sorted = [...latencySamples].sort((a, b) => a - b);
  return {
    p50_ms: Math.round(percentile(sorted, 50)),
    p95_ms: Math.round(percentile(sorted, 95)),
    request_count: totalRequests,
  };
}



// Administrative JSON remains parsed; proxied request bodies stay byte-identical.
app.use('/config', express.json({ limit: '100kb' }));
app.use((req, res, next) => {
  // Capture wire bytes without decompression. Bound total memory per request.
  if (req.readableEnded) { (req as any).rawProxyBody = Buffer.alloc(0); return next(); }
  const chunks: Buffer[] = [];
  let size = 0;
  let rejected = false;
  req.on('data', (chunk: Buffer) => {
    size += chunk.length;
    if (size > MAX_BODY_BYTES) {
      if (!rejected) { rejected = true; res.status(413).json({ error: 'Request body exceeds gateway limit' }); }
      return;
    }
    chunks.push(chunk);
  });
  req.on('end', () => {
    if (rejected) return;
    const raw = Buffer.concat(chunks);
    (req as any).rawProxyBody = raw;
    req.body = raw;
    next();
  });
  req.on('error', next);
});

// Enable CORS for frontend requests
app.use((req: Request, res: Response, next: NextFunction) => {
  const origin = req.header('origin');
  if (origin && FRONTEND_ORIGIN.split(',').map((value) => value.trim()).includes(origin)) {
    res.header('Access-Control-Allow-Origin', origin);
  }
  res.header('Access-Control-Allow-Headers', 'Origin, X-Requested-With, Content-Type, Accept, Authorization');
  res.header('Access-Control-Allow-Methods', 'GET, POST, PUT, DELETE, OPTIONS');
  if (req.method === 'OPTIONS') {
    return res.sendStatus(200);
  }
  next();
});

function isAdminToken(req: Request): boolean {
  const token = req.header('authorization')?.replace(/^Bearer\s+/i, '');
  if (!token) return false;
  const [encodedHeader, encodedPayload, signature] = token.split('.');
  if (!encodedHeader || !encodedPayload || !signature) return false;
  try {
    const header = JSON.parse(Buffer.from(encodedHeader, 'base64url').toString('utf8'));
    const payload = JSON.parse(Buffer.from(encodedPayload, 'base64url').toString('utf8'));
    const expected = crypto.createHmac('sha256', JWT_SECRET).update(`${encodedHeader}.${encodedPayload}`).digest('base64url');
    const expectedBuffer = Buffer.from(expected);
    const signatureBuffer = Buffer.from(signature);
    return header.alg === 'HS256' && payload.role === 'admin' &&
      (!payload.exp || payload.exp > Math.floor(Date.now() / 1000)) &&
      expectedBuffer.length === signatureBuffer.length && crypto.timingSafeEqual(expectedBuffer, signatureBuffer);
  } catch {
    return false;
  }
}

function requireAdmin(req: Request, res: Response, next: NextFunction): void | Response {
  if (!isAdminToken(req)) return res.status(401).json({ error: 'Administrator authentication required' });
  next();
}

// Dynamic Security Sensitivity Control is restricted to dashboard administrators.
app.get('/config', (req: Request, res: Response) => {
  res.json({ confidenceThreshold: CONFIDENCE_THRESHOLD, mlMode: ML_MODE });
});

app.post('/config', requireAdmin, (req: Request, res: Response) => {
  const { threshold } = req.body;
  if (typeof threshold === 'number' && threshold >= 0.1 && threshold <= 1.0) {
    CONFIDENCE_THRESHOLD = threshold;
    console.log(`[Gateway Config] Updated protection sensitivity threshold to ${(CONFIDENCE_THRESHOLD * 100).toFixed(0)}%`);
    return res.json({ success: true, confidenceThreshold: CONFIDENCE_THRESHOLD });
  }
  res.status(400).json({ error: 'Threshold must be a number between 0.1 and 1.0' });
});

// Health check endpoint
app.get('/health', (req: Request, res: Response) => {
  res.json({ service: 'gateway', status: 'ok' });
});

// Latency & throughput stats endpoint
app.get('/api/stats', (req: Request, res: Response) => {
  res.json({ ...getLatencyStats(), confidence_threshold: CONFIDENCE_THRESHOLD, ml_mode: ML_MODE, observed_dropped: observedDropped });
});

// Middleware: ML Classification and Security Interception
const mlSecurityMiddleware = async (req: Request, res: Response, next: NextFunction) => {
  // Skip security classification for gateway health check
  if (req.path === '/health') {
    return next();
  }

  try {
    const contentType = String(req.headers['content-type'] || '').toLowerCase();
    const rawBody = (req as any).rawProxyBody as Buffer;
    const contentEncoding = String(req.headers['content-encoding'] || 'identity').trim().toLowerCase();
    const compressed = contentEncoding !== 'identity';
    const inspectionBytes = rawBody.subarray(0, MAX_INSPECTION_BYTES);
    const textBody = inspectionBytes.toString('utf8');
    const unlabeledText = !contentType && !textBody.includes('\u0000') && Buffer.from(textBody, 'utf8').equals(inspectionBytes);
    const inspectBody = unlabeledText || /^(application\/(json|[\w.+-]+\+json|x-www-form-urlencoded)(?:\s*;|$)|text\/)/.test(contentType);
    if (compressed && rawBody.length) console.warn('[ML ALERT] Compressed body forwarded without ML body inspection');
    else if (inspectBody && rawBody.length > MAX_INSPECTION_BYTES) console.warn('[ML ALERT] Request body inspection truncated at configured limit');
    const payload = {
      method: req.method,
      url: req.originalUrl,
      headers: {
        ...Object.fromEntries(['user-agent', 'content-type', 'accept']
          .filter(name => typeof req.headers[name] === 'string')
          .map(name => [name, String(req.headers[name]).slice(0, 4096)]))
      },
      body: !compressed && inspectBody ? textBody : ''
    };

    // 1. Send request metadata to ml-service /classify endpoint (timed)
    const mlStart = Date.now();
    const mlResponse = await fetch(`${ML_SERVICE_URL}/classify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
      signal: AbortSignal.timeout(ML_TIMEOUT_MS)
    });
    recordLatency(Date.now() - mlStart);

    if (!mlResponse.ok) {
      console.warn(`[Gateway Warning] ML service returned HTTP ${mlResponse.status}`);
      if (ML_MODE === 'observe') { console.error('[ML ALERT] Classifier unavailable; request allowed in observation mode'); logClassifierUnavailable(req); return next(); }
      return res.status(503).json({ error: 'Security classifier unavailable; request was not forwarded' });
    }

    const result: any = await mlResponse.json();
    if (typeof result.is_malicious !== 'boolean' || typeof result.confidence !== 'number' || !Number.isFinite(result.confidence) || result.confidence < 0 || result.confidence > 1 || typeof result.label !== 'string') throw new Error('Invalid classifier response');

    // Record scored request telemetry in api-server
    fetch(`${API_SERVER_URL}/api/telemetry/scored`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Internal-Service-Token': INTERNAL_SERVICE_TOKEN
      },
      body: JSON.stringify({ increment: 1 })
    }).catch(() => {});


    // 2. Check if request is malicious above confidence threshold
    if (result.is_malicious && result.confidence >= CONFIDENCE_THRESHOLD) {
      if (ML_MODE === 'observe') {
        console.warn(`[ML OBSERVE] Would block request | Threat: ${result.label} | Score: ${result.confidence}`);
        logObservedDetection(req, result.label, result.confidence);
        return next();
      }
      console.warn(`[SECURITY BLOCK] Path: ${req.originalUrl} | Threat: ${result.label} | Score: ${result.confidence}`);

      // 3. Log event to api-server
      try {
        await fetch(`${API_SERVER_URL}/api/logs`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'X-Internal-Service-Token': INTERNAL_SERVICE_TOKEN },
          body: JSON.stringify({
            timestamp: new Date().toISOString(),
            clientIp: req.ip || req.socket.remoteAddress || '127.0.0.1',
            method: req.method,
            path: req.originalUrl,
            attackType: result.label.toUpperCase(),
            confidence: result.confidence,
            action: 'BLOCKED'
          })
        });
      } catch (logErr: any) {
        console.error('[Gateway Error] Failed logging event to api-server:', logErr.message);
      }

      // 4. Block request with 403 Forbidden
      return res.status(403).json({
        error: 'Access Denied — Blocked by DeployShield Runtime ML Security Layer',
        threatDetected: result.label,
        confidenceScore: result.confidence,
        timestamp: new Date().toISOString()
      });
    }

    // Benign request -> proceed to routing
    next();
  } catch (err: any) {
    console.error('[Gateway Error] ML classification middleware error:', err.message);
    if (ML_MODE === 'observe') { console.error('[ML ALERT] Classifier unavailable; request allowed in observation mode'); logClassifierUnavailable(req); return next(); }
    return res.status(503).json({ error: 'Security classifier unavailable; request was not forwarded' });
  }
};

// Subdomain-based Vercel-style routing: http://<subdomain>.localhost:8081/*
app.use(async (req: Request, res: Response, next: NextFunction) => {
  const hostHeader = (req.headers.host || '').split(':')[0].toLowerCase();

  // If host is a subdomain like <app>.localhost or <app>.localtest.me
  const isSubdomain =
    hostHeader.endsWith('.localhost') ||
    hostHeader.endsWith('.localtest.me') ||
    (hostHeader.split('.').length > 1 && !['localhost', '127.0.0.1', 'gateway'].includes(hostHeader));

  if (!isSubdomain) {
    return next();
  }

  const subdomain = hostHeader
    .replace(/\.(localhost|localtest\.me)$/, '')
    .split('.')[0];

  if (!subdomain || ['www', 'api', 'gateway', 'admin'].includes(subdomain)) {
    return next();
  }

  // First apply ML security classification to protect subdomain traffic
  mlSecurityMiddleware(req, res, async () => {
    try {
      const apiRes = await fetch(`${API_SERVER_URL}/api/apps/by-domain/${encodeURIComponent(subdomain)}`, {
        headers: { 'X-Internal-Service-Token': INTERNAL_SERVICE_TOKEN }
      });

      if (!apiRes.ok) {
        return res.status(404).json({
          error: `DeployShield: No application found assigned to domain '${hostHeader}'`,
          hint: 'Verify the project name or ID matches your subdomain.'
        });
      }

      const appData: any = await apiRes.json();
      const targetUrl = appData.targetUrl || appData.target_url;
      if (!targetUrl || appData.status !== 'running') {
        return res.status(503).json({
          error: `DeployShield: Application '${appData.name || subdomain}' is not currently running (status: ${appData.status})`
        });
      }

      // Proxy request directly to container root — preserves root-relative paths, SPAs, and WebSockets!
      proxy(targetUrl, {
        parseReqBody: false,
        proxyReqBodyDecorator: (_body, originalReq) => (originalReq as any).rawProxyBody,
        proxyReqOptDecorator: (options) => { delete options.headers['transfer-encoding']; return options; },
        proxyReqPathResolver: (proxyReq) => proxyReq.originalUrl
      })(req, res, next);
    } catch (err: any) {
      console.error(`[Gateway Subdomain Error] Proxy error for domain ${hostHeader}:`, err.message);
      res.status(502).json({ error: `Bad Gateway — Failed proxying request to ${hostHeader}` });
    }
  });
});

// Route: /apps/:appId/* -> Reverse proxy to deployed app container (legacy path routing)
app.use('/apps/:appId', mlSecurityMiddleware, async (req: Request, res: Response, next: NextFunction) => {
  const appIdParam = req.params.appId;
  // Express permits repeated path parameters, which are represented as an
  // array. This route addresses exactly one application, so reject those
  // malformed requests instead of accidentally coercing them into an ID.
  if (Array.isArray(appIdParam) || !appIdParam) {
    return res.status(400).json({ error: 'A single application ID is required' });
  }
  const appId = appIdParam;

  try {
    // Query api-server for app target container address
    const apiRes = await fetch(`${API_SERVER_URL}/api/apps/${appId}`, {
      headers: { 'X-Internal-Service-Token': INTERNAL_SERVICE_TOKEN }
    });
    if (!apiRes.ok) {
      return res.status(404).json({ error: `Application '${appId}' not found in registry` });
    }

    const appData: any = await apiRes.json();
    const targetUrl = appData.targetUrl || appData.target_url;
    if (!targetUrl || appData.status !== 'running') {
      return res.status(503).json({ error: `Application '${appId}' is not currently running (status: ${appData.status})` });
    }

    // Dynamic proxy to container targetUrl
    proxy(targetUrl, {
      parseReqBody: false,
      proxyReqBodyDecorator: (_body, originalReq) => (originalReq as any).rawProxyBody,
      proxyReqOptDecorator: (options) => { delete options.headers['transfer-encoding']; return options; },
      proxyReqPathResolver: (proxyReq) => {
        // Strip /apps/:appId prefix so container receives subpath (e.g. /apps/app-1/hello -> /hello)
        const subpath = proxyReq.originalUrl.replace(new RegExp(`^/apps/${appId}`), '');
        return subpath === '' ? '/' : subpath;
      },
      userResDecorator: (proxyRes, proxyResData) => {
        const contentType = String(proxyRes.headers['content-type'] || '');
        if (!contentType.includes('text/html')) return proxyResData;

        const prefix = `/apps/${encodeURIComponent(appId)}`;
        return proxyResData
          .toString('utf8')
          .replace(/\b(src|href|action)=(['"])\/(?!\/)/gi, `$1=$2${prefix}/`)
          .replace(/url\((['"]?)\/(?!\/)/gi, `url($1${prefix}/`);
      }
    })(req, res, next);
  } catch (err: any) {
    console.error(`[Gateway Error] Proxy error for app ${appId}:`, err.message);
    res.status(502).json({ error: `Bad Gateway — Failed proxying request to app ${appId}` });
  }
});

// Fallback route handler
app.all('*', mlSecurityMiddleware, (req: Request, res: Response) => {
  res.status(404).json({
    message: 'DeployShield Gateway — Unknown route',
    hint: 'Use http://<app-name>.localhost:8081 or /apps/:appId/ to reach deployed applications'
  });
});


if (require.main === module) {
  app.listen(PORT, () => {
    console.log(`Gateway listening on port ${PORT}`);
  });
}

export default app;
