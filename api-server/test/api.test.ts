import request from 'supertest';
import app from '../src/index';
import { generateToken } from '../src/auth';

// Mock pg pool so tests run independently of external DB connection
jest.mock('../src/db', () => ({
  __esModule: true,
  pool: {
    query: jest.fn(async (sql: string, params?: any[]) => {
      if (sql.includes('app_stats')) {
        return { rows: [{ total_blocked: 5, blocks_by_type: { SQLI: 3, XSS: 2 } }] };
      }
      if (sql.includes('GROUP BY attack_type')) {
        return { rows: [{ attack_type: 'SQLI', cnt: 2 }] };
      }
      if (sql.includes('system_metrics')) {
        return { rows: [{ value: '50' }] };
      }
      if (sql.includes('SELECT * FROM apps WHERE id')) {
        const id = params && params[0];
        return { rows: [{ id: id || 'test-app', name: 'Test App', status: 'running' }] };
      }
      if (sql.includes('SELECT * FROM apps')) {
        return { rows: [{ id: 'app-1', name: 'Test App 1', status: 'running' }] };
      }
      if (sql.includes('DELETE FROM apps WHERE id')) {
        return { rowCount: 1, rows: [{ id: params && params[0] }] };
      }
      if (sql.includes('DELETE FROM apps')) {
        return { rowCount: 1, rows: [{ id: 'app-1' }] };
      }
      if (sql.includes('SELECT * FROM security_logs')) {
        return { rows: [{ id: 'evt-1', attack_type: 'SQLI', action: 'BLOCKED', timestamp: new Date().toISOString() }] };
      }
      if (sql.includes('INSERT INTO')) {
        return { rows: [] };
      }
      return { rows: [] };
    })
  },
  runMigrations: jest.fn().mockResolvedValue(true)
}));

describe('DeployShield API Server Integration Tests', () => {
  let validToken: string;

  beforeAll(() => {
    process.env.INTERNAL_SERVICE_TOKEN = 'test-internal-service-token';
    process.env.ADMIN_USER = 'testadmin';
    process.env.ADMIN_PASSWORD = 'testpassword123';
    validToken = generateToken({ username: 'testadmin', role: 'admin' });
  });

  describe('Health Endpoint', () => {
    it('GET /health/ready checks database connectivity', async () => {
      const res = await request(app).get('/health/ready');
      expect(res.status).toBe(200);
      expect(res.body).toEqual({ status: 'ready' });
    });
    it('GET /health should return 200 and status ok', async () => {
      const res = await request(app).get('/health');
      expect(res.status).toBe(200);
      expect(res.body).toEqual({ service: 'api-server', status: 'ok' });
    });
  });

  describe('Authentication Endpoints', () => {
    it('POST /login with valid configured credentials should return token', async () => {
      const res = await request(app)
        .post('/login')
        .send({ username: 'testadmin', password: 'testpassword123' });

      expect(res.status).toBe(200);
      expect(res.body.success).toBe(true);
      expect(res.body.token).toBeDefined();
    });

    it('POST /api/login with valid configured credentials should return token', async () => {
      const res = await request(app)
        .post('/api/login')
        .send({ username: 'testadmin', password: 'testpassword123' });

      expect(res.status).toBe(200);
      expect(res.body.token).toBeDefined();
    });

    it('POST /login with default/unconfigured credentials should return 401', async () => {
      const res = await request(app)
        .post('/login')
        .send({ username: 'admin', password: 'password123' });

      expect(res.status).toBe(401);
      expect(res.body.error).toMatch(/Invalid credentials/i);
    });

    it('POST /login with wrong password should return 401', async () => {
      const res = await request(app)
        .post('/login')
        .send({ username: 'testadmin', password: 'wrongpassword' });

      expect(res.status).toBe(401);
      expect(res.body.error).toMatch(/Invalid credentials/i);
    });

    it('POST /login with wrong username should return 401', async () => {
      const res = await request(app)
        .post('/login')
        .send({ username: 'wronguser', password: 'testpassword123' });

      expect(res.status).toBe(401);
      expect(res.body.error).toMatch(/Invalid credentials/i);
    });

    it('POST /login fails closed when credentials are not configured in environment', async () => {
      const savedUser = process.env.ADMIN_USER;
      const savedPass = process.env.ADMIN_PASSWORD;
      try {
        delete process.env.ADMIN_USER;
        delete process.env.ADMIN_PASSWORD;

        const res = await request(app)
          .post('/login')
          .send({ username: 'admin', password: 'password123' });

        expect(res.status).toBe(401);
        expect(res.body.error).toMatch(/Invalid credentials/i);
      } finally {
        process.env.ADMIN_USER = savedUser;
        process.env.ADMIN_PASSWORD = savedPass;
      }
    });

    it('POST /logout should return 200', async () => {
      const res = await request(app).post('/logout');
      expect(res.status).toBe(200);
      expect(res.body.success).toBe(true);
    });
  });

  describe('Authorization Middleware & Protected Endpoints', () => {
    it('GET /api/apps without token should return 401', async () => {
      const res = await request(app).get('/api/apps');
      expect(res.status).toBe(401);
    });

    it('GET /api/stats without token should return 401', async () => {
      const res = await request(app).get('/api/stats');
      expect(res.status).toBe(401);
    });

    it('GET /api/apps with invalid token should return 403', async () => {
      const res = await request(app)
        .get('/api/apps')
        .set('Authorization', 'Bearer invalid-token-string');
      expect(res.status).toBe(403);
    });

    it('GET /api/apps with valid token should return 200 and list apps', async () => {
      const res = await request(app)
        .get('/api/apps')
        .set('Authorization', `Bearer ${validToken}`);

      expect(res.status).toBe(200);
      expect(Array.isArray(res.body)).toBe(true);
      expect(res.body.length).toBeGreaterThan(0);
    });

    it('GET /api/stats with valid token should return computed stats', async () => {
      const res = await request(app)
        .get('/api/stats')
        .set('Authorization', `Bearer ${validToken}`);

      expect(res.status).toBe(200);
      expect(res.body.totalBlocked).toBe(5);
      expect(res.body.blocksByType).toHaveProperty('SQLI');
      expect(res.body.totalObserved).toBe(2);
      expect(res.body.observedByType).toEqual({ SQLI: 2 });
    });

    it('POST /api/logs rejects requests without an internal service token', async () => {
      const res = await request(app).post('/api/logs').send({ path: '/apps/test' });
      expect(res.status).toBe(403);
    });

    it('POST /api/logs succeeds with the internal gateway token', async () => {
      const res = await request(app)
        .post('/api/logs')
        .set('X-Internal-Service-Token', 'test-internal-service-token')
        .send({
          clientIp: '192.168.1.1',
          method: 'GET',
          path: '/apps/test?q=UNION SELECT',
          attackType: 'SQLI',
          confidence: 0.95,
          action: 'BLOCKED'
        });

      expect(res.status).toBe(201);
      expect(res.body.message).toBe('Log recorded');
    });

    it('rejects unknown actions and accepts omitted action as BLOCKED', async () => {
      const { pool } = require('../src/db');
      const query = pool.query as jest.Mock;
      const bad = await request(app).post('/api/logs').set('X-Internal-Service-Token', 'test-internal-service-token').send({ action: 'NOPE' });
      expect(bad.status).toBe(400);
      const before = query.mock.calls.length;
      const ok = await request(app).post('/api/logs').set('X-Internal-Service-Token', 'test-internal-service-token').send({});
      expect(ok.status).toBe(201);
      expect(query.mock.calls.slice(before).at(-1)?.[1]?.[7]).toBe('BLOCKED');
    });

    it('accepts observed action and bounds stored fields', async () => {
      const { pool } = require('../src/db');
      const query = pool.query as jest.Mock;
      const before = query.mock.calls.length;
      const res = await request(app).post('/api/logs').set('X-Internal-Service-Token', 'test-internal-service-token').send({
        action: 'WOULD_BLOCK', path: 'p'.repeat(2100), attackType: 'x'.repeat(80), confidence: 4
      });
      expect(res.status).toBe(201);
      const values = query.mock.calls.slice(before).at(-1)?.[1];
      expect(values[4]).toHaveLength(2048);
      expect(values[5]).toHaveLength(64);
      expect(values[6]).toBe(1);
      expect(values[7]).toBe('WOULD_BLOCK');
    });

    it('POST /api/apps/register succeeds with the internal build-service token', async () => {
      const res = await request(app)
        .post('/api/apps/register')
        .set('X-Internal-Service-Token', 'test-internal-service-token')
        .send({
          id: 'app-sample',
          name: 'Sample App',
          targetUrl: 'http://deployshield-app-sample:3000',
          hostPort: 8085
        });

      expect(res.status).toBe(201);
      expect(res.body.message).toBe('App registered successfully');
    });

    it('GET /api/apps/by-domain/:domain returns matching app', async () => {
      const res = await request(app)
        .get('/api/apps/by-domain/sample-app')
        .set('Authorization', `Bearer ${validToken}`);

      expect(res.status).toBe(200);
      expect(res.body.id).toBeDefined();
    });

    it('POST /api/telemetry/scored succeeds with the internal gateway token', async () => {
      const res = await request(app)
        .post('/api/telemetry/scored')
        .set('X-Internal-Service-Token', 'test-internal-service-token')
        .send({ increment: 1 });

      expect(res.status).toBe(200);
      expect(res.body.success).toBe(true);
    });

    it('POST /api/telemetry/scored rejects requests without internal token', async () => {
      const res = await request(app)
        .post('/api/telemetry/scored')
        .send({ increment: 1 });

      expect(res.status).toBe(403);
    });

    it('DELETE /api/apps/:id deletes an app successfully', async () => {
      const res = await request(app)
        .delete('/api/apps/app-1')
        .set('Authorization', `Bearer ${validToken}`);

      expect(res.status).toBe(200);
      expect(res.body.success).toBe(true);
    });
  });
});

