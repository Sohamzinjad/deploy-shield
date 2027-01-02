import { Pool, PoolConfig } from 'pg';
import fs from 'fs';
import path from 'path';

export function buildPoolConfig(env: NodeJS.ProcessEnv = process.env): PoolConfig {
  const databaseUrl = env.DATABASE_URL || '';
  let sslEnabled: boolean;
  if (env.DATABASE_SSL === 'true') sslEnabled = true;
  else if (env.DATABASE_SSL === 'false') sslEnabled = false;
  else {
    let sslmode = '';
    try { sslmode = new URL(databaseUrl).searchParams.get('sslmode') || ''; } catch {}
    const host = (() => { try { return new URL(databaseUrl).hostname; } catch { return ''; } })();
    sslEnabled = ['require', 'verify-ca', 'verify-full'].includes(sslmode) || host.includes('neon.tech');
  }

  const config: PoolConfig = {
    connectionString: databaseUrl || 'postgresql://postgres:postgres@localhost:5432/deployshield'
  };
  if (sslEnabled) config.ssl = { rejectUnauthorized: env.DATABASE_SSL_REJECT_UNAUTHORIZED === 'true' };
  return config;
}

export const pool = new Pool(buildPoolConfig());

pool.on('error', (err: Error) => {
  console.error('[Database Pool Error]', err.message);
});

export async function runMigrations(): Promise<boolean> {
  const candidatePaths = [
    '/db/init.sql', '/app/db/init.sql', path.resolve(__dirname, '../init.sql'),
    path.resolve(__dirname, '../../db/init.sql'), path.resolve(__dirname, '../db/init.sql'),
    path.resolve(__dirname, 'init.sql')
  ];
  let foundCandidate = false;
  for (const sqlPath of candidatePaths) {
    if (!fs.existsSync(sqlPath)) continue;
    foundCandidate = true;
    try {
      const sql = fs.readFileSync(sqlPath, 'utf8');
      await pool.query(sql);
      console.log(`[Database] Migrations applied successfully from ${sqlPath}`);
      return true;
    } catch (err: any) {
      console.error(`[Database Error] Failed applying migrations from ${sqlPath}:`, err.message);
    }
  }
  if (!foundCandidate) console.error(`[Database Error] Migration failed: no candidate file found (${candidatePaths.join(', ')})`);
  else console.error(`[Database Error] Migration failed: all candidate paths failed (${candidatePaths.join(', ')})`);
  return false;
}
