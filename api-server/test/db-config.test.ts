import { buildPoolConfig } from '../src/db';

describe('buildPoolConfig SSL policy', () => {
  const config = (env: NodeJS.ProcessEnv) => buildPoolConfig(env);
  test('production and a plain compose URL do not enable SSL', () => {
    expect(config({ NODE_ENV: 'production', DATABASE_URL: 'postgresql://postgres:postgres@postgres:5432/deployshield' }).ssl).toBeUndefined();
  });
  test('sslmode=require enables SSL', () => {
    expect(config({ DATABASE_URL: 'postgresql://u:p@db:5432/x?sslmode=require' }).ssl).toEqual({ rejectUnauthorized: false });
  });
  test('Neon hostname enables SSL', () => {
    expect(config({ DATABASE_URL: 'postgresql://u:p@ep-example.neon.tech/db' }).ssl).toEqual({ rejectUnauthorized: false });
  });
  test('DATABASE_SSL=true enables SSL', () => {
    expect(config({ DATABASE_URL: 'postgresql://db/x', DATABASE_SSL: 'true' }).ssl).toEqual({ rejectUnauthorized: false });
  });
  test('DATABASE_SSL=false overrides Neon hostname', () => {
    expect(config({ DATABASE_URL: 'postgresql://ep.neon.tech/db', DATABASE_SSL: 'false' }).ssl).toBeUndefined();
  });
  test('verification can be explicitly enabled', () => {
    expect(config({ DATABASE_URL: 'postgresql://db/x', DATABASE_SSL: 'true', DATABASE_SSL_REJECT_UNAUTHORIZED: 'true' }).ssl).toEqual({ rejectUnauthorized: true });
  });
  test('NODE_ENV alone never enables SSL', () => {
    expect(config({ NODE_ENV: 'production' }).ssl).toBeUndefined();
  });
});
