const fs = require('fs');
const path = require('path');
const request = require('supertest');

describe('Demo setup and telemetry without X-Device-ID', () => {
  let app;
  let fetchSpy;
  const originalLog = console.log;

  beforeAll(() => {
    process.env.NODE_ENV = 'test';
    process.env.COLLECTOR_URL = 'http://127.0.0.1:5000/events';
    app = require('../src/server');
  });

  beforeEach(() => {
    fetchSpy = jest.spyOn(global, 'fetch').mockResolvedValue({
      ok: true,
      status: 201,
      json: async () => ({ status: 'created' }),
    });
  });

  afterEach(() => {
    fetchSpy.mockRestore();
    console.log = originalLog;
  });

  test('demo-app/.env.example configures COLLECTOR_API_KEY for local collector auth', () => {
    const envExample = fs.readFileSync(path.join(__dirname, '../.env.example'), 'utf8');
    expect(envExample).toMatch(/^COLLECTOR_API_KEY=tokenline-ingest-secret$/m);
  });

  test('ordinary client without X-Device-ID emits pseudonymous device_id and redacted diagnostic logs', async () => {
    const logged = [];
    console.log = (...args) => logged.push(args.join(' '));

    const loginRes = await request(app)
      .post('/auth/login')
      .set('User-Agent', 'Mozilla/5.0 DemoBrowser')
      .send({ username: 'demo-user', password: 'DemoPassword123!' });
    expect(loginRes.status).toBe(200);

    const profileRes = await request(app)
      .get('/api/profile')
      .set('Authorization', `Bearer ${loginRes.body.accessToken}`)
      .set('User-Agent', 'Mozilla/5.0 DemoBrowser');
    expect(profileRes.status).toBe(200);

    const refreshRes = await request(app)
      .post('/auth/refresh')
      .set('User-Agent', 'Mozilla/5.0 DemoBrowser')
      .send({ refreshToken: loginRes.body.refreshToken });
    expect(refreshRes.status).toBe(200);

    const logoutRes = await request(app)
      .post('/auth/logout')
      .set('Authorization', `Bearer ${refreshRes.body.accessToken}`)
      .set('User-Agent', 'Mozilla/5.0 DemoBrowser');
    expect(logoutRes.status).toBe(200);

    expect(fetchSpy).toHaveBeenCalledTimes(4);
    for (const call of fetchSpy.mock.calls) {
      const payload = JSON.parse(call[1].body);
      expect(payload.device_id).toMatch(/^dev-[a-f0-9]{12}$/);
      expect(payload.device_id).not.toBe(loginRes.body.sessionId);
    }

    const eventLogs = logged.filter(line => line.startsWith('[EVENT] ')).join('\n');
    expect(eventLogs).not.toContain(loginRes.body.sessionId);
    expect(eventLogs).not.toContain('Mozilla/5.0 DemoBrowser');
    expect(eventLogs).not.toContain('127.0.0.1');
  });
});
