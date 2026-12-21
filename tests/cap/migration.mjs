import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';

// Every command is scoped to the runner's disposable compose project/volumes.
export async function testMigration({
  env,
  targetImage,
  compose,
  capture,
  ready,
  api,
  run,
  authorization,
  keys,
  composeArgs,
  healthcheck,
}) {
  const oldKeys = structuredClone(keys);
  const legacyImage = env.CAP_TEST_IMAGE;
  const bot = await api('/server/settings/apikeys', { name: 'migration fixture' }, authorization);
  await api('/server/keys', undefined, `Bot ${bot.apiKey}`);
  const legacyKey = await api(
    '/server/keys',
    { name: 'pre-SHA256 fixture', protocol: 'sha256-pow' },
    authorization,
  );
  const seedLegacy = () =>
    compose(
      'exec',
      '-T',
      'cap',
      'bun',
      '-e',
      `
    const db = new Bun.RedisClient(process.env.REDIS_URL);
    await db.send('HSET', [${JSON.stringify(`key:${legacyKey.siteKey}`)}, 'secretHash',
      await Bun.password.hash(${JSON.stringify(legacyKey.secretKey)})]); db.close();
  `,
    );
  seedLegacy();
  const legacyCheck = await fetch(`${env.FCP_CAP_ADMIN_URL}/${legacyKey.siteKey}/siteverify`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      secret: legacyKey.secretKey,
      response: `${legacyKey.siteKey}:old:token`,
    }),
  });
  assert.equal(legacyCheck.status, 404, 'the Argon2 fixture must be accepted by v3');
  // v3 upgrades an Argon2 hash on successful verification. Restore the old
  // format to represent a site key that has not been verified since that change.
  seedLegacy();
  compose('exec', '-T', 'valkey', 'valkey-cli', 'SAVE');
  compose('exec', '-T', 'valkey', 'cp', '/data/dump.rdb', '/data/v3.rdb');
  compose('stop', 'cap');
  env.CAP_TEST_IMAGE = targetImage;
  compose('up', '-d', 'cap');
  await ready();

  // Cap's loopback admin port (dashboard API, siteverify, health) ...
  const request = (path, options = {}) =>
    fetch(`${env.FCP_CAP_ADMIN_URL}${path}`, {
      ...options,
      signal: AbortSignal.timeout(5000),
    });
  // ... and the member origin, which passes only the widget API to Cap.
  const edge = (path, options = {}) =>
    fetch(`${env.FCP_CAP_TEST_URL}/cap${path}`, {
      ...options,
      signal: AbortSignal.timeout(5000),
    });
  assert.equal(
    (await request('/server/keys', { headers: { authorization } })).status,
    401,
    'v3 dashboard sessions must be invalidated',
  );
  assert.equal(
    (await request('/server/keys', { headers: { authorization: `Bot ${bot.apiKey}` } })).status,
    401,
    'v3 API keys must be invalidated',
  );
  for (const key of Object.values(keys)) {
    const response = await request(`/${key.siteKey}/siteverify`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ secret: key.secretKey, response: `${key.siteKey}:old:token` }),
    });
    // Recent v3 releases already wrote SHA-256 site secrets. They keep working.
    assert.equal(response.status, 404);
    assert.equal((await response.json()).error, 'Token not found');
  }
  const outdated = await request(`/${legacyKey.siteKey}/siteverify`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      secret: legacyKey.secretKey,
      response: `${legacyKey.siteKey}:old:token`,
    }),
  });
  assert.equal(outdated.status, 403);
  assert.match((await outdated.json()).error, /Reset the secret/);
  const session = await api('/auth/login', { admin_key: env.CAP_TEST_ADMIN_KEY });
  const auth = `Bearer ${Buffer.from(JSON.stringify({ token: session.session_token, hash: session.hashed_token })).toString('base64')}`;
  const migrated = await api('/server/keys', undefined, auth);
  assert.equal(migrated.length, Object.keys(keys).length + 1);
  assert.deepEqual(
    migrated.filter((key) => key.secretOutdated).map((key) => key.siteKey),
    [legacyKey.siteKey],
  );
  for (const key of [...Object.values(keys), legacyKey]) {
    const rotated = await api(`/server/keys/${key.siteKey}/rotate-secret`, {}, auth);
    key.secretKey = rotated.secretKey;
  }
  const newBot = await api('/server/settings/apikeys', { name: 'v4 fixture' }, auth);
  await api('/server/keys', undefined, `Bot ${newBot.apiKey}`);
  // Cap 4.1.0 account protection is a dashboard toggle: on, a solve stores
  // the visitor's user agent and a device hash with its token. Save it "on"
  // before the browser solves; the overlay must still answer "off".
  const headers = { 'content-type': 'application/json', authorization: auth };
  for (const key of Object.values(keys)) {
    const saved = await request(`/server/keys/${key.siteKey}/config`, {
      method: 'PUT',
      headers,
      body: JSON.stringify({ account: { enabled: true, mode: 'enforce' } }),
    });
    assert.equal(saved.status, 200);
  }
  env.FCP_CAP_TEST_KEYS = JSON.stringify(keys);
  env.FCP_CAP_TEST_V4 = '1';
  // The dashboard's Strict preset, minus its automated-browser block (which
  // refuses Playwright's own browsers; it works with the isolated frame), plus
  // a "block" action on the interaction signals. Each of these refuses every
  // solve from an isolated frame unless overlay section 10 turns it into a
  // report.
  const strict = await api(
    '/server/keys',
    {
      name: 'integration-strict',
      protocol: 'hashwx',
      hashwxDifficulty: 50000,
      instrumentation: true,
      blockAutomatedBrowsers: false,
      blockAutomatedInteractions: true,
      behavior: 'block',
    },
    auth,
  );
  const strictActions = await request(`/server/keys/${strict.siteKey}/config`, {
    method: 'PUT',
    headers,
    body: JSON.stringify({
      signalActions: {
        interaction_synthetic_clicks: 'block',
        interaction_synthetic_keydowns: 'block',
      },
    }),
  });
  assert.equal(strictActions.status, 200);
  env.FCP_CAP_TEST_STRICT_KEY = JSON.stringify(strict);
  console.log('[cap integration] v4 rotated secrets: real browser solves');
  run('bunx', ['playwright', 'test', '--config', 'tests/cap/playwright.config.ts']);

  // A dashboard setting must not re-enable forwarded IP collection. Send
  // identifiable sentinels through the real public proxy and inspect state.
  const settings = await request('/server/settings/headers', {
    method: 'PUT',
    headers,
    body: JSON.stringify({
      ipHeader: 'X-Forwarded-For',
      countryHeader: 'CF-IPCountry',
      asnHeader: '',
    }),
  });
  assert.equal(settings.status, 200);
  const markers = ['198.51.100.217', '2001:db8::217', 'fcp-private-user-agent-217'];
  const visitorHeaders = {
    'x-forwarded-for': markers.slice(0, 2).join(', '),
    'x-real-ip': markers[0],
    'cf-connecting-ip': markers[0],
    'cf-ipcountry': 'ZZ',
    'user-agent': markers[2],
  };
  // A country header a client sends itself must never reach Cap's statistics.
  // The ASNs are from the documentation range (RFC 5398).
  const proxied = {
    ...visitorHeaders,
    'x-fcp-country': 'ZY',
    'x-fcp-asn': '64511',
    'x-visitor-asn': '64510',
  };
  await edge(`/${keys.hashwx.siteKey}/challenge`, { method: 'POST', headers: proxied });
  await request('/auth/login', {
    method: 'POST',
    headers: { ...visitorHeaders, 'content-type': 'application/json' },
    body: JSON.stringify({ admin_key: 'invalid-fixture-password' }),
  });
  // The account API a site's backend would report logins to files nothing.
  const report = await request(`/${keys.hashwx.siteKey}/report`, {
    method: 'POST',
    headers: { ...visitorHeaders, 'content-type': 'application/json' },
    body: JSON.stringify({
      secret: keys.hashwx.secretKey,
      status: 'failed',
      reason: 'bad_password',
      account: { event: 'login', email: 'fcp-private-account-217@example.test' },
    }),
  });
  assert.deepEqual(await report.json(), { success: true, disabled: true });
  markers.push('fcp-private-account-217');
  // Check the actual installed modules, including in-memory event listeners
  // (which otherwise feed webhooks) and the fingerprint before persistence.
  compose(
    'exec',
    '-T',
    'cap',
    'bun',
    '-e',
    `
    const { requestContext, ipContext } = await import('./src/events/context.js');
    const ctx = await requestContext(new Request('https://test.invalid/', {headers: ${JSON.stringify(visitorHeaders)}}),
      {requestIP: () => ({address: '172.19.0.2'})});
    if(ctx.ip !== '172.19.0.2' || ctx.fp || ctx.country || ctx.asn || ctx.lang || ctx.origin)
      throw new Error('Request context retained visitor data');
    // Only Caddy's own X-FCP-Country carries a country, and only a plain code.
    for (const [value, expected] of [['IR', 'IR'], [' IR ', 'IR'], ['ir', ''], ['XX', ''], ['T1', ''], ['Tehran', '']]) {
      const c = await requestContext(new Request('https://test.invalid/', {headers: {'x-fcp-country': value}}),
        {requestIP: () => ({address: '172.19.0.2'})});
      if(c.country !== expected) throw new Error('Country ' + JSON.stringify(value) + ' became ' + JSON.stringify(c.country));
    }
    for (const [value, expected] of [['64496', 64496], [' 64496 ', 64496], ['AS64496', 0], ['0', 0], ['4294967296', 0], ['-1', 0], ['1.5', 0]]) {
      const c = await requestContext(new Request('https://test.invalid/', {headers: {'x-fcp-asn': value}}),
        {requestIP: () => ({address: '172.19.0.2'})});
      if(c.asn !== expected) throw new Error('ASN ' + JSON.stringify(value) + ' became ' + JSON.stringify(c.asn));
    }
    const reported = await ipContext(${JSON.stringify(markers[0])}, ${JSON.stringify(markers[2])}, 'fa-IR');
    if(Object.values(reported).some(Boolean)) throw new Error('A reported visitor kept its data');
    const { onEvent, recordEvent, flush } = await import('./src/events/index.js');
    let emitted = false; onEvent(() => { emitted = true; });
    recordEvent({...ctx, type:'challenge', outcome:'pass', site_key:'fixture'}); await flush();
    if(emitted) throw new Error('Event escaped to a listener');
    const db = new Bun.RedisClient(process.env.REDIS_URL);
    const { accountConfig } = await import('./src/account/policy.js');
    for (const siteKey of ${JSON.stringify(Object.values(keys).map((key) => key.siteKey))}) {
      const saved = JSON.parse(await db.send('HGET', ['key:' + siteKey, 'config']));
      if(saved.account?.enabled !== true) throw new Error('The account protection toggle was not saved');
      if(accountConfig(saved).enabled !== false) throw new Error('Account protection can be turned on');
    }
    let tokens = 0;
    for (const key of await db.send('KEYS', ['*'])) {
      const type = await db.send('TYPE', [key]);
      const command = {string:'GET', hash:'HGETALL', set:'SMEMBERS', list:'LRANGE', zset:'ZRANGE'}[type];
      if(!command) throw new Error('Uninspected Valkey type: ' + type);
      const args = ['list','zset'].includes(type) ? [key, '0', '-1'] : [key];
      const value = await db.send(command, args);
      const text = key + JSON.stringify(value);
      if(${JSON.stringify(markers)}.some(marker => text.includes(marker))) throw new Error('Visitor data persisted in Valkey');
      // The browser solves above ran with the toggle saved "on". (A dashboard
      // session lists the signed-in admin's own browser; that is not a visitor.)
      if(!key.startsWith('session:') && text.includes('Mozilla/5.0 ('))
        throw new Error('A user agent persisted in Valkey: ' + key.split(':')[0]);
      // A token the v3 image issued before the upgrade is a bare expiry time.
      if(!key.startsWith('token:') || value[0] !== '{') continue;
      tokens++;
      const record = JSON.parse(value);
      const visitor = ['fp', 'ua', 'browser', 'os', 'platform', 'lang', 'ik'].filter(name => name in (record.c ?? {}));
      if('fr' in record || visitor.length) throw new Error('A token record holds device data');
    }
    if(!tokens) throw new Error('No token record left to inspect');
    db.close();
    process.stdout.write('Request context and Valkey privacy verified\\n');
  `,
  );
  // With a Cloudflare edge declared, Caddy hands Cap the edge's country and
  // ASN, and still overwrites the ones the client sent.
  env.CADDY_TRUST_CF_HEADER = 'true';
  compose('up', '-d', 'web');
  await ready();
  await edge(`/${keys.hashwx.siteKey}/challenge`, {
    method: 'POST',
    headers: {
      'cf-ipcountry': 'IR',
      'x-fcp-country': 'ZY',
      'x-visitor-asn': '64496',
      'x-fcp-asn': '64511',
    },
  });
  delete env.CADDY_TRUST_CF_HEADER;
  compose('up', '-d', 'web');
  await ready();
  const dataVolume = capture('ps', '-q', 'cap');
  const volume = run(
    'docker',
    [
      'inspect',
      '--format',
      '{{range .Mounts}}{{if eq .Destination "/usr/src/app/data"}}{{.Name}}{{end}}{{end}}',
      dataVolume,
    ],
    { stdio: ['ignore', 'pipe', 'pipe'] },
  );
  assert.ok(volume, 'Cap analytics must use an explicit named volume');
  compose('up', '-d', '--force-recreate', 'cap');
  await ready();
  const recreatedId = capture('ps', '-q', 'cap');
  assert.notEqual(recreatedId, dataVolume);
  assert.equal(
    run(
      'docker',
      [
        'inspect',
        '--format',
        '{{range .Mounts}}{{if eq .Destination "/usr/src/app/data"}}{{.Name}}{{end}}{{end}}',
        recreatedId,
      ],
      { stdio: ['ignore', 'pipe', 'pipe'] },
    ),
    volume,
  );
  await api('/server/keys', undefined, auth);

  compose('stop', 'valkey');
  let unavailable;
  // Cap reuses a successful PING for one second. Wait for that cache to expire.
  for (let attempt = 0; attempt < 10; attempt++) {
    unavailable = await request('/health');
    if (unavailable.status === 503) break;
    await new Promise((resolve) => setTimeout(resolve, 300));
  }
  assert.equal(unavailable.status, 503, 'readiness must fail when Valkey is down');
  const health = spawnSync('docker', [...composeArgs, 'exec', '-T', 'cap', ...healthcheck], {
    env,
    stdio: 'pipe',
  });
  assert.equal(health.status, 1, 'the production healthcheck must reject HTTP 503');
  compose('start', 'valkey');
  await ready();
  compose('stop', 'cap');
  assert.equal(
    (
      await edge(`/${keys.hashwx.siteKey}/challenge?fcp-private-user-agent-217`, {
        method: 'POST',
        headers: visitorHeaders,
      })
    ).status,
    502,
  );
  const logs = capture('logs', '--no-color', 'cap', 'web');
  for (const marker of markers)
    assert.ok(!logs.includes(marker), 'Visitor data escaped to container logs');
  compose(
    'run',
    '--rm',
    '--no-deps',
    '--entrypoint',
    'bun',
    'cap',
    '-e',
    `
    const {DuckDBInstance} = await import('@duckdb/node-api');
    const db = await DuckDBInstance.create('/usr/src/app/data/events.duckdb');
    const conn = await db.connect();
    const rows = (await conn.runAndReadAll('SELECT * FROM events')).getRowObjectsJS();
    conn.closeSync(); db.closeSync();
    if(!rows.length) throw new Error('No request events were recorded');
    // What a row may hold; every other column must stay empty.
    const KEPT = new Set(['id', 'ts', 'site_key', 'type', 'outcome', 'reason', 'flags', 'country', 'asn', 'browser', 'os', 'platform', 'solve_ms']);
    const markers = ${JSON.stringify(markers)};
    for (const row of rows) {
      const text = JSON.stringify(row, (k, v) => typeof v === 'bigint' ? String(v) : v);
      if(markers.some(marker => text.includes(marker)) || text.includes('Mozilla/5.0 ('))
        throw new Error('Visitor data persisted in an event row');
      for (const [name, value] of Object.entries(row)) {
        if(KEPT.has(name)) continue;
        const empty = value === null || value === '' || value === false || Number(value) === 0 ||
          (Array.isArray(value) && !value.length);
        if(!empty) throw new Error('An event row holds ' + name);
      }
      if(Number(row.ts) % 3600000 !== 0) throw new Error('An event row holds a time finer than the hour');
      if(/^[0-9a-f]{8}-[0-9a-f]{4}-7/i.test(row.id)) throw new Error('An event id carries its time (uuidv7)');
      if(row.country && !/^[A-Z]{2}$/.test(row.country)) throw new Error('An event row holds a malformed country');
      if(['ZZ', 'ZY'].includes(row.country)) throw new Error('A country Caddy did not vouch for reached an event row');
      if(![0, 64496].includes(Number(row.asn))) throw new Error('An ASN Caddy did not vouch for reached an event row');
    }
    if(!rows.some(row => row.country === 'IR')) throw new Error('The trusted Cloudflare country was not recorded');
    if(!rows.some(row => Number(row.asn) === 64496)) throw new Error('The trusted Cloudflare ASN was not recorded');
    if(!rows.some(row => row.type === 'redeem' && row.outcome === 'pass' && ['Chrome', 'Firefox'].includes(row.browser)))
      throw new Error('A browser solve was not recorded with its browser family');
    process.stdout.write('DuckDB holds ' + rows.length + ' request events with the kept fields only\\n');
  `,
  );

  // Restore the exact pre-upgrade snapshot, then prove both old credentials
  // and browser solves work again. No production data or services are used.
  compose('stop', 'valkey');
  compose(
    'run',
    '--rm',
    '--no-deps',
    '--entrypoint',
    'sh',
    'valkey',
    '-c',
    'cp /data/v3.rdb /data/dump.rdb',
  );
  env.CAP_TEST_IMAGE = legacyImage;
  compose('up', '-d', 'valkey', 'cap');
  await ready();
  await api('/server/keys', undefined, authorization);
  await api('/server/keys', undefined, `Bot ${bot.apiKey}`);
  env.FCP_CAP_TEST_KEYS = JSON.stringify(oldKeys);
  delete env.FCP_CAP_TEST_V4;
  delete env.FCP_CAP_TEST_STRICT_KEY;
  console.log('[cap integration] restored v3 snapshot: real browser solves');
  run('bunx', ['playwright', 'test', '--config', 'tests/cap/playwright.config.ts']);
  console.log(
    '[cap integration] migration, rotation, persistence, readiness, privacy and rollback passed',
  );
}
