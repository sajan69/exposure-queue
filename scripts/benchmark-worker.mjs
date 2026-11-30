import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { Pool } from 'pg';
import { initialize, reviewImport, confirmImport } from '../dist/src/store.js';
import { initializeFeeds } from '../dist/src/feed-store.js';
import { initializeTriage } from '../dist/src/triage.js';
import { readQueue } from '../dist/src/queue.js';
import {
  benchmarkProtocol,
  benchmarkAsOf,
  benchmarkWorkload,
  benchmarkIdentity,
} from '../dist/src/benchmark.js';

assert.ok(process.env.TEST_DATABASE_URL, 'TEST_DATABASE_URL required');
const repeat = Number(process.argv[2]);
assert.ok(Number.isInteger(repeat) && repeat >= 0 && repeat < 5);
const pool = new Pool({
  connectionString: process.env.TEST_DATABASE_URL,
  max: 1,
  connectionTimeoutMillis: 5000,
});
const client = await pool.connect();
const schema = 'benchmark_' + randomUUID().replaceAll('-', '');
let owned = false;
try {
  await client.query(`CREATE SCHEMA ${schema}`);
  owned = true;
  await client.query(`SET search_path TO ${schema}`);
  const scoped = {
    query: client.query.bind(client),
    connect: async () => ({ query: client.query.bind(client), release() {} }),
  };
  await initialize(scoped);
  await initializeFeeds(scoped);
  await initializeTriage(scoped);
  const postgres = (await client.query('SHOW server_version')).rows[0]
    .server_version;
  const csv = benchmarkWorkload();
  const start = process.hrtime.bigint();
  const preview = await reviewImport(scoped, csv, benchmarkAsOf);
  const reviewed = process.hrtime.bigint();
  await confirmImport(
    scoped,
    csv,
    benchmarkAsOf,
    preview.sha256,
    preview.revision,
  );
  const confirmed = process.hrtime.bigint();
  let after;
  let verified = 0;
  let pages = 0;
  do {
    const page = await readQueue(scoped, {
      asOf: benchmarkAsOf,
      limit: 100,
      ...(after ? { after } : {}),
    });
    assert.equal(page.revision, 1);
    assert.equal(page.rows.length, 100);
    for (const row of page.rows) {
      assert.equal(row.asset, `asset-${String(verified).padStart(4, '0')}`);
      assert.equal(row.cve, 'CVE-2024-1234');
      assert.equal(row.kev_state, 'unavailable');
      assert.equal(row.epss_state, 'unavailable');
      verified++;
    }
    pages++;
    assert.ok(pages <= 10);
    after = page.next;
  } while (after);
  const queued = process.hrtime.bigint();
  const inserted = Number(
    (await client.query('SELECT count(*) FROM eq_findings')).rows[0].count,
  );
  assert.equal(inserted, 1000);
  assert.equal(verified, 1000);
  assert.equal(pages, 10);
  console.log(
    JSON.stringify({
      protocol: benchmarkProtocol,
      repeat,
      complete: true,
      workload: benchmarkIdentity(),
      inserted,
      verified,
      pages,
      revision: 1,
      timingsNs: {
        review: Number(reviewed - start),
        confirm: Number(confirmed - reviewed),
        queue: Number(queued - confirmed),
      },
      environment: {
        node: process.version,
        postgres,
        platform: process.platform,
        arch: process.arch,
      },
      peakRssBytes: process.resourceUsage().maxRSS * 1024,
    }),
  );
} finally {
  if (owned) await client.query(`DROP SCHEMA ${schema} CASCADE`);
  client.release();
  await pool.end();
}
