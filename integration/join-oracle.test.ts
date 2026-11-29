import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { Pool } from 'pg';
import { initialize, reviewImport, confirmImport } from '../src/store.js';
import { initializeFeeds, activateFeed } from '../src/feed-store.js';
import { initializeTriage } from '../src/triage.js';
import { parseKev, parseEpss } from '../src/feeds.js';
import { readQueue } from '../src/queue.js';
if (!process.env.TEST_DATABASE_URL)
  throw new Error('TEST_DATABASE_URL required');
test('frozen synthetic oracle compares every join and filter outcome in PostgreSQL', async () => {
  const oracle = JSON.parse(
    await readFile('examples/join-oracle.json', 'utf8'),
  ) as {
    asOf: string;
    feedPublishedOn: string;
    kevCves: string[];
    epssRows: { cve: string; epss: string; percentile: string }[];
    findings: {
      asset: string;
      cve: string;
      expectedKev: string;
      expectedEpssState: string;
      expectedEpss: string | null;
    }[];
    expectedFilterAssets: Record<string, string[]>;
  };
  const pool = new Pool({ connectionString: process.env.TEST_DATABASE_URL });
  const client = await pool.connect();
  let owned = false;
  try {
    await client.query('CREATE SCHEMA join_oracle_fixture');
    owned = true;
    await client.query('SET search_path TO join_oracle_fixture');
    const scoped = {
      query: client.query.bind(client),
      connect: async () => ({ query: client.query.bind(client), release() {} }),
    } as unknown as Pool;
    await initialize(scoped);
    await initializeFeeds(scoped);
    await initializeTriage(scoped);
    const csv = Buffer.from(
      'asset,cve,observed_on,criticality,exposure\n' +
        oracle.findings
          .map((f) => `${f.asset},${f.cve},2026-11-08,high,internal`)
          .join('\n') +
        '\n',
    );
    const preview = await reviewImport(scoped, csv, oracle.asOf);
    await confirmImport(
      scoped,
      csv,
      oracle.asOf,
      preview.sha256,
      preview.revision,
    );
    const unavailable = await readQueue(scoped, { asOf: oracle.asOf });
    assert.equal(unavailable.rows.length, oracle.findings.length);
    for (const row of unavailable.rows) {
      assert.equal(row.kev_state, 'unavailable');
      assert.equal(row.epss_state, 'unavailable');
    }
    const kev = Buffer.from(
      JSON.stringify({
        catalogVersion: 'oracle-v1',
        dateReleased: oracle.feedPublishedOn + 'T00:00:00Z',
        count: oracle.kevCves.length,
        vulnerabilities: oracle.kevCves.map((cveID) => ({
          cveID,
          vendorProject: 'Synthetic',
          product: 'Fixture',
          vulnerabilityName: 'Synthetic only',
          dateAdded: '2026-11-01',
          shortDescription: 'Not an advisory',
          requiredAction: 'Fixture action',
          dueDate: '2026-11-15',
          forensicTriage: 'No',
        })),
      }),
    );
    const epss = Buffer.from(
      `#model_version:v2026.06.15,score_date:${oracle.feedPublishedOn}\ncve,epss,percentile\n` +
        oracle.epssRows
          .map((r) => `${r.cve},${r.epss},${r.percentile}`)
          .join('\n') +
        '\n',
    );
    const provenance = {
      url: 'https://example.invalid/synthetic-oracle',
      retrievedAt: '2026-11-09T00:00:00Z',
      archiveSha256: 'a'.repeat(64),
    };
    await activateFeed(
      scoped,
      'cisa-kev',
      kev,
      oracle.asOf,
      parseKev(kev, oracle.asOf).sha256,
      1,
      provenance,
    );
    await activateFeed(
      scoped,
      'first-epss',
      epss,
      oracle.asOf,
      parseEpss(epss, oracle.asOf).sha256,
      2,
      provenance,
    );
    const page = await readQueue(scoped, { asOf: oracle.asOf });
    assert.equal(page.rows.length, oracle.findings.length);
    for (const expected of oracle.findings) {
      const actual = page.rows.find(
        (r) => r.asset === expected.asset && r.cve === expected.cve,
      );
      assert.ok(actual);
      assert.equal(actual.kev_state, expected.expectedKev);
      assert.equal(actual.epss_state, expected.expectedEpssState);
      assert.equal(actual.epss, expected.expectedEpss);
      assert.deepEqual(actual.kev_provenance, provenance);
    }
    const filters = {
      kevListed: { kevState: 'listed' },
      minEpssZero: { minEpss: 0 },
      minEpssHalf: { minEpss: 0.5 },
      maxAgeOne: { maxAgeDays: 1 },
      maxAgeZero: { maxAgeDays: 0 },
    };
    for (const [name, filter] of Object.entries(filters)) {
      const filtered = await readQueue(scoped, {
        asOf: oracle.asOf,
        ...filter,
      });
      assert.deepEqual(
        filtered.rows.map((r) => r.asset),
        oracle.expectedFilterAssets[name],
      );
    }
  } finally {
    if (owned) await client.query('DROP SCHEMA join_oracle_fixture CASCADE');
    client.release();
    await pool.end();
  }
});
