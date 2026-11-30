import { spawnSync } from 'node:child_process';
import { mkdir, writeFile } from 'node:fs/promises';
import assert from 'node:assert/strict';
import {
  benchmarkProtocol,
  summarizeBenchmark,
} from '../dist/src/benchmark.js';

assert.ok(process.env.TEST_DATABASE_URL, 'TEST_DATABASE_URL required');
const output = process.argv[2];
assert.ok(output, 'New output directory required');
await mkdir(output, { mode: 0o700 });
const workers = [];
for (let repeat = 0; repeat < 5; repeat++) {
  const result = spawnSync(
    process.execPath,
    ['scripts/benchmark-worker.mjs', String(repeat)],
    { encoding: 'utf8', timeout: 60000, maxBuffer: 65536 },
  );
  assert.equal(result.status, 0, `Worker ${repeat} failed; no retry`);
  const worker = JSON.parse(result.stdout);
  workers.push(worker);
  await writeFile(
    `${output}/worker-${repeat}.json`,
    JSON.stringify(worker, null, 2) + '\n',
    { flag: 'wx', mode: 0o600 },
  );
}
const record = {
  protocol: benchmarkProtocol,
  complete: true,
  workers,
  summary: summarizeBenchmark(workers),
};
await writeFile(
  `${output}/summary.json`,
  JSON.stringify(record, null, 2) + '\n',
  { flag: 'wx', mode: 0o600 },
);
console.log(
  JSON.stringify({
    protocol: benchmarkProtocol,
    complete: true,
    repeats: workers.length,
    summary: record.summary,
  }),
);
