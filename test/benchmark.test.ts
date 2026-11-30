import test from 'node:test';
import assert from 'node:assert/strict';
import {
  benchmarkIdentity,
  benchmarkProtocol,
  summarizeBenchmark,
  type BenchmarkWorker,
} from '../src/benchmark.js';

test('benchmark workload identity and complete ordered worker summaries are fixed', () => {
  assert.deepEqual(benchmarkIdentity(), {
    bytes: 51293,
    rows: 1000,
    sha256: '77cbef22d0a937793147984b8974b7e9faf70cccd31a564273f2d4a3b309fd5d',
  });
  const workers: BenchmarkWorker[] = Array.from({ length: 5 }, (_, repeat) => ({
    protocol: benchmarkProtocol,
    repeat,
    complete: true,
    workload: benchmarkIdentity(),
    inserted: 1000,
    verified: 1000,
    pages: 10,
    revision: 1,
    timingsNs: { review: 5 - repeat, confirm: repeat + 1, queue: 10 },
    environment: {
      node: 'fixture',
      postgres: 'fixture',
      platform: 'linux',
      arch: 'x64',
    },
    peakRssBytes: 1,
  }));
  assert.deepEqual(summarizeBenchmark(workers), {
    review: { minNs: 1, medianNs: 3, maxNs: 5 },
    confirm: { minNs: 1, medianNs: 3, maxNs: 5 },
    queue: { minNs: 10, medianNs: 10, maxNs: 10 },
  });
  assert.throws(() => summarizeBenchmark(workers.slice(1)));
  for (const change of [
    { repeat: 0 },
    { complete: false },
    { verified: 999 },
    { inserted: 999 },
    { pages: 9 },
    { timingsNs: { review: NaN, confirm: 1, queue: 1 } },
    { workload: { ...benchmarkIdentity(), sha256: 'wrong' } },
  ]) {
    const changed = structuredClone(workers);
    Object.assign(changed[1]!, change);
    assert.throws(() => summarizeBenchmark(changed));
  }
});
