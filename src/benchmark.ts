import { createHash } from 'node:crypto';
import assert from 'node:assert/strict';

export const benchmarkProtocol = 'findings-queue-v1';
export const benchmarkAsOf = '2026-11-09';
export function benchmarkWorkload() {
  return Buffer.from(
    'asset,cve,observed_on,criticality,exposure\n' +
      Array.from(
        { length: 1000 },
        (_, i) =>
          `asset-${String(i).padStart(4, '0')},CVE-2024-1234,2026-11-08,${['low', 'medium', 'high', 'critical'][i % 4]},internal\n`,
      ).join(''),
  );
}
export function benchmarkIdentity() {
  const bytes = benchmarkWorkload();
  return {
    sha256: createHash('sha256').update(bytes).digest('hex'),
    bytes: bytes.length,
    rows: 1000,
  };
}
export type BenchmarkWorker = {
  protocol: string;
  repeat: number;
  complete: boolean;
  workload: ReturnType<typeof benchmarkIdentity>;
  inserted: number;
  verified: number;
  pages: number;
  revision: number;
  timingsNs: { review: number; confirm: number; queue: number };
  environment: {
    node: string;
    postgres: string;
    platform: string;
    arch: string;
  };
  peakRssBytes: number;
};
export function summarizeBenchmark(workers: BenchmarkWorker[]) {
  assert.equal(workers.length, 5);
  const workload = benchmarkIdentity();
  for (const [i, worker] of workers.entries()) {
    assert.equal(worker.protocol, benchmarkProtocol);
    assert.equal(worker.repeat, i);
    assert.equal(worker.complete, true);
    assert.deepEqual(worker.workload, workload);
    assert.equal(worker.inserted, 1000);
    assert.equal(worker.verified, 1000);
    assert.equal(worker.pages, 10);
    assert.equal(worker.revision, 1);
    assert.deepEqual(worker.environment, workers[0]!.environment);
    for (const n of Object.values(worker.timingsNs))
      assert.ok(Number.isSafeInteger(n) && n > 0);
    assert.ok(
      Number.isSafeInteger(worker.peakRssBytes) && worker.peakRssBytes > 0,
    );
  }
  return Object.fromEntries(
    (['review', 'confirm', 'queue'] as const).map((phase) => {
      const ns = workers.map((w) => w.timingsNs[phase]).sort((a, b) => a - b);
      return [phase, { minNs: ns[0]!, medianNs: ns[2]!, maxNs: ns[4]! }];
    }),
  );
}
