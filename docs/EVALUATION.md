# Join evaluation

The `synthetic-join-oracle-v1` fixture in
[examples/join-oracle.json](../examples/join-oracle.json) freezes five asset/CVE
pairs, two KEV identifiers, two EPSS scores and five expected filter result
sets. It was committed before the PostgreSQL evaluation consumer. Its SHA256 is
`0c202b64b67ecb6867b760190ddc80b7b21839a97b0887e09bc0009f89fbf439`.

Run against a disposable PostgreSQL database:

```sh
npm ci --ignore-scripts
npm run build
TEST_DATABASE_URL=postgresql://localhost/exposure_queue_test node --test dist/integration/join-oracle.test.js
```

The test refuses an existing `join_oracle_fixture` schema and removes only the
schema it creates. It imports through the reviewed confirmation interface,
checks all five unavailable-feed rows, activates synthetic KEV and EPSS
snapshots, then compares every exact identity, KEV state, EPSS state and score.
It also checks stored KEV provenance and complete ordered asset lists for KEV,
zero/positive minimum scores and the one-day feed-age boundary.

## Recorded result

At commit `538ba942b131766fda51fe94ebf47ed913f4a291`,
[CI run 46264965514](https://github.com/sajan69/exposure-queue/actions/runs/46264965514)
passed the oracle on PostgreSQL 18.7 (Debian, x86_64 Linux). All five joined
records and all five filter result sets matched the frozen expectations. The two
deliberately absent near-miss identifiers produced no false matches. Both
case-sensitive asset identifiers remained distinct. A scored zero remained
separate from missing or unavailable evidence. All nine PostgreSQL integration
tests passed in that run.

These are mechanical correctness observations on a small synthetic fixture. The
identifiers do not establish that a CVE exists or affects an asset. The fixture
supplies no real-world exposure, exploitability or remediation labels; it cannot
measure threat-detection accuracy, EPSS calibration, analyst outcomes or
production performance. The test duration is not a benchmark.
