# Findings import and queue benchmark

Protocol `findings-queue-v1` fixes the workload and method before measurement.
It measures the programmatic PostgreSQL workflow, not HTTP or browser latency.

## Workload and method

The deterministic UTF-8 CSV has 1,000 unique assets `asset-0000` through
`asset-0999`, each with `CVE-2024-1234`, observed date `2026-11-08`, internal
exposure and cyclic low/medium/high/critical criticality. Review date is
`2026-11-09`. The file is 51,293 bytes, SHA-256
`77cbef22d0a937793147984b8974b7e9faf70cccd31a564273f2d4a3b309fd5d`. These
synthetic identifiers are not exposure assertions. No feeds or analyst decisions
are loaded; both evidence states must remain unavailable.

Five sequential fresh Node processes each create a new randomly named schema.
Schema creation and initialization precede timing. Each process uses one
acquired PostgreSQL connection and records three wall-clock phases with
`process.hrtime.bigint()`:

- Review: parse/validate the original CSV and read workspace revision.
- Confirm: reparse and atomically persist all 1,000 rows and commit.
- Queue: read all rows in ten revision-bound pages of 100, including assertions
  of every ordered asset/CVE identity and unavailable evidence state.

Count verification after queue timing must find 1,000 stored rows. Every worker
must complete at revision 1. There are no retries, replacement workers, timing
exclusions or warmup runs. Each phase reports integer nanoseconds and the
minimum, middle sorted observation (median) and maximum across all five workers.
Raw worker records include Node/PostgreSQL versions, platform and architecture.
Linux process peak RSS includes lifetime setup, imports and temporary
allocations, not database server memory or phase-specific allocation.

## Reproduce

Use a disposable PostgreSQL database whose role may create schemas:

```sh
npm ci --ignore-scripts
npm run build
TEST_DATABASE_URL=postgresql://localhost/exposure_queue_test \
  node scripts/benchmark.mjs artifacts/findings-benchmark
```

The output directory must not exist. Each worker drops only its own new schema;
interruption can leave that schema behind. Failed runs retain partial output and
never publish a successful summary. CI uploads the five raw records and summary.

Interpreter startup, dependency installation, connection acquisition, schema
setup/cleanup, HTTP, rendering, feed ingestion and network acquisition are
outside the timed phases. Processes share the same PostgreSQL server and its
caches; this is not a cold-cache measurement. No competing workload is
introduced. The workload uses the CSV row ceiling, not a demonstrated service
capacity or throughput limit. It does not measure joins against populated feed
tables, production latency, an SLO, or an improvement against another system.

## Recorded results

Source:
[CI run 46370445273](https://github.com/sajan69/exposure-queue/actions/runs/46370445273),
commit `98acc91853a766985ccad70f5837a5e444de646e`, artifact `15353604294`. The
[complete raw record](../examples/findings-benchmark.json) retains all five
workers and integer nanoseconds. All workers inserted and verified 1,000 rows in
ten pages at revision 1; summaries were independently recomputed from the
artifact. Environment: Node v24.22.3, PostgreSQL 18.7 (Debian 18.7-1.pgdg13+5),
Linux x64 on a shared Ubuntu GitHub runner.

| Phase               | Minimum ms |  Median ms | Maximum ms |
| ------------------- | ---------: | ---------: | ---------: |
| Review              |  23.051506 |  24.183439 |  26.529525 |
| Confirm             | 568.732240 | 581.854470 | 608.986860 |
| Complete queue read |  33.022307 |  33.880239 |  35.113782 |

These are bounded synthetic observations, not production capacity estimates.
Subsequent CI measurements may differ; this record remains attributed to its
original source run.
