# Architecture and trust boundary

The React interface and JSON API share one Node HTTP process on numeric
loopback. The browser submits original CSV text for review and confirmation. Zod
and CSV Parse validate inputs; PostgreSQL owns persistence, constraints and
transactions. No search service, scanner or external inference service is
involved.

## Data flow

`store.ts` validates findings and records imports. `feed-store.ts` reparses
supplied snapshot bytes before storing metadata, exact CVE rows and an active
pointer. `queue.ts` joins findings to active evidence and current decisions in a
read-only repeatable-read transaction. `triage.ts` saves current decisions and
revision-bound history. `export.ts` validates bounded projections and guards
spreadsheet formulas. `api.ts` connects these operations to the HTTP transport;
the preview CLI remains an independent offline operation.

All writers lock the singleton workspace revision. Confirmation binds original
bytes to a reviewed hash and revision. Feed activation and analyst decisions use
the same revision protocol, so any intervening write makes an old review or
queue cursor stale. Current decision, event and revision changes commit
together. Each queue page has one database snapshot; pagination does not hold a
transaction open. A lost commit response can leave the outcome unknown. Writes
are not retried automatically and there is no exactly-once delivery guarantee.

## Security and operating limits

The trusted boundary includes the local machine, database role and build files.
Host, Origin and Fetch Metadata checks reduce browser cross-site and rebinding
exposure; they do not authenticate local processes. Do not publish the listener
through a proxy. Owner labels are annotations, not authenticated identities.
Database contents and retained history are plaintext. Use database access
controls and backups; CSV exports are not backups and history is not
tamper-proof.

Requests, CSV records, snapshots, queue pages and build assets have explicit
bounds. Errors avoid reflecting database details. React renders evidence as
text. Snapshot URLs are provenance fields, not requests initiated by the
browser. The archive acquisition command uses fixed reviewed HTTPS sources and
verifies byte identity; caller-supplied activation provenance alone does not
authenticate a publisher.

Initializers create tables, not schema upgrades. Startup checks relation
presence and workspace revision, not every column or constraint. Direct SQL
bypasses the revision protocol. There is no query execution deadline, tenant
isolation, public hosting configuration, automatic feed refresh or secure
erasure. Chromium fixtures exercise the local workflow; they do not establish
cross-browser accessibility, production capacity or threat-detection accuracy.

See [API behavior](API.md), [join evaluation](EVALUATION.md) and
[benchmark method and raw results](BENCHMARK.md) for reproducible evidence.
