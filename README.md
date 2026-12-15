# stacktrace-cluster

Deterministic Python, JavaScript/Node.js, and Java traceback normalizer, fingerprint deduplicator, and crash-log clustering CLI.

`stacktrace-cluster` reads raw multi-line application logs or JSONL crash dumps, strips volatile runtime tokens (memory addresses, UUIDs, timestamps, numeric IDs, IPv4 addresses, and host/container mount prefixes), extracts canonical call-frame fingerprints, groups duplicate crashes by root application frame and exception type, ranks clusters by frequency, recency, and blast radius, and writes Markdown triage tables or structured JSON.

Pure Python 3.10+ standard library runtime with zero mandatory third-party dependencies.

## Architecture and Dataflow

```text
  Raw Logs / JSONL Crash Dumps (stdin or files)
                      |
                      v
             +-----------------+
             |  parser.py      |  Detect text vs JSONL; extract Python, JS/Node,
             |                 |  and Java traces (innermost-first frames + metadata)
             +-----------------+
                      |
                      v
             +-----------------+
             |  normalizer.py  |  Strip mount prefixes, normalize paths & tokens
             |                 |  (UUID, 0xADDR, @hash, timestamps, IPs, numeric IDs)
             +-----------------+
                      |
                      v
             +-----------------+
             |  fingerprint.py |  Skip vendor/stdlib frames; hash canonical
             |                 |  (language | exception | root application frame)
             +-----------------+
                      |
                      v
             +-----------------+
             |  cluster.py     |  Deduplicate by SHA-256 fingerprint; score by
             |                 |  frequency + recency decay + blast radius
             +-----------------+
                      |
                      v
             +-----------------+
             |  formatter.py   |  Emit Markdown triage table or structured JSON
             +-----------------+
```

## Installation

Install directly from GitHub:

```bash
pip install git+https://github.com/amanhammadK/stacktrace-cluster.git
```

Or install locally in editable mode for development:

```bash
git clone https://github.com/amanhammadK/stacktrace-cluster.git
cd stacktrace-cluster
pip install -e ".[dev]"
```

## Usage Examples

### 1. Cluster a mixed-language log file into a Markdown triage table

```bash
stacktrace-cluster cluster production.log --details
```

Sample output:

```markdown
# Crash Triage Report

- **Total crashes:** 48 | **Unique clusters:** 3 | **Deduplication:** 93.8%
- **Languages:** java=9, javascript=12, python=27
- **Reference time:** 2026-04-12 12:00:00Z

| Rank | Fingerprint | Score | Count | Lang | Exception | Root Frame | Blast Radius | Last Seen |
| ---: | :--- | ---: | ---: | :--- | :--- | :--- | :--- | :--- |
| 1 | `9d4a1e8f2c0b` | 100.0 | 27 | python | `KeyError` | `billing/charge.py:charge_card` | 9 (3 svc, 3 host, 3 usr) | 2026-04-12 12:00:00Z |
| 2 | `4b81f02a7e19` | 73.4 | 12 | javascript | `TypeError` | `src/auth/session.mjs:extractEmail` | 4 (1 svc, 2 host, 1 usr) | 2026-04-12 11:42:10Z |
| 3 | `c2198a04d53e` | 54.1 | 9 | java | `java.lang.IllegalStateException` | `com/acme/inventory/StockLedger.java:StockLedger.decrement` | 2 (1 svc, 1 host) | 2026-04-12 10:17:45Z |
```

### 2. Pipe JSONL crash dumps into structured JSON

```bash
cat crashes.jsonl | stacktrace-cluster cluster --format json --top 10 --sort-by blast-radius
```

### 3. CI gate on unique crash count

```bash
stacktrace-cluster cluster integration-errors.log --min-count 2 --fail-on-clusters 1
```

Exits with code `1` when the number of unique clusters reaches or exceeds the threshold.

### 4. Inspect canonical fingerprints for individual traces

```bash
stacktrace-cluster fingerprint app.log --depth 2 --strip-prefix /opt/releases/20260412
```

### 5. Normalize volatile tokens in raw error text

```bash
echo "2026-04-12T10:00:00Z req=550e8400-e29b-41d4-a716-446655440000 ptr=0x7f11223344 user_id=42" | stacktrace-cluster normalize
```

Output:

```text
<TIMESTAMP> req=<UUID> ptr=<ADDR> user_id=<ID>
```

## Ranking Formula

Each cluster receives a deterministic composite priority score on a `0.0` to `100.0` scale:

- **Frequency (45%):** logarithmic ratio `log1p(count) / log1p(max_count)` so a single tight retry loop does not hide broader failures.
- **Recency (30%):** exponential decay `0.5 ** (age_hours / half_life_hours)` relative to the latest event timestamp (or `--now`), defaulting to `0.5` when timestamps are absent.
- **Blast radius (25%):** normalized count of unique affected surfaces (`services + hosts + users`, falling back to environments or input sources).

## CLI Reference

### Subcommands

| Subcommand | Description |
| :--- | :--- |
| `cluster [FILES...]` | Parse logs or JSONL dumps, deduplicate traces, rank clusters, and output Markdown or JSON. |
| `fingerprint [FILES...]` | Print deterministic `hash_id` and canonical key for each parsed stack trace. |
| `normalize [FILE]` | Normalize volatile tokens in raw text or log lines. |

### `cluster` Flags

| Flag | Default | Description |
| :--- | :--- | :--- |
| `-f, --format {markdown,json}` | `markdown` | Report output format. |
| `--input-format {auto,text,jsonl}` | `auto` | Input parsing mode. |
| `--top N` | none | Return only the top `N` ranked clusters. |
| `--min-count N` | `1` | Exclude clusters with fewer than `N` occurrences. |
| `--language {python,javascript,java}` | none | Restrict analysis to a single language. |
| `--sort-by {score,frequency,recency,blast-radius}` | `score` | Primary cluster ordering dimension. |
| `--depth N` | `1` | Number of innermost application frames included in the fingerprint. |
| `--include-lines` | `false` | Include source line numbers in frame fingerprints. |
| `--include-message` | `false` | Include normalized exception message in fingerprints. |
| `--strip-prefix PREFIX` | none | Extra mount prefix to strip from file paths (repeatable). |
| `--half-life-hours FLOAT` | `24.0` | Exponential decay half-life for recency scoring. |
| `--now ISO_TIMESTAMP` | latest event | Override reference UTC timestamp for recency scoring. |
| `--details` | `false` | Append per-cluster detail sections to Markdown output. |
| `--include-events` | `false` | Embed individual crash event records in JSON output. |
| `-o, --output PATH` | stdout | Write rendered report to a file. |
| `--fail-on-clusters N` | none | Exit with code `1` if unique cluster count is `>= N`. |

### Exit Codes

| Code | Meaning |
| :--- | :--- |
| `0` | Success. |
| `1` | `--fail-on-clusters` threshold reached or exceeded. |
| `2` | Invalid arguments, unreadable input, or write error. |

## Development and Testing

```bash
ruff check src tests
ruff format --check src tests
pytest -q
python -m stacktrace_cluster --help
```

## License

MIT License. Copyright (c) 2026 Aman Hammad.
