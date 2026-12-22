# Transparency Log Mirror Worker

A configurable Cloudflare Worker implementing
[`c2sp.org/tlog-witness`](https://c2sp.org/tlog-witness),
[`c2sp.org/tlog-mirror`](https://c2sp.org/tlog-mirror), or both protocols
with one per-origin `MirrorState` Durable Object.

## Configuration

The presence of the `witness` and `mirror` identity sections enables each role.
Combined deployments use a shared submission prefix and distinct monitoring
prefixes per identity. `logs` is keyed by exact checkpoint origin and supports
structured Ed25519 and `subtree/v1` checkpoint signers.

When `enable_chrome_cosigners` is true, an hourly scheduled event synchronizes
the public MTC cosigner registry into the singleton `CosignerRegistry` SQLite
Durable Object. Synchronized issuer logs are merged with `logs`; static
configuration takes precedence for an origin. The option defaults to true.
Registry versions are opaque identifiers because the upstream schema does not
require semantic-version syntax. Replacement rejects changed content under the
same version and parseable timestamp regressions.

Each issuer expands to the log numbers Chrome trusts, 1 through 5, starting at
its `min_log_number`. When an issuer key disappears from `cosigners.json`, its
logs stay active for seven days after the sync first observes the absence,
following CQRP Policy Section 3.2.2; if the issuer returns, the absence timer
clears. Retained logs remain trusted and served until the timer expires. The
mirror cleaner deletes only orphaned partial tiles after their full tile exists
and never prunes full tiles or entries, so it does not prune entries at or
above `safe_to_prune_before`.

A read that finds no snapshot synchronizes once before falling back to an empty
registry, so a fresh deployment serves dynamic origins before the first hourly
event. A failure there is logged and leaves the static logs servable.

`chrome_cosigner_realms` lists the Chrome `realm` values accepted from the
registry. An issuer whose realm is absent from the list is not trusted, so
omitting the list trusts no dynamic cosigner. The registry currently publishes
`UNTRUSTED_VALIDATION_ONLY` test CAs. Realms are stored in the snapshot and
applied on read, so changing the list takes effect without a re-synchronization.

Witness and mirror monitoring prefixes are backed by separate public R2 buckets.
The Worker only serves submission and metadata APIs. In `/metadata`, each
statically configured log in `logs` includes an `origin_hash`. The `issuers`
array groups Chrome registry origins by issuer OID (the checkpoint signer name
derived from `base_id`). Each issuer includes a sorted list of exact `origins`,
an `origin_hashes` map keyed by origin, and one `checkpoint_signers` entry.
Hashes are the lowercase hex SHA-256 of the exact origin string and match the
path component under the monitoring prefix.

Mirror upload tickets use the key service AES-256-GCM key named
`MIRROR_TICKET_KEY` when `KEY_SERVICE` is bound. New tickets use only its
newest version, regardless of the key service default; each ticket records
its version, so tickets from any still-decryptable version are accepted. The
origin and version are authenticated. If `KEY_SERVICE` is bound but the logical
key is missing, ticket operations fail rather than using a local key. Without
`KEY_SERVICE`, the Worker uses the local `MIRROR_TICKET_KEY` secret with
AES-256-GCM-SIV.
The local secret is standard-base64 encoding of 32 random bytes, for example
from `head -c 32 /dev/urandom | base64`.

Bind `MIRROR_TICKET_KEY`, `MIRROR_SIGNING_KEY`, `MIRROR_SIGNING_KEY_NEXT`,
`WITNESS_SIGNING_KEY`, and `WITNESS_SIGNING_KEY_NEXT` from Secrets Store as
needed. Each signing-key binding contains one PKCS#8 PEM private key. For
example, add the ticket binding to the applicable Wrangler environment's
`secrets_store_secrets` array (using your store ID):

```jsonc
"secrets_store_secrets": [
    {
        "binding": "MIRROR_TICKET_KEY",
        "store_id": "<STORE_ID>",
        "secret_name": "MIRROR_TICKET_KEY"
    }
]
```

Local Wrangler development uses the same binding names in `.dev.vars` when
Secrets Store bindings are absent.

For local signing keys, the current key is required and the `_NEXT` key is optional. During rotation, checkpoint cosignatures are produced with both keys. `sign-subtree` requires a reference checkpoint with exactly one signature and signs the subtree with the key that produced it, so a client that needs both keys' subtree cosignatures sends one request per key. If promotion temporarily leaves both secrets containing the same key, the duplicate public key is loaded once and produces one signature. Complete promotion by copying `_NEXT` to the current secret, then unsetting `_NEXT`.

## Key service rotation Queue

When `KEY_SERVICE` is bound, mirror and witness signing use the fixed
logical names `MIRROR_SIGNING_KEY` and `WITNESS_SIGNING_KEY` exclusively;
the binding directly exposes the keyring. Without it, the Worker uses the
corresponding local signing secrets.
Sign-enabled versions must have an exportable public key. A verify-only version
is retired: it is excluded from new signatures and `/metadata`. Other unusable
versions (including non-exportable signing or inert versions) fail closed. A
missing logical key with `KEY_SERVICE` bound also fails rather than using a
local signing key.
Ticket sealing uses its own symmetric key, independently of the asymmetric
signing keys. Key service ticket-key creation, rotation, and retirement are
operator Queue operations using the fixed name `MIRROR_TICKET_KEY` (one Queue
message per line):

```jsonl
{"action":"create","role":"ticket"}
{"action":"rotate","role":"ticket","expected_default_version":1}
{"action":"retire","role":"ticket","version":1}
```

Creating the initial key enables key service tickets. Rotation creates
a new version with `encrypt` and `decrypt` permission and promotes it to the
default. If creation succeeds but promotion fails, rerunning the same Queue
message promotes that version instead of creating another. Ticket issuance
uses the newest version even before promotion succeeds; once it is visible,
it must be usable for encryption. Retirement requires
the **oldest still-decryptable version number** and refuses the current/sole
decryptable version. This explicit number makes Queue retries idempotent: a
retry cannot retire the next oldest key. Retirement sets usages to `[]`, so
the version can neither encrypt nor decrypt; the key service does not support
deleting a version.
Tickets issued under that version are no longer accepted once the key service
change propagates. Wait for outstanding tickets to finish before retiring
their version.

The Queue consumer in `src/key_service/rotation.rs` runs creation,
rotations, and retirements with no public endpoint or cron. The deployment
configuration maintained outside this repo must bind a dedicated operator-only
Queue as a consumer of this Worker (`max_batch_size: 1`, `max_concurrency: 1`)
and provide the `KEY_SERVICE` binding. Operators send a JSON message through the
Cloudflare dashboard or the account-scoped Queues HTTP API, for example:

```json
{ "action": "rotate", "role": "mirror", "expected_default_version": 1 }
```

To create the **first** mirror or witness signing key, use `"action":"create"`
with an algorithm (`ED25519` or `ML_DSA_44`), without
`expected_default_version`:

```json
{ "action": "create", "role": "mirror", "algorithm": "ML_DSA_44" }
```

If the key already exists, retrying this initial message does not add another
version. Later signing-key rotations omit `algorithm` and use the current
positive default version.

Use `"witness"` for the witness role and supply the **current** key service
default version. A stale request cannot create another version. Each new
version is created sign-enabled and then made the default. Queue delivery is
at-least-once:
if creation succeeds but promotion fails, retries refuse to create a duplicate
and an operator must inspect the key service and finish or resolve the rotation
manually. Keep a dead-letter queue for failed messages. Older versions continue
to cosign checkpoints until an operator retires them through the same Queue:

```json
{ "action": "retire", "role": "mirror", "version": 1 }
```

The Worker refuses to retire the default or last signing version. Retrying an
already retired version is harmless. Retirement replaces the specified key
service version's usages with `["verify"]`, retaining public-key export for
existing signatures; it does not delete the version. Other sign-enabled
versions still have to pass all signing and export checks. Key service
control-plane writes are serialized per key, but data-plane readers can
observe old metadata for up to 60 seconds. Allow for that propagation before
assuming signing and `/metadata` have stopped advertising the retired version.
Clients verifying older
signatures must retain the previously published public key, since `/metadata`
no longer lists it. Coordinate operators: these
read/check/write guards are not an atomic compare-and-swap against concurrent
external changes to the same logical key.

Disabled-role secrets and R2 bindings are not loaded. Ticket and cleaner access
is confined to mirror operations.

## Mirror State

For each origin, `MirrorState` maintains
`committed.size <= next_entry.size <= pending.size`. Checkpoint publication is
serialized and durably ordered as `publishing -> R2 -> committed -> clear`.
Every commit reconciles an existing `publishing` record first, so interrupted
publication is retried before an older or newer request is evaluated.

## Development

The dev configuration enables both roles. Run from this directory:

```bash
./reset-dev.sh
npx wrangler -e=dev dev --test-scheduled \
  --var COSIGNERS_JSON_URL:http://127.0.0.1:8790/cosigners.json \
  --var COSIGNERS_PEM_URL:http://127.0.0.1:8790/cosigners.pem
```

Run the integration suites from the workspace root against the same worker:

```bash
cargo test -p integration_tests --test tlog_witness
cargo test -p integration_tests --test tlog_mirror
```

The mirror integration test starts the registry fixture server on port 8790.
The URL overrides are only honored by the `dev` build and are needed for that
suite. Other builds use the public gstatic registry.

## Operations

The mirror Durable Objects and hourly registry job send invocation counts,
latencies, errors, and buffered logs through the optional `WSHIM_SOCKET` /
`WSHIM_TOKEN` bindings. The `MirrorState` DO reports
`mirror_last_publication_timestamp_seconds{origin,role}` on successful checkpoint
publication and `mirror_tree_size_leaves{origin,stage}` (`pending`, `next_entry`,
`committed`). The cleaner alarm reports `mirror_cleaner_backlog_leaves{origin}`;
registry reads and syncs report `mirror_registry_last_sync_timestamp_seconds`.
`origin` is the SHA-256 origin hash used in the monitoring URL. Publication,
tree-size, and registry-sync metrics are absent until the first successful
operation; mirror-only stages (`next_entry`, `committed`) are omitted when the
mirror role is disabled.

Publication timestamps are emitted only after the existing checkpoint writes
succeed; the Worker does not persist monitoring timestamps. Registry-sync time
is emitted when synchronization succeeds. Tree-size gauges are emitted together
for all enabled stages on `MirrorState` transitions (`/update-pending`,
`/advance-next-entry`, `/commit`) and `/get-state` reads so catchup lag
(`pending - committed` and `pending - next_entry`) can be computed in queries
without cross-scrape skew. They are event-driven, so use the metrics backend's
retained history for the last observed value rather than interpreting a missing
recent sample as zero. Without a separate progress source, there are no
missing-origin or stalled-progress alerts.
The cleaner reports backlog against the latest committed size on each successful
alarm wake. The default interval is one hour. When the cleaner exhausts its
subrequest budget, it caps the next delay at one minute.
Publication timestamps are events: use the metrics backend's retained
history to obtain the last value, and do not interpret a missing recent sample
as no publication.
Missing cleaner samples do not imply zero backlog. The cleaner reserves two of
its 1,000 subrequests for the logs and metrics Wshim flushes; Wshim delivery
remains best-effort. The metrics backend can alert on missing samples using an
independent inventory of expected cleaner origins. Enroll a cleaner origin only
after its first persisted upload, since checkpoint acceptance alone does not
start the cleaner. The hourly registry job can likewise be monitored against
expected deployments where `enable_chrome_cosigners` is true. Failed witness
invocations emit per-origin event gauges. Incoming metrics need an `env` label
matching the deployment's Wrangler environment for per-environment monitoring.
