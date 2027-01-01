# Upgrade to detection policy 2 without resetting the database

Deploy the backend before the new Android SDK. The backend can evaluate existing schema-1 clients, including their already transmitted CPUINFO. The new SDK adds optional fields without changing the transport schema. Older backends include the sensor capture in their collection timing checks.

## What changes

- Untrusted/invalid/incomplete attestation becomes `unverified`; it cannot silently display `Device verified`. Hardware-attestation protective credit requires a trusted, verified chain, matching fresh challenge and validated application identity.
- Optional hardware evidence is parsed with bounded decompression. The SM-S916B/dm2q profile checks CPU family/topology and the measured timer expectation; capability consistency is also checked. Partial or unavailable measurements remain unknown.
- Known public AOSP test roots are a provisioning signal, not a standalone emulator verdict. CPU symptoms share one evidence group; sensor behavior has a separate group. The existing score/group thresholds are retained.
- Sensor feature-pair parsing accepts the actual client format. New captures collect calibrated accelerometer, gyroscope, magnetic field and pressure data for up to one second, retaining at most 1,024 events per family. The distribution rules require at least 400 samples per eligible family. Typical one-second captures provide fewer samples, so these results remain unknown and the assessment records the count of eligible families. The existing thresholds apply to captures with enough data.
- Deliberate sensor capture time is measured separately from native processing time. Legacy payloads without the new processing field retain the prior timing interpretation.
- Incomplete client environment responses become `unknown`, including a partial response containing only `status=normal`.

## Existing schema and identities

Startup migration **5** only adds `check_assessments` and the `latest_check_assessments` view. Migrations 1–4 and existing event/snapshot/instance/cluster rows remain intact. New live checks write a policy-2 assessment as part of their existing transaction.

New detection evidence is stored in `device_feature_snapshots.profile_features.detection_evidence`. The client sends behavior statistics in a dedicated field and preserves the existing three-sample format used for the sensor report hash and size. That fingerprint still depends on the legacy sensor readings. Existing Keystore identities, historical recognition counters, and stored hashes are preserved.

Historical original risk/emulator results stay in `check_events`. New policy results live alongside them in `check_assessments`, keyed by `(request_id, policy_version)`. The view selects the highest policy version per request. Re-running the backfill updates historical assessments for that policy version and skips live assessments.

## Re-evaluate retained samples

Install the backend's normal requirements and work from `backend/`. Supply the connection string through an environment variable rather than a command-line argument:

```sh
# POSTGRES_DSN must be set in the process environment.
python -m app.reassess --output reassessment-dry-run.json
```

Dry-run is the default: no migration, retention cleanup or assessment writes occur. Review the aggregate summary, then:

```sh
python -m app.reassess --apply --output reassessment-applied.json
```

`--apply` runs additive migrations, then writes assessments in batches. Options include `--batch-size`, `--limit`, `--dsn-env`, and `--profile-counts-output` for optional per-model counts of samples with retained attestation validation flags. Those counts are not independently verified physical-device labels and are not used to train or silently change hardware thresholds.

The command connects directly to PostgreSQL and does not start the API/Redis runtime or invoke retention cleanup. Normal API retention settings still apply when the backend runs; choose the intended retention period for historical records separately.

Use current results in queries without replacing original event columns:

```sql
select e.request_id,
       a.policy_version,
       a.environment->>'status' as current_environment,
       a.emulator->>'classification' as current_emulator_classification,
       a.coverage
from check_events e
left join latest_check_assessments a using (request_id);
```

## What can and cannot be recovered from old rows

The existing database retains original findings, attestation validation metadata, feature-pair strings, feature snapshots and identity/history data. Reassessment uses those inputs to apply the trust/verdict changes and fix feature-pair evaluation while retaining other historical findings.

The old persistence path did not save original CPUINFO or active sensor traces. Although old live clients transmitted CPUINFO, it cannot be recovered from a stored payload hash. Reassessment does not invent historical CPU IDs, timer values, capabilities or sensor distributions. Coverage marks those measurements absent. Certificate validation results are reused as recorded; original chains/challenges were not retained for fresh verification against a changed trust store.

This means the backend can improve new checks from an old client immediately, while full new hardware/sensor evidence becomes available when the updated client runs.

## Release integrity configuration

Native code changes alter the executable-segment CRC. Build/sign the intended release, then, from the repository root, inspect its exact APK:

```sh
python3 tools/release-crcs.py PATH/TO/FINAL-RELEASE.apk
```

The tool reads the first executable ELF `PT_LOAD` segment, matching `IntegritySignals.cpp`, for each packaged ABI. Add approved new CRC values to `EXPECTED_TEXT_CRC32` while retaining the approved old release values if old clients must remain accepted. Keep the intended release signer configuration; do not add a debug signer to production merely to test the new collector. The tool prints values and never changes backend configuration.

The native transport schema stays at 1. The hardware report uses nested protocol records with typed numeric fields for timer frequency, capability masks, and per-CPU IDs. The backend also accepts the earlier JSON encoding of this report. New signal IDs are synchronized between the SDK and backend.

## Local verification performed

The supplied `device-trust-20270101T124511Z.dump` was restored into an isolated PostgreSQL 16 instance. It contained **4,150 events and 4,150 snapshots**. Both migration/reassessment and repeated reassessment succeeded. Row checksums against a separate pristine restoration confirmed that every original event, snapshot, instance and cluster remained unchanged. The dump itself was not modified.

Aggregate assessments are in [validation/backfill-clone.json](validation/backfill-clone.json). These are reclassifications of retained evidence, not independently labeled fraud/emulator ground truth. A number of historical results now become unverified rather than verified; that is the intended policy correction.

The backend regression suite includes three measured physical S23+ profiles and the measured emulator profile, legacy clients, bounded parsing, incomplete verification, actual feature-pair syntax, timing, evidence grouping, stable-hash compatibility, and PostgreSQL migration/live-write/idempotence coverage. The emulator report records a pre-cap baseline with a 20-second capture. Local backend validation classified that sample as `likely_emulator` / `Emulator detected`. The current instrumentation test checks that additional behavior samples leave the legacy report bytes intact.

That native payload test scoped accepted signer/CRC values to its debug build within the test process. It did not change production configuration or deploy a backend. A fresh run of this updated SDK on the physical phone remains useful when it is reconnected; the current physical regressions use the three previously collected measurements.

The debug APK, JVM unit-test task and Android instrumentation APK build successfully. Android result-parser instrumentation passed all three cases. Release packaging was additionally attempted but is blocked in this environment by the existing AGP 8.12.3 request for unavailable `com.android.tools.lint:lint-gradle:31.12.3`. The original AGP version remains unchanged. SavedState dependencies are aligned at the debug target's resolved 1.3.3 version so instrumentation can compile. Release packaging/signing must be completed in an environment that resolves the required build dependencies before configuring approved release CRCs.

The pre-cap validation run passed 34 backend tests, including PostgreSQL integration, and three Android result-parser instrumentation tests. Original-row preservation is recorded in [validation/database-preservation.json](validation/database-preservation.json). The earlier native collector run is recorded in [validation/native-emulator.json](validation/native-emulator.json).
