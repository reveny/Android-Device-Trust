"""Opt-in test against an explicitly named, disposable local test database."""

import asyncio
import json
import os
import uuid

import pytest
from app.db.migrations import run_migrations
from app.protocol.device_identity import DeviceIdentity
from app.protocol.features import extract_feature_snapshot
from app.protocol.hardware import POLICY_VERSION
from app.protocol.risk import HistoryContext, classify_emulator, evaluate_risk
from app.services.persistence import persistence
from app.services.reassessment import reassess_event, store_assessment
from app.services.runtime import runtime
from test_detection_v2 import PROFILES, profile_records, trusted


def test_migrations_live_store_and_idempotent_assessment():
    dsn = os.getenv("DEVICE_TRUST_TEST_DSN")
    if not dsn:
        pytest.skip(
            "Set DEVICE_TRUST_TEST_DSN to disposable devicecheck_integration DB"
        )
    asyncio.run(exercise(dsn))


async def exercise(dsn):
    import asyncpg

    pool = await asyncpg.create_pool(dsn, min_size=1, max_size=2)
    previous = runtime.postgres
    try:
        async with pool.acquire() as c:
            assert (
                await c.fetchval("select current_database()")
                == "devicecheck_integration"
            ), "Refusing a non-test database"
        await run_migrations(pool)
        await run_migrations(pool)
        runtime.postgres = pool
        records = profile_records(PROFILES["physical_1"])
        features = extract_feature_snapshot(records)
        identity = DeviceIdentity(
            "test-" + str(uuid.uuid4()), "ok", signature_verified=True
        )
        attestation = trusted()
        history = HistoryContext()
        risk = evaluate_risk(records, identity, features, attestation, history)
        emulator = classify_emulator(risk)
        request_id = "test-" + str(uuid.uuid4())
        result = await persistence.store_check(
            request_id=request_id,
            app_version="test",
            client_time=0,
            payload_hash="test",
            payload_size=0,
            summary={"schema": 1, "field_count": len(records)},
            device_identity=identity,
            features=features,
            attestation=attestation,
            history=history,
            risk=risk,
            emulator=emulator,
            decision="allow",
            reasons=[],
            client_ip=None,
            user_agent=None,
        )
        assert result.stored
        async with pool.acquire() as c:
            assert await c.fetchval("select count(*) from schema_migrations") == 5
            row = await c.fetchrow(
                "select e.*,s.build_model,s.build_device,s.soc_model,s.sensors_count,s.profile_features,s.stable_features,s.volatile_features from check_events e join device_feature_snapshots s using(feature_snapshot_id) where request_id=$1",
                request_id,
            )
            original = row["risk_findings"]
            assessment = reassess_event(dict(row))
            assert assessment["environment"]["status"] == "normal"
            live = await c.fetchrow(
                "select * from check_assessments where request_id=$1", request_id
            )
            assert json.loads(live["coverage"])["source"] == "live_collection"
            assert not await store_assessment(c, request_id, assessment)
            assert (
                await c.fetchrow(
                    "select * from check_assessments where request_id=$1", request_id
                )
                == live
            )
            historical_id = "test-historical-" + str(uuid.uuid4())
            await c.execute(
                """insert into check_events
                       (request_id, payload_hash, payload_size, decode_status, decision, reasons, summary)
                   select $1, payload_hash, payload_size, decode_status, decision, reasons, summary
                   from check_events where request_id=$2""",
                historical_id,
                request_id,
            )
            assert await store_assessment(c, historical_id, assessment)
            assert await store_assessment(c, historical_id, assessment)
            assert (
                await c.fetchval(
                    "select count(*) from check_assessments where request_id=$1",
                    request_id,
                )
                == 1
            )
            assert (
                await c.fetchval(
                    "select policy_version from latest_check_assessments where request_id=$1",
                    request_id,
                )
                == POLICY_VERSION
            )
            assert (
                await c.fetchval(
                    "select risk_findings from check_events where request_id=$1",
                    request_id,
                )
                == original
            )
            evidence = json.loads(row["profile_features"])["detection_evidence"]
            assert evidence["cntfrq_hz"] == 19200000
    finally:
        runtime.postgres = previous
        await pool.close()
