"""Run with python -m app.reassess. Dry-run by default, no retention cleanup."""

import argparse
import asyncio
import json
import os
from collections import Counter
from pathlib import Path

import asyncpg

from app.db.migrations import run_migrations
from app.protocol.hardware import POLICY_VERSION
from app.services.reassessment import LIVE_COLLECTION, reassess_event, store_assessment


async def run(args: argparse.Namespace) -> dict:
    dsn = os.environ.get(args.dsn_env)
    if not dsn:
        raise SystemExit(f"Set {args.dsn_env} to the database connection string")
    pool = await asyncpg.create_pool(dsn, min_size=1, max_size=2)
    summary = {
        "dry_run": not args.apply,
        "events": 0,
        "original_events_preserved": True,
    }
    statuses, transitions, coverage, trusted_models = (
        Counter(),
        Counter(),
        Counter(),
        Counter(),
    )
    try:
        if args.apply:
            await run_migrations(pool)
        async with pool.acquire() as connection:
            has_assessments = await connection.fetchval(
                "select to_regclass('check_assessments') is not null"
            )
        exclude_live = """
            and not exists (
                select 1 from check_assessments a
                where a.request_id = e.request_id and a.policy_version = $3
                  and a.coverage->>'source' = $4
            )
        """ if has_assessments else ""
        policy_args = (POLICY_VERSION, LIVE_COLLECTION) if has_assessments else ()
        cursor = ""
        while not args.limit or summary["events"] < args.limit:
            take = (
                min(args.batch_size, args.limit - summary["events"])
                if args.limit
                else args.batch_size
            )
            async with pool.acquire() as connection:
                rows = await connection.fetch(
                    f"""select e.*, s.build_model, s.build_device, s.sensors_count,
                              s.stable_features, s.profile_features, s.volatile_features
                       from check_events e left join device_feature_snapshots s
                         on s.feature_snapshot_id=e.feature_snapshot_id
                       where e.request_id > $1 {exclude_live} order by e.request_id limit $2""",
                    cursor,
                    take,
                    *policy_args,
                )
                if not rows:
                    break
                async with connection.transaction():
                    for row in rows:
                        assessment = reassess_event(dict(row))
                        if args.apply:
                            stored = await store_assessment(connection, row["request_id"], assessment)
                            if not stored:
                                continue
                        statuses[assessment["environment"]["status"]] += 1
                        transitions[
                            f"{row['emulator_classification'] or 'not_recorded'} -> {assessment['emulator']['classification']}"
                        ] += 1
                        for key, value in assessment["coverage"].items():
                            if value is True:
                                coverage[key] += 1
                        detail = row["attestation_details"]
                        detail = (
                            json.loads(detail)
                            if isinstance(detail, str)
                            else detail or {}
                        )
                        if all(
                            detail.get(key) is True
                            for key in (
                                "root_trusted",
                                "chain_verified",
                                "challenge_matches",
                                "app_id_package_match",
                                "app_id_signature_match",
                            )
                        ):
                            trusted_models[row["build_model"] or "unknown"] += 1
                        summary["events"] += 1
                cursor = rows[-1]["request_id"]
        summary.update(
            environment_counts=dict(statuses),
            emulator_transitions=dict(transitions),
            evidence_coverage_counts=dict(coverage),
            retained_attested_model_count=len(trusted_models),
            retained_attested_sample_count=sum(trusted_models.values()),
        )
        if args.profile_counts_output:
            Path(args.profile_counts_output).write_text(
                json.dumps(dict(trusted_models), indent=2) + "\n"
            )
        summary["limitations"] = (
            "Uses retained validation results/findings; absent CPUINFO, timer values and sensor traces are unknown, not reconstructed. Profiles are counts, not automatically trained trust labels."
        )
        if args.output:
            Path(args.output).write_text(json.dumps(summary, indent=2) + "\n")
        return summary
    finally:
        await pool.close()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dsn-env", default="POSTGRES_DSN")
    parser.add_argument(
        "--apply",
        action="store_true",
        help="Add versioned assessments; original event/snapshot/identity rows remain unchanged",
    )
    parser.add_argument("--batch-size", type=int, default=250)
    parser.add_argument("--limit", type=int, default=0)
    parser.add_argument("--output")
    parser.add_argument(
        "--profile-counts-output",
        help="Optional per-model counts of retained attested samples; not ground-truth labels",
    )
    args = parser.parse_args()
    if not 1 <= args.batch_size <= 2000 or args.limit < 0:
        parser.error("batch-size must be 1..2000; limit must be nonnegative")
    print(json.dumps(asyncio.run(run(args)), indent=2))


if __name__ == "__main__":
    main()
