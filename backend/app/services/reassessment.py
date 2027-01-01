"""Versioned assessments of retained evidence; never reconstruct absent samples."""

import json
from dataclasses import fields
from typing import Any

from app.protocol.attestation import AttestationDetails
from app.protocol.device_identity import DeviceIdentity
from app.protocol.hardware import POLICY_VERSION, hardware_observations, sensor_behavior_samples
from app.protocol.risk import (
    HistoryContext,
    RiskFinding,
    RiskResult,
    _attestation_findings,
    _family_scores,
    _negative_findings,
    _reason_codes,
    _sensor_findings,
    classify_emulator,
    classify_environment,
)

LIVE_COLLECTION = "live_collection"


def json_object(value: Any, default: Any = None) -> Any:
    if isinstance(value, str):
        try:
            return json.loads(value)
        except ValueError:
            return default
    return value if value is not None else default


def reassess_event(row: dict[str, Any]) -> dict[str, Any]:
    old = json_object(row.get("risk_findings"), [])
    volatile = json_object(row.get("volatile_features"), {})
    profile = json_object(row.get("profile_features"), {})
    stable = json_object(row.get("stable_features"), {})
    evidence = profile.get("detection_evidence", {})
    raw_attestation = json_object(row.get("attestation_details"), {})
    allowed = {field.name for field in fields(AttestationDetails)}
    details = AttestationDetails(
        **{
            **{"status": "not_recorded"},
            **{k: v for k, v in raw_attestation.items() if k in allowed},
        }
    )
    identity = DeviceIdentity(
        row.get("device_instance_id"),
        row.get("identity_status") or "not_recorded",
        signature_verified=row.get("signature_verified") is True,
    )
    # Retain historical app/history/build/coherence findings. Refresh only rules
    # for which the inputs were retained, and all attestation policy findings.
    refresh = {
        "low_sensor_count",
        "feature_sensor_desync",
        "cpu_model_contradiction",
        "cpu_topology_contradiction",
        "timer_profile_mismatch",
        "cpu_capabilities_inconsistent",
        "sensor_uniform_noise",
        "sensor_default_environment",
    }
    findings = [
        RiskFinding(**item)
        for item in old
        if isinstance(item, dict)
        and item.get("family") != "attestation"
        and item.get("code") not in refresh
    ]
    flat = {
        "KEY_ATTESTATION_STATUS": volatile.get("key_attestation_status"),
        "SENSORS_COUNT": row.get("sensors_count", stable.get("sensors_count")),
        "SENSORS_FEATURE_PAIRS": profile.get("sensors_feature_pairs"),
    }
    _attestation_findings(findings, identity, details, flat)
    protective: list[RiskFinding] = []
    _negative_findings(protective, identity, flat, HistoryContext(), details)
    findings.extend(item for item in protective if item.family == "attestation")
    _sensor_findings(findings, flat)
    for code, weight, message, detail in hardware_observations(
        evidence, row.get("build_model"), row.get("build_device")
    ):
        findings.append(
            RiskFinding("hardware_coherence", code, weight, message, detail)
        )
    scores = _family_scores(findings)
    score = max(round(sum(scores.values()), 2), 0)
    risk = RiskResult(
        score,
        "high_risk" if score >= 7 else "review" if score >= 3 else "low_risk",
        findings,
        json_object(row.get("missing_signals"), []),
        scores,
        _reason_codes(findings),
    )
    emulator = classify_emulator(risk)
    environment = classify_environment(risk, emulator)
    return {
        "policy_version": POLICY_VERSION,
        "risk": risk.as_dict(),
        "emulator": emulator.as_dict(),
        "environment": environment.as_dict(),
        "coverage": {
            "source": "historical_reassessment",
            "attestation": "stored_validation_result"
            if raw_attestation
            else "not_recorded",
            "cpu_ids": bool(
                evidence.get("native_cpus") or evidence.get("cpuinfo_cpus")
            ),
            "timer": "cntfrq_hz" in evidence,
            "capabilities": "hwcap" in evidence and "hwcap2" in evidence,
            "sensor_statistics": bool(evidence.get("sensor_statistics")),
            "sensor_behavior_eligible_families": len(sensor_behavior_samples(evidence)),
            "feature_pairs": bool(profile.get("sensors_feature_pairs")),
            "reverified_original_certificates": False,
        },
    }


async def store_assessment(
    connection: Any, request_id: str, assessment: dict[str, Any]
) -> bool:
    status = await connection.execute(
        """insert into check_assessments (request_id, policy_version, risk, emulator, environment, coverage)
           values ($1, $2, $3::jsonb, $4::jsonb, $5::jsonb, $6::jsonb)
           on conflict (request_id, policy_version) do update set
             risk=excluded.risk, emulator=excluded.emulator,
             environment=excluded.environment, coverage=excluded.coverage, assessed_at=now()
           where check_assessments.coverage->>'source' is distinct from $7
              or excluded.coverage->>'source' = $7""",
        request_id,
        assessment["policy_version"],
        *(
            json.dumps(assessment[key])
            for key in ("risk", "emulator", "environment", "coverage")
        ),
        LIVE_COLLECTION,
    )
    return status == "INSERT 0 1"
