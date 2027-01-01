import json
import zlib
from dataclasses import replace
from pathlib import Path

import pytest
from app.protocol.attestation import AttestationDetails
from app.protocol.codec import (
    FLAG_ZLIB,
    TYPE_BYTES,
    TYPE_NESTED,
    TYPE_STRING,
    TYPE_UINT64,
    Record,
    parse_records,
)
from app.protocol.device_identity import DeviceIdentity
from app.protocol.features import extract_feature_snapshot
from app.protocol.fields import SIGNAL_IDS
from app.protocol.hardware import (
    extract_detection_evidence,
    hardware_observations,
    record_text,
    sensor_behavior_samples,
)
from app.protocol.keys import derive_field_key
from app.protocol.risk import classify_emulator, classify_environment, evaluate_risk
from app.protocol.summary import summarize
from app.services.reassessment import reassess_event

PROFILES = json.loads(
    (Path(__file__).parent / "fixtures/device_profiles.json").read_text()
)


def record(name, value, flags=0):
    return Record(
        name,
        b"",
        TYPE_BYTES
        if isinstance(value, bytes)
        else TYPE_UINT64
        if isinstance(value, int)
        else TYPE_NESTED
        if isinstance(value, list)
        else TYPE_STRING,
        flags,
        b"",
        value,
    )


def trusted():
    return AttestationDetails(
        "ok",
        attestation_security_level="TrustedEnvironment",
        keymaster_security_level="TrustedEnvironment",
        challenge_matches=True,
        root_trusted=True,
        chain_verified=True,
        app_id_present=True,
        app_id_package_match=True,
        app_id_signature_match=True,
    )


def base_records():
    return [
        record(k, v)
        for k, v in dict(
            BUILD_FINGERPRINT="samsung/dm2qxeea/dm2q:17/CP2A.260605.016/S916BXXUAGZIF:user/release-keys",
            BUILD_MODEL="SM-S916B",
            BUILD_DEVICE="dm2q",
            PROP_SOC_MODEL="SM8550",
            BUILD_SDK=37,
            PROCESS_API_LEVEL=37,
            PROP_CPU_ABILIST="arm64-v8a,armeabi-v7a,armeabi",
            SENSORS_COUNT=20,
            SENSORS_INVENTORY_HASH64=123,
            FP_CAMERA_COUNT=4,
            FP_CAMERA_CHARACTERISTICS_HASH64=456,
            KEY_ATTESTATION_STATUS=0,
        ).items()
    ]


def profile_records(profile, max_samples=1024):
    native = profile["native"]
    hardware = [
        record("NATIVE_HARDWARE_CNTFRQ_HZ", native["cntfrq_hz"]),
        record("NATIVE_HARDWARE_HWCAP", int(native["hwcap_hex"], 16)),
        record("NATIVE_HARDWARE_HWCAP2", int(native["hwcap2_hex"], 16)),
        record("NATIVE_HARDWARE_AFFINITY_RESTORED", 1),
    ]
    hardware.extend(
        record(
            "NATIVE_HARDWARE_CPU",
            [
                record("NATIVE_HARDWARE_CPU_INDEX", cpu["cpu"]),
                record("NATIVE_HARDWARE_CPU_MIDR", int(cpu["midr_hex"], 16)),
            ],
        )
        for cpu in native["per_cpu_midr"]
    )
    lines = []
    for item in profile["sensor_samples"]:
        if item["type"] not in (1, 2, 4, 6):
            continue
        metrics = [
            ",".join(str(a.get(key) or 0) for a in item["axes"])
            for key in (
                "mean",
                "variance",
                "min",
                "max",
                "kurtosis",
                "variance_over_range_squared",
            )
        ]
        lines.append(
            "|".join(
                [
                    "behavior_stats_v2",
                    str(item["type"]),
                    str(min(item["count"], max_samples)),
                    *metrics,
                ]
            )
        )
    return base_records() + [
        record("NATIVE_HARDWARE_REPORT", hardware),
        record("FILE_CPUINFO", zlib.compress(profile["cpuinfo"].encode()), FLAG_ZLIB),
        record("SENSOR_BEHAVIOR_REPORT", "\n".join(lines).encode()),
        record("FP_WIDEVINE_SECURITY_LEVEL", profile["widevine"]["security_level"]),
    ]


def evaluate(records, attestation=None):
    risk = evaluate_risk(
        records,
        DeviceIdentity("test", "ok", signature_verified=True),
        extract_feature_snapshot(records),
        attestation or trusted(),
    )
    emulator = classify_emulator(risk)
    return risk, emulator, classify_environment(risk, emulator)


@pytest.mark.parametrize("name", ["physical_1", "physical_2", "physical_3"])
def test_measured_physical_phone_does_not_trigger(name):
    risk, emulator, environment = evaluate(profile_records(PROFILES[name]))
    assert (
        not risk.reason_codes
        and not emulator.is_emulator
        and environment.status == "normal"
    )


def test_measured_emulator_has_independent_hardware_and_sensor_evidence():
    details = replace(
        trusted(),
        root_trusted=False,
        chain_verified=False,
        root_sha256=PROFILES["emulator"]["root_sha256"],
    )
    risk, emulator, environment = evaluate(
        profile_records(PROFILES["emulator"]), details
    )
    assert emulator.is_emulator and environment.status == "emulator"
    assert {
        "cpu_model_contradiction",
        "cpu_topology_contradiction",
        "timer_profile_mismatch",
        "cpu_capabilities_inconsistent",
        "sensor_uniform_noise",
        "sensor_default_environment",
        "attestation_test_root",
    } <= set(risk.reason_codes)
    assert "hardware_key_attestation" not in {f.code for f in risk.findings}


def test_short_capture_has_insufficient_sensor_behavior_samples():
    records = profile_records(PROFILES["emulator"], max_samples=50)
    evidence = extract_detection_evidence(records)
    assert len(evidence["sensor_statistics"]) == 4
    assert sensor_behavior_samples(evidence) == []
    risk, _, _ = evaluate(records)
    assert {"sensor_uniform_noise", "sensor_default_environment"}.isdisjoint(
        risk.reason_codes
    )


@pytest.mark.parametrize(
    "change",
    [
        dict(root_trusted=False),
        dict(chain_verified=False),
        dict(challenge_matches=False),
        dict(challenge_matches=None),
        dict(app_id_package_match=False),
        dict(app_id_signature_match=False),
    ],
)
def test_invalid_attestation_is_not_verified_or_protective(change):
    risk, emulator, environment = evaluate(base_records(), replace(trusted(), **change))
    assert environment.status != "normal" and not emulator.is_emulator
    assert not any(
        f.code in {"hardware_key_attestation", "keystore_signature_verified"}
        for f in risk.findings
    )


def test_cpu_profile_findings_do_not_count_as_independent_groups():
    records = [
        r
        for r in profile_records(PROFILES["emulator"])
        if r.name != "SENSORS_FULL_REPORT"
    ]
    _, emulator, environment = evaluate(records)
    assert not emulator.is_emulator and environment.status == "modified_environment"


def test_legacy_cpuinfo_is_used_without_new_fields():
    risk, _, _ = evaluate(
        base_records()
        + [
            record(
                "FILE_CPUINFO",
                zlib.compress(PROFILES["emulator"]["cpuinfo"].encode()),
                FLAG_ZLIB,
            )
        ]
    )
    assert (
        "cpu_model_contradiction" in risk.reason_codes
        and "timer_profile_mismatch" not in risk.reason_codes
    )


@pytest.mark.parametrize(
    "pairs,mismatch",
    [
        ("android.hardware.sensor.gyroscope=1,4=0", True),
        ("android.hardware.sensor.gyroscope=0,4=1", True),
        ("android.hardware.sensor.gyroscope=1,4=1", False),
        ("garbage", False),
    ],
)
def test_actual_feature_pair_wire_format(pairs, mismatch):
    risk, _, _ = evaluate(base_records() + [record("SENSORS_FEATURE_PAIRS", pairs)])
    assert ("feature_sensor_desync" in risk.reason_codes) is mismatch


def test_new_evidence_does_not_change_stable_identity_hash():
    legacy = [
        *base_records(),
        record("SENSORS_FULL_REPORT", b"accel_stats|3|3|0,9.77,0.81|0,0,0"),
        record("SENSORS_FULL_REPORT_HASH64", 987),
        record("SENSORS_FULL_REPORT_SIZE", 32),
    ]
    sensor_behavior = next(
        item for item in profile_records(PROFILES["emulator"], max_samples=50)
        if item.name == "SENSOR_BEHAVIOR_REPORT"
    )
    before = extract_feature_snapshot(legacy)
    after = extract_feature_snapshot([
        *legacy,
        sensor_behavior,
        record("NATIVE_HARDWARE_REPORT", [record("NATIVE_HARDWARE_CNTFRQ_HZ", 24000000)]),
    ])
    assert before.stable_fingerprint_hash == after.stable_fingerprint_hash
    assert after.profile_features["detection_evidence"]["cntfrq_hz"] == 24000000
    assert after.detection_evidence["sensor_statistics"][0]["count"] == 50


def test_nested_hardware_wire_record_matches_earlier_json():
    def varint(value):
        encoded = bytearray()
        while value >= 128:
            encoded.append((value & 127) | 128)
            value >>= 7
        encoded.append(value)
        return bytes(encoded)

    def encode(item):
        key = derive_field_key(SIGNAL_IDS[item.name])
        payload = (
            b"".join(encode(child) for child in item.value)
            if item.type == TYPE_NESTED
            else item.value.to_bytes(8, "little")
        )
        return varint(len(key)) + key + bytes((item.type, item.flags)) + varint(len(payload)) + payload

    profile = PROFILES["physical_1"]
    report = next(item for item in profile_records(profile) if item.name == "NATIVE_HARDWARE_REPORT")
    native = profile["native"]
    legacy = record("NATIVE_HARDWARE_REPORT", json.dumps({
        "cntfrq_hz": native["cntfrq_hz"],
        "hwcap": native["hwcap_hex"],
        "hwcap2": native["hwcap2_hex"],
        "affinity_restored": True,
        "cpus": [{"cpu": cpu["cpu"], "midr": cpu["midr_hex"]} for cpu in native["per_cpu_midr"]],
    }))
    evidence = extract_detection_evidence(parse_records(encode(report)))
    assert evidence == extract_detection_evidence([legacy])
    assert len(evidence["native_cpus"]) == len(native["per_cpu_midr"])


def test_bounded_decompression_and_malformed_data_are_unknown():
    assert (
        record_text(record("FILE_CPUINFO", zlib.compress(b"x" * 600_000), FLAG_ZLIB))
        is None
    )
    assert record_text(record("FILE_CPUINFO", b"broken", FLAG_ZLIB)) is None
    assert extract_detection_evidence([record("NATIVE_HARDWARE_REPORT", "[]")]) == {
        "version": 1
    }
    assert hardware_observations({}, "SM-S916B", "dm2q") == []


def test_request_summary_and_feature_snapshot_handle_oversized_compressed_data(monkeypatch):
    records = base_records() + [
        record("FILE_CPUINFO", zlib.compress(b"x" * 600_000), FLAG_ZLIB),
        record("SENSORS_FULL_REPORT", zlib.compress(b"x" * 600_000), FLAG_ZLIB),
    ]

    def reject_unbounded_decompression(*args, **kwargs):
        pytest.fail("The request path used unbounded decompression")

    monkeypatch.setattr(zlib, "decompress", reject_unbounded_decompression)
    assert summarize(records)["field_count"] == len(records)
    assert extract_feature_snapshot(records).detection_evidence == {"version": 1}


def test_legacy_sensor_behavior_format_is_still_supported():
    behavior = next(
        item for item in profile_records(PROFILES["emulator"])
        if item.name == "SENSOR_BEHAVIOR_REPORT"
    )
    legacy = replace(behavior, name="SENSORS_FULL_REPORT")
    assert extract_detection_evidence([legacy]) == extract_detection_evidence([behavior])
    dedicated_empty = replace(behavior, value=b"")
    assert extract_detection_evidence([dedicated_empty, legacy])["sensor_statistics"] == []


def test_intentional_capture_wait_is_not_slow_processing():
    risk, _, _ = evaluate(
        base_records()
        + [
            record("TIME_ELAPSED_MONO_NS", 21_000_000_000),
            record("TIME_PROCESSING_MONO_NS", 1_000_000_000),
        ]
    )
    assert "slow_native_collection" not in risk.reason_codes
    risk, _, _ = evaluate(
        base_records() + [record("TIME_ELAPSED_MONO_NS", 21_000_000_000)]
    )
    assert "slow_native_collection" in risk.reason_codes


def test_legacy_reassessment_preserves_evidence_and_marks_missing_unknown():
    original = dict(
        identity_status="ok",
        signature_verified=True,
        risk_findings=[
            dict(
                family="runtime_integrity",
                code="example_retained",
                weight=1,
                message="Historical observation",
                evidence={},
            )
        ],
        attestation_details={**trusted().as_dict(), "root_trusted": False},
        stable_features={},
        profile_features={},
        volatile_features={},
    )
    assessment = reassess_event(original)
    assert assessment["environment"]["status"] == "unverified"
    assert "example_retained" in assessment["risk"]["reason_codes"]
    assert (
        not assessment["coverage"]["cpu_ids"]
        and not assessment["coverage"]["sensor_statistics"]
    )
    assert len(original["risk_findings"]) == 1


def test_three_event_legacy_report_is_not_distribution_evidence():
    evidence = extract_detection_evidence(
        [record("SENSORS_FULL_REPORT", b"accel_stats|3|3|0,9.77,0.81|0,0,0")]
    )
    assert not evidence["sensor_statistics"]


def test_completely_missing_historical_verification_is_unknown_not_normal():
    assessment = reassess_event({})
    assert assessment["environment"]["status"] == "unverified"
    assert not assessment["emulator"]["is_emulator"]


def test_legacy_live_cpuinfo_and_test_root_detect_default_emulator():
    details = replace(
        trusted(),
        root_trusted=False,
        chain_verified=False,
        root_sha256=PROFILES["emulator"]["root_sha256"],
    )
    records = base_records() + [
        record(
            "FILE_CPUINFO",
            zlib.compress(PROFILES["emulator"]["cpuinfo"].encode()),
            FLAG_ZLIB,
        )
    ]
    _, emulator, environment = evaluate(records, details)
    assert emulator.is_emulator and environment.status == "emulator"
