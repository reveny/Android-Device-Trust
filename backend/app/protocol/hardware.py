"""Bounded parsing of optional hardware evidence, including legacy CPUINFO."""

import json
import math
import re
from itertools import islice
from typing import Any

from app.protocol.codec import (
    MAX_RECORD_DATA_BYTES,
    TYPE_NESTED,
    TYPE_UINT64,
    Record,
    record_bytes,
)

POLICY_VERSION = 2
MIN_SENSOR_BEHAVIOR_SAMPLES = 400
MAX_NATIVE_CPUS = 256
NATIVE_HARDWARE_FIELDS = {
    "NATIVE_HARDWARE_CNTFRQ_HZ": "cntfrq_hz",
    "NATIVE_HARDWARE_HWCAP": "hwcap",
    "NATIVE_HARDWARE_HWCAP2": "hwcap2",
    "NATIVE_HARDWARE_AFFINITY_RESTORED": "affinity_restored",
    "NATIVE_HARDWARE_CPU_INDEX": "cpu",
    "NATIVE_HARDWARE_CPU_MIDR": "midr",
}


def record_text(record: Record) -> str | None:
    value = record.value
    if isinstance(value, str):
        return value if len(value) <= MAX_RECORD_DATA_BYTES else None
    data = record_bytes(record)
    if data is None:
        return None
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _integer(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    try:
        return (
            int(value, 0)
            if isinstance(value, str)
            else value
            if isinstance(value, int)
            else None
        )
    except ValueError:
        return None


def parse_cpuinfo(text: str) -> list[dict[str, int]]:
    cpus = []
    for block in re.split(r"\n\s*\n", text):
        fields = dict(re.findall(r"^([^:\n]+):\s*([^\n]+)", block, re.M))
        fields = {key.strip(): value.strip() for key, value in fields.items()}
        cpu, implementer, part = (
            _integer(fields.get(key))
            for key in ("processor", "CPU implementer", "CPU part")
        )
        if (
            cpu is not None
            and implementer is not None
            and part is not None
            and 0 <= cpu < MAX_NATIVE_CPUS
            and 0 < implementer <= 255
            and 0 <= part <= 4095
        ):
            cpus.append({"cpu": cpu, "implementer": implementer, "part": part})
    return cpus[:MAX_NATIVE_CPUS]


def _native_hardware_values(records: list[Record]) -> dict[str, int]:
    return {
        NATIVE_HARDWARE_FIELDS[record.name]: record.value
        for record in records
        if record.type == TYPE_UINT64
        and record.name in NATIVE_HARDWARE_FIELDS
        and isinstance(record.value, int)
    }


def _native_hardware_evidence(record: Record) -> dict[str, Any]:
    if record.type == TYPE_NESTED:
        report = _native_hardware_values(record.value)
        affinity = report.get("affinity_restored")
        cpus = (
            _native_hardware_values(entry.value)
            for entry in record.value
            if entry.name == "NATIVE_HARDWARE_CPU" and entry.type == TYPE_NESTED
        )
    else:
        text = record_text(record)
        if text is None:
            return {}
        try:
            report = json.loads(text)
        except (ValueError, RecursionError):
            return {}
        if not isinstance(report, dict):
            return {}
        affinity = report.get("affinity_restored")
        cpus = report.get("cpus", [])
        if not isinstance(cpus, list):
            cpus = []

    evidence = {}
    for key in ("cntfrq_hz", "hwcap", "hwcap2"):
        number = _integer(report.get(key))
        if number is not None and 0 <= number < 2**64:
            evidence[key] = number
    if isinstance(affinity, int) and affinity in (0, 1):
        evidence["affinity_restored"] = bool(affinity)

    native_cpus = []
    seen = set()
    for item in islice(cpus, MAX_NATIVE_CPUS):
        if not isinstance(item, dict):
            continue
        cpu, midr = _integer(item.get("cpu")), _integer(item.get("midr"))
        if (
            cpu is None
            or midr is None
            or not 0 <= cpu < MAX_NATIVE_CPUS
            or not 0 < midr < 2**32
            or cpu in seen
        ):
            continue
        seen.add(cpu)
        native_cpus.append(
            {"cpu": cpu, "implementer": (midr >> 24) & 255, "part": (midr >> 4) & 4095}
        )
    if native_cpus:
        evidence["native_cpus"] = native_cpus
    return evidence


def extract_detection_evidence(records: list[Record]) -> dict[str, Any]:
    evidence: dict[str, Any] = {"version": 1}
    legacy_sensor_statistics = None
    for record in records:
        if record.name not in {
            "FILE_CPUINFO",
            "NATIVE_HARDWARE_REPORT",
            "SENSORS_FULL_REPORT",
            "SENSOR_BEHAVIOR_REPORT",
            "SENSOR_CAPTURE_ELAPSED_NS",
        }:
            continue
        if record.name == "SENSOR_CAPTURE_ELAPSED_NS":
            duration = _integer(record.value)
            if duration is not None and 0 <= duration <= 30_000_000_000:
                evidence["sensor_capture_elapsed_ns"] = duration
            continue
        if record.name == "NATIVE_HARDWARE_REPORT":
            evidence.update(_native_hardware_evidence(record))
            continue
        text = record_text(record)
        if text is None:
            continue
        if record.name == "FILE_CPUINFO":
            evidence["cpuinfo_cpus"] = parse_cpuinfo(text)
        elif record.name == "SENSOR_BEHAVIOR_REPORT":
            evidence["sensor_statistics"] = parse_sensor_statistics(text)
        else:
            legacy_sensor_statistics = parse_sensor_statistics(text)
    if legacy_sensor_statistics is not None:
        evidence.setdefault("sensor_statistics", legacy_sensor_statistics)
    return evidence


def parse_sensor_statistics(text: str) -> list[dict[str, Any]]:
    statistics = []
    seen = set()
    for line in text.splitlines():
        fields = line.split("|")
        # v2 uses a consistent, bounded sample set for all moments and ranges.
        if len(fields) != 9 or fields[0] != "behavior_stats_v2":
            continue
        try:
            kind, count = int(fields[1]), int(fields[2])
            arrays = [
                [float(value) for value in field.split(",")] for field in fields[3:]
            ]
            if kind in seen or kind not in {1, 2, 4, 6} or not 1 <= count <= 4096:
                continue
            dimensions = 1 if kind == 6 else 3
            if any(
                len(values) != dimensions
                or not all(math.isfinite(value) for value in values)
                for values in arrays
            ):
                continue
            mean, variance, low, high, kurtosis, normalized = arrays
            if any(
                v < 0 or hi < lo or k < 0 or n < 0
                for v, lo, hi, k, n in zip(variance, low, high, kurtosis, normalized)
            ):
                continue
            statistics.append(
                dict(
                    type=kind,
                    count=count,
                    mean=mean,
                    variance=variance,
                    min=low,
                    max=high,
                    kurtosis=kurtosis,
                    normalized_variance=normalized,
                )
            )
            seen.add(kind)
        except (ValueError, OverflowError):
            continue
    return statistics


def sensor_behavior_samples(evidence: dict[str, Any]) -> list[dict[str, Any]]:
    return [
        item
        for item in evidence.get("sensor_statistics", [])
        if item["count"] >= MIN_SENSOR_BEHAVIOR_SAMPLES
    ]


def hardware_observations(
    evidence: dict[str, Any], model: str | None, device: str | None
) -> list[tuple[str, float, str, dict[str, Any]]]:
    out = []
    target = (
        model == "SM-S916B" or device == "dm2q"
    )  # Explicit device profile, not all Qualcomm devices.
    cpus = evidence.get("native_cpus") or evidence.get("cpuinfo_cpus") or []
    # Conflicting duplicates/partial CPU reads never establish a full topology.
    ids = [item.get("cpu") for item in cpus]
    valid_cpus = all(
        isinstance(item.get("implementer"), int) and isinstance(item.get("part"), int)
        for item in cpus
    )
    if target and valid_cpus and cpus:
        unexpected = [
            item
            for item in cpus
            if item["implementer"] != 0x41
            or item["part"] not in {0xD46, 0xD47, 0xD4D, 0xD4E}
        ]
        if unexpected:
            out.append(
                (
                    "cpu_model_contradiction",
                    3.5,
                    "CPU identity contradicts the claimed SM8550 phone profile.",
                    {"unexpected": unexpected, "claimed_model": model},
                )
            )
        if len(cpus) == 8 and set(ids) == set(range(8)):
            parts = [(item["implementer"], item["part"]) for item in cpus]
            if len(set(parts)) == 1 or parts.count((0x41, 0xD4E)) != 1:
                out.append(
                    (
                        "cpu_topology_contradiction",
                        2.5,
                        "Eight CPU IDs contradict the expected heterogeneous SM8550 profile.",
                        {"cpus": cpus},
                    )
                )
    frequency = evidence.get("cntfrq_hz")
    if (
        target
        and isinstance(frequency, int)
        and frequency > 0
        and frequency != 19_200_000
    ):
        out.append(
            (
                "timer_profile_mismatch",
                2.0,
                "Architectural timer frequency differs from the measured SM-S916B profile.",
                {"cntfrq_hz": frequency, "expected_hz": 19_200_000},
            )
        )
    caps, caps2 = evidence.get("hwcap"), evidence.get("hwcap2")
    if (
        isinstance(caps, int)
        and isinstance(caps2, int)
        and not caps & (1 << 22)
        and caps2 & (1 << 1)
    ):
        out.append(
            (
                "cpu_capabilities_inconsistent",
                2.0,
                "SVE2 is advertised without SVE.",
                {"hwcap": hex(caps), "hwcap2": hex(caps2)},
            )
        )
    uniform, defaults = [], []
    centers = {
        1: ([0, 9.77, 0.81], 0.004),
        2: ([22, -5, -40], 0.03),
        4: ([0, 0, 0], 0.00015),
        6: ([1013.25], 0.002),
    }
    for item in sensor_behavior_samples(evidence):
        passing = sum(
            1
            for k, n in zip(item["kurtosis"], item["normalized_variance"])
            if 1.55 < k < 2.10 and 0.065 < n < 0.11
        )
        if passing * 2 > len(item["mean"]):
            uniform.append(item["type"])
        center, tolerance = centers[item["type"]]
        if all(
            abs(value - expected) <= tolerance
            for value, expected in zip(item["mean"], center)
        ):
            defaults.append(item["type"])
    if len(set(uniform)) >= 3:
        out.append(
            (
                "sensor_uniform_noise",
                2.5,
                "At least three sensor families have bounded near-uniform noise; supporting evidence only.",
                {"families": uniform},
            )
        )
    if len(set(defaults)) == 4:
        out.append(
            (
                "sensor_default_environment",
                2.0,
                "Four sensor means jointly match this emulator's default environment; supporting evidence only.",
                {"families": defaults},
            )
        )
    return out
