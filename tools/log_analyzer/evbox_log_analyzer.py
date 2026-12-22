#!/usr/bin/env python3
"""Offline EVBox ESPHome log analysis. Python 3.10+, standard library only.

Interpretations mirror YAML blob 29e6b1a1bf861a276a9731eac47c674860ccb560.
They describe the implementation, not a validated EVBox protocol specification.
"""
from __future__ import annotations

import argparse
import csv
import io
import json
import math
import re
import secrets
import sys
from collections import Counter, defaultdict, deque
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Iterable

VERSION = "1.0.1"
YAML_BLOB = "29e6b1a1bf861a276a9731eac47c674860ccb560"
CONFIDENCE = "provisional_yaml_mapping"
HEX = re.compile(r"[0-9A-Fa-f]+\Z")
ANSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
RX = re.compile(r"RX dst=([0-9a-f]{2}) src=([0-9a-f]{2}) cmd=([0-9a-f]{2}) data=([!-~]*)\s*$", re.I)
TX = re.compile(r"TX payload:\s*([!-~]+)\s*$", re.I)
BAD = re.compile(r"(RX|TX) invalid checksum/parity\s*\|\s*payload=([!-~]+)\s*$", re.I)
RAW = re.compile(r"\b(RX|TX) hex:\s*((?:[0-9a-f]{2}(?:[ :]|$))+)\s*$", re.I)
TIME = re.compile(r"(?<!\d)(?:(\d{4}-\d{2}-\d{2})[T ])?(\d{2}:\d{2}:\d{2}(?:[.,]\d{1,6})?)(Z|[+-]\d{2}:\d{2})?")
STATE26 = {"02": "Available", "17": "In use / plugged", "07": "Unknown / G2 state 07",
           "47": "Preparing", "4A": "Ready", "48": "Charging",
           "4B": "Finished - EV still plugged in", "0A": "Error"}
STATE6A = {"00": "Waiting for command 26", "01": "Charging / active",
           "07": "Authorized / ready", "80": "Unplugged", "81": "Charging",
           "A0": "Available", "A7": "Ready", "C1": "Finished", "E7": "Failed"}
COMMANDS = {"11": "registration", "18": "state request", "1B": "connection state",
            "1C": "LED enable", "1E": "restart registration", "21": "heartbeat",
            "22": "authorization", "23": "metering start", "24": "metering end",
            "26": "state/meter update", "31": "remote start", "32": "remote stop",
            "33": "configuration", "34": "configuration response (opaque)",
            "6A": "charging state / ACK", "6B": "start/current control"}


@dataclass
class Frame:
    capture: str
    line: int
    direction: str
    dst: str
    src: str
    command: str
    data: str
    timestamp: str = ""
    seconds: float | None = None
    segment: int = 0
    integrity: str = "not_available_in_payload_log"
    representation: str = "payload_log"


class Clock:
    """Keep missing times missing; separate resets from time-of-day midnight."""
    def __init__(self):
        self.previous = None
        self.origin = None
        self.kind = None
        self.day = 0
        self.segment = 0

    def reset(self):
        self.previous = self.origin = self.kind = None
        self.day = 0
        self.segment += 1

    def read(self, line):
        match = TIME.search(line)
        if not match:
            return "", None, False
        date, tod, zone = match.groups()
        try:
            # Python 3.10 accepts three or six fractional digits.
            hms, _, fraction = tod.replace(",", ".").partition(".")
            iso = f"{date or '2000-01-01'}T{hms}.{fraction.ljust(6, '0')}"
            dt = datetime.fromisoformat(iso + (zone or "").replace("Z", "+00:00"))
            kind = (bool(date), bool(zone))
            value = dt.timestamp() if date and zone else (dt.toordinal() * 86400 if date else 0) + dt.hour * 3600 + dt.minute * 60 + dt.second + dt.microsecond / 1e6
        except ValueError:
            return "", None, False
        changed = False
        if self.kind is not None and kind != self.kind:
            self.reset()
            changed = True
        value += self.day * 86400 if not date else 0
        if self.previous is not None and value < self.previous:
            if not date and self.previous - value > 43200:
                self.day += 1
                value += 86400
            else:
                self.reset()
                changed = True
                # Reset also clears accumulated midnight days.
                if not date:
                    value = dt.hour * 3600 + dt.minute * 60 + dt.second + dt.microsecond / 1e6
        if self.origin is None:
            self.origin = value
        self.kind, self.previous = kind, value
        return match.group(0), round(value - self.origin, 6), changed


def integrity_bytes(payload: str) -> str:
    """EVBox additive checksum and XOR parity; not cryptographic protection."""
    values = payload.encode("ascii")
    parity = 0
    for value in values:
        parity ^= value
    return f"{sum(values) & 255:02X}{parity:02X}"


def parse_lines(lines: Iterable[str], capture="capture-1"):
    frames, issues = [], []
    clock = Clock()
    buffers = {"RX": bytearray(), "TX": bytearray()}
    count = 0

    def issue(line, code):
        issues.append({"capture": capture, "line": line, "code": code})

    def append(payload, direction, number, stamp, seconds, integrity, representation):
        if len(payload) < 6 or not HEX.fullmatch(payload[:6]):
            issue(number, "malformed_header")
            return
        frames.append(Frame(capture, number, direction, payload[:2].upper(), payload[2:4].upper(),
                            payload[4:6].upper(), payload[6:], stamp, seconds, clock.segment,
                            integrity, representation))

    for count, raw_line in enumerate(lines, 1):
        line = ANSI.sub("", raw_line).rstrip("\r\n")
        if re.search(r"ESP-ROM:|\brst:0x|Booting CP init sequence|Booting - waiting for EVBox communication", line):
            clock.reset()
            for buffer in buffers.values():
                buffer.clear()
            issue(count, "boot_boundary")
        # Avoid parsing Home Assistant text_sensor echoes of EVBox Debug.
        if re.search(r"\[[VDIWEF]\]\[", line) and not re.search(r"\[(?:evbox|uart)(?::|\])", line):
            continue
        match = RX.search(line) or TX.search(line) or BAD.search(line) or RAW.search(line)
        if not match:
            if re.search(r"\b(?:RX dst=|TX payload:|RX hex:|TX hex:)", line, re.I):
                issue(count, "unparsed_protocol_line")
            continue
        # A timestamp inside a payload or unrelated log message is not a clock event.
        stamp, seconds, reset = clock.read(line[:match.start()])
        if reset:
            issue(count, "clock_reset_or_format_change")
            for buffer in buffers.values():
                buffer.clear()
        if match.re is RX:
            dst, src, cmd, data = match.groups()
            append(dst + src + cmd + data, "RX", count, stamp, seconds,
                   "not_available_in_payload_log", "payload_log")
            continue
        if match.re is TX:
            append(match[1], "TX", count, stamp, seconds, "not_available_in_payload_log", "payload_log")
            continue
        if match.re is BAD:
            append(match[2], match[1].upper(), count, stamp, seconds, "reported_invalid", "invalid_payload_log")
            issue(count, "reported_invalid_checksum_parity")
            continue
        if match.re is RAW:
            direction = match[1].upper()
            buffer = buffers[direction]
            buffer.extend(bytes.fromhex(match[2].replace(":", " ")))
            while buffer:
                try:
                    stx = buffer.index(2)
                except ValueError:
                    if any(value != 255 for value in buffer):
                        issue(count, "raw_noise")
                    buffer.clear()
                    break
                if stx:
                    if any(value != 255 for value in buffer[:stx]):
                        issue(count, "raw_noise")
                    del buffer[:stx]
                try:
                    etx = buffer.index(3, 1)
                except ValueError:
                    if len(buffer) > 65536:
                        issue(count, "oversize_raw_frame")
                        buffer.clear()
                    break
                nested = buffer.find(b"\x02", 1, etx)
                if nested >= 0:
                    issue(count, "truncated_raw_frame")
                    del buffer[:nested]
                    continue
                body = bytes(buffer[1:etx])
                del buffer[:etx + 1]
                if len(body) < 10:
                    issue(count, "short_raw_frame")
                    continue
                try:
                    payload, received = body[:-4].decode("ascii"), body[-4:].decode("ascii")
                    ok = received == integrity_bytes(payload)  # YAML compares uppercase ASCII literally.
                    if any(ord(c) < 33 or ord(c) > 126 for c in payload):
                        raise ValueError("non printable payload")
                except (UnicodeError, ValueError):
                    issue(count, "invalid_raw_ascii")
                    continue
                append(payload, direction, count, stamp, seconds,
                       "verified" if ok else "invalid", "raw_hex")
                if not ok:
                    issue(count, "invalid_checksum_parity")
            continue
    for direction, buffer in buffers.items():
        if buffer:
            issue(count, "truncated_raw_" + direction.lower())
    return frames, issues, count


def generation(length):
    return "G3/G4-like" if length >= 264 else "G2-like" if length >= 68 else "Short/unknown"


def decode(frame: Frame):
    """Decode only CP-bound RX. Keep original strings beside derived values."""
    d, cmd = frame.data.upper(), frame.command
    result = {"confidence": CONFIDENCE, "fields": {}, "warnings": []}
    fields, warnings = result["fields"], result["warnings"]
    if frame.integrity in ("invalid", "reported_invalid"):
        warnings.append("invalid_integrity_not_decoded")
        return result
    def numeric(name, offset, width, scale=1, unit="", bounds=None):
        raw = d[offset:offset + width]
        status = "missing" if len(raw) != width else "ok" if HEX.fullmatch(raw) else "invalid_hex"
        value = int(raw, 16) / scale if status == "ok" else None
        if value is not None and bounds and not bounds[0] <= value <= bounds[1]:
            status = "out_of_range"
        fields[name] = {"offset": offset, "width": width, "raw": raw, "value": value,
                        "unit": unit, "status": status, "confidence": CONFIDENCE}
        if status != "ok":
            warnings.append(name + ":" + status)
        return fields[name]

    def enum(name, offset, mapping):
        field = numeric(name, offset, 2)
        if field["status"] == "ok":
            field["value"] = mapping.get(field["raw"], "Unknown " + field["raw"])
        return field

    if frame.direction == "TX" and frame.src == "80" and cmd == "6B":
        # YAML sends 01 + 003C + three four-character current limits (tenths A).
        if len(d) == 18 and d.startswith("01003C"):
            for phase in range(3):
                numeric(f"requested_limit_l{phase+1}_a", 6 + 4 * phase, 4, 10, "A")
        else:
            warnings.append("unknown_6b_layout")
        return result
    if frame.direction != "RX" or frame.dst != "80":
        return result

    if cmd == "26":
        result.update(generation=generation(len(d)), data_chars=len(d),
                      expected_ack_data_chars=16 if len(d) >= 264 else 8)
        state = d[:2] if len(d) >= 2 else "??"
        result["state_code"] = state
        result["state_label"] = STATE26.get(state, "Unknown " + state)
        if state == "02" and (d[2:4] == "1A" or d[4:6] == "0B"):
            result["state_label"] = "G2 authorized / cable locked"
        numeric("state", 0, 2)
        enum("charging_flag", 2, {"00": False, "01": True})
        enum("locked_flag", 4, {"00": False, "01": True})
        numeric("cable_max_current_a", 12, 2, unit="A")
        numeric("meter_kwh", 18, 8, 1000, "kWh")
        numeric("temperature_c", 52, 4, 10, "C", (-39.999, 124.999))
        if len(d) > 68:
            for phase in range(3):
                numeric(f"voltage_l{phase+1}_v", 68 + 4 * phase, 4, unit="V", bounds=(100.001, 299.999))
                numeric(f"current_l{phase+1}_a", 80 + 4 * phase, 4, 100, "A", (0, 99.999))
            electrical = [fields[f"{kind}_l{phase}_" + unit] for phase in range(1, 4)
                          for kind, unit in (("voltage", "v"), ("current", "a"))]
            if all(field["status"] == "ok" for field in electrical):
                # Sum(U*I) assumes power factor 1; this is apparent power, not metered kW.
                result["apparent_power_kva_assuming_pf1"] = round(sum(fields[f"voltage_l{p}_v"]["value"] * fields[f"current_l{p}_a"]["value"] for p in range(1, 4)) / 1000, 6)
        if len(d) % 2:
            warnings.append("odd_data_length")
        if not HEX.fullmatch(d):
            warnings.append("non_hex_or_redacted_data")
        flag = fields["charging_flag"]["value"]
        if (state == "48" and flag is False) or (state in ("4B", "0A") and flag is True):
            warnings.append("state_charging_flag_conflict")
    elif cmd == "33":
        result.update(data_chars=len(d), config_profile={60: "52-like", 74: "125-like (74 chars)",
                      78: "125-like (78 chars)", 84: "140-like"}.get(len(d), "Unknown length"))
        numeric("meter_update_interval_s", 20, 4, unit="s")
        enum("meter_type", 30, {"00": "Pulse", "01": "Serial"})
        numeric("led_brightness_percent", 36, 2, unit="%", bounds=(0, 100))
        enum("auto_start", 54, {"00": "Disabled", "01": "Enabled"})
        enum("remote_start", 66, {"00": "Disabled", "01": "Enabled"})
    elif cmd == "6A":
        result.update(state_code=d[:2], state_label=STATE6A.get(d[:2], "Unknown " + d[:2]))
    elif cmd == "22":
        identifier = frame.data[2:] if len(frame.data) > 2 else frame.data
        result.update(identifier=identifier, autostart_identifier="000000AS" in identifier.upper())
    elif cmd == "11":
        result["serial"] = frame.data[:7] if len(frame.data) >= 14 else None
        if len(frame.data) < 14:
            warnings.append("short_registration")
    elif cmd in ("31", "32"):
        result["response"] = {"01": "accepted", "23": "failed"}.get(d, "unknown")
    elif cmd in ("23", "24"):
        result["metering_event"] = "start" if cmd == "23" else "end"
        warnings.append("23_24_payload_opaque_no_final_meter_interpretation")
    return result


def value(decoded, name):
    field = decoded.get("fields", {}).get(name, {})
    return field.get("value") if field.get("status") == "ok" else None


def analyze(frames, parser_issues=(), restart_window=120):
    report = {"tool_version": VERSION, "yaml_blob_sha": YAML_BLOB, "interpretation": CONFIDENCE,
              "hardware_validated": False,
              "limitations": ["G3 and G4 cannot be distinguished by the command26 length heuristic",
                              "Configuration profile names do not identify hardware or prove firmware versions",
                              "No GPIO/interlock verification from current protocol-only logs",
                              "Observed session samples are not exact boundary readings or validated MID/CDR records"],
              "events": [], "meters": [], "configurations": [], "transitions": [], "sessions": [],
              "findings": list(parser_issues), "devices": []}
    devices = {}
    last_meter, last_state, active, stopped = {}, {}, {}, {}
    pending = defaultdict(deque)
    seen_segments = {}

    def finding(f, code, **extra):
        report["findings"].append({"capture": f.capture, "line": f.line,
                                   "device": f.src if f.direction == "RX" else f.dst,
                                   "segment": f.segment, "code": code, **extra})

    def close(key, f, reason):
        session = active.pop(key, None)
        if session is not None:
            session.update(end_line=f.line, end_seconds=f.seconds, end_reason=reason)
            session["observed_energy_kwh"] = (round(session["last_meter_kwh"] - session["first_meter_kwh"], 6)
                if session["meter_samples"] >= 2 and session["first_meter_kwh"] is not None and session["last_meter_kwh"] is not None and not session["meter_discontinuity"] else None)
            session["duration_s"] = (round(f.seconds - session["start_seconds"], 6)
                if f.segment == session["segment"] and f.seconds is not None and session["start_seconds"] is not None else None)
            report["sessions"].append(session)

    for f in frames:
        dec = decode(f)
        event = {**asdict(f), "command_name": COMMANDS.get(f.command, "unknown"), "decoded": dec}
        report["events"].append(event)
        if f.integrity in ("invalid", "reported_invalid"):
            continue
        address = f.src if f.direction == "RX" else f.dst
        if (f.direction == "RX" and f.dst != "80") or (f.direction == "TX" and f.src != "80") or address in ("80", "BC", "FF"):
            continue
        key = (f.capture, address)
        info = devices.setdefault(key, {"capture": f.capture, "device": address, "generations": Counter(),
                    "command26_data_lengths": Counter(),
                    "commands": Counter(), "ack_matches": 0, "ack_mismatches": 0,
                    "unpaired_status_updates": 0, "autostart_requests": 0})
        info["commands"][f.direction + ":" + f.command] += 1
        if key in seen_segments and seen_segments[key] != f.segment:
            close(key, f, "partial_capture_boundary")
            last_meter.pop(key, None)
            for state_key in list(last_state):
                if state_key[:2] == key:
                    del last_state[state_key]
            stopped.pop(key, None)
            info["unpaired_status_updates"] += len(pending.pop(key, []))
        seen_segments[key] = f.segment
        for warning in dec["warnings"]:
            finding(f, warning)
        if f.direction == "TX":
            if f.command == "31":
                stopped.pop(key, None)  # Explicit request visible; outcome still needs RX/state evidence.
            if f.command == "26":
                queue = pending[key]
                while queue and f.seconds is not None and queue[0].seconds is not None and f.seconds - queue[0].seconds > 5:
                    queue.popleft()
                    info["unpaired_status_updates"] += 1
                if queue:
                    status = queue.popleft()
                    expected = 16 if len(status.data) >= 264 else 8
                    if len(f.data) == expected and set(f.data) <= {"0"}:
                        info["ack_matches"] += 1
                    else:
                        info["ack_mismatches"] += 1
                        finding(f, "ack26_differs_from_yaml", status_line=status.line, expected_data_chars=expected)
                else:
                    finding(f, "ack26_without_observed_status")
            continue
        if f.command == "26":
            info["generations"][dec["generation"]] += 1
            info["command26_data_lengths"][str(len(f.data))] += 1
            if len(info["generations"]) > 1:
                finding(f, "mixed_command26_lengths_check_capture_and_firmware")
            pending[key].append(f)
            meter = value(dec, "meter_kwh")
            if meter is not None:
                sample = {"capture": f.capture, "device": address, "segment": f.segment,
                          "line": f.line, "timestamp": f.timestamp, "seconds": f.seconds,
                          "meter_raw": dec["fields"]["meter_kwh"]["raw"], "meter_kwh": meter,
                          "delta_kwh": None, "interval_s": None, "estimated_power_kw": None,
                          "confidence": CONFIDENCE}
                previous = last_meter.get(key)
                if previous:
                    delta = round(meter - previous["meter_kwh"], 6)
                    sample["delta_kwh"] = delta
                    if delta < 0:
                        finding(f, "meter_decreased_reset_wrap_or_wrong_mapping")
                        if key in active:
                            active[key]["meter_discontinuity"] = True
                    if f.seconds is not None and previous["seconds"] is not None:
                        interval = round(f.seconds - previous["seconds"], 6)
                        sample["interval_s"] = interval
                        if interval > 0 and delta >= 0:
                            power = delta * 3600 / interval
                            if power <= 30:
                                sample["estimated_power_kw"] = round(power, 6)
                            else:
                                finding(f, "meter_power_above_yaml_30kw_limit", candidate_power_kw=round(power, 3))
                        elif interval <= 0:
                            finding(f, "non_positive_meter_interval")
                last_meter[key] = sample
                report["meters"].append(sample)
                if key in active:
                    session = active[key]
                    session["meter_samples"] += 1
                    if session["first_meter_kwh"] is None:
                        session["first_meter_kwh"] = meter
                        session["first_meter_line"] = f.line
                    session["last_meter_kwh"] = meter
                    session["last_meter_line"] = f.line
        if f.command == "33":
            report["configurations"].append({"capture": f.capture, "device": address,
                "line": f.line, "segment": f.segment, "profile": dec["config_profile"],
                "data_chars": len(f.data), "data": f.data, "fields": dec["fields"], "confidence": CONFIDENCE})
        if f.command in ("26", "6A"):
            state_key = key + (f.command,)
            state = (dec.get("state_code"), dec.get("state_label"), value(dec, "charging_flag"), value(dec, "locked_flag"))
            previous = last_state.get(state_key)
            if state != previous:
                report["transitions"].append({"capture": f.capture, "device": address, "line": f.line,
                    "segment": f.segment, "timestamp": f.timestamp, "seconds": f.seconds,
                    "command": f.command, "from_state": previous[0] if previous else None,
                    "to_state": state[0], "label": state[1], "charging_flag": state[2],
                    "locked_flag": state[3], "confidence": CONFIDENCE})
            last_state[state_key] = state
        if f.command == "22" and dec.get("autostart_identifier"):
            info["autostart_requests"] += 1
        if f.command == "23":
            if key in active:
                finding(f, "repeated_metering_start_no_new_session")
            else:
                active[key] = {"capture": f.capture, "device": address, "segment": f.segment,
                    "start_line": f.line, "start_seconds": f.seconds, "first_meter_kwh": None,
                    "last_meter_kwh": None, "meter_samples": 0, "meter_discontinuity": False,
                    "confidence": "provisional_observed_samples_not_exact_session_bounds"}
        elif f.command == "24":
            if key not in active:
                finding(f, "metering_end_without_open_session")
            close(key, f, "metering_end_24")
        elif f.command == "32" and f.data == "01":
            close(key, f, "remote_stop_accepted_32")
            stopped[key] = f
        charging = (f.command == "23" or (f.command == "26" and (value(dec, "charging_flag") is True or dec.get("state_code") == "48")) or (f.command == "6A" and dec.get("state_code") in ("01", "81")))
        if charging and key in stopped:
            stop = stopped[key]
            elapsed = f.seconds - stop.seconds if f.seconds is not None and stop.seconds is not None else None
            if elapsed is None or 0 <= elapsed <= restart_window:
                finding(f, "possible_restart_after_stop_without_visible_remote_start", stop_line=stop.line,
                        elapsed_s=elapsed, confidence="candidate_incomplete_logs_or_other_start_paths_possible")
            stopped.pop(key, None)
    for key in list(active):
        # End-of-file is not a real session termination.
        last = next(f for f in reversed(frames) if (f.capture, f.src if f.direction == "RX" else f.dst) == key)
        close(key, last, "partial_end_of_capture")
    for key, info in devices.items():
        info["unpaired_status_updates"] += len(pending[key])
        info["generations"] = dict(info["generations"])
        info["command26_data_lengths"] = dict(info["command26_data_lengths"])
        info["commands"] = dict(info["commands"])
        samples = [m for m in report["meters"] if (m["capture"], m["device"]) == key]
        info["meter_samples"] = len(samples)
        info["first_meter_kwh"] = samples[0]["meter_kwh"] if samples else None
        info["last_meter_kwh"] = samples[-1]["meter_kwh"] if samples else None
        info["coverage"] = {"registration": info["commands"].get("RX:11", 0) > 0,
                            "configuration": info["commands"].get("RX:33", 0) > 0,
                            "metering_start": info["commands"].get("RX:23", 0) > 0,
                            "metering_end": info["commands"].get("RX:24", 0) > 0,
                            "remote_start": info["commands"].get("TX:31", 0) > 0,
                            "remote_stop": info["commands"].get("TX:32", 0) > 0}
        report["devices"].append(info)
    report["counts"] = {"frames": len(frames), "devices": len(devices),
                        "meter_samples": len(report["meters"]), "findings": len(report["findings"])}
    return report


class Anonymizer:
    """Keep known protocol fields and discard free text.

    Tokens are random, consistent within this run, length preserving, and not saved
    as a reverse mapping. This is pseudonymization, not a proof of anonymity.
    """
    def __init__(self):
        self.tokens = {}
        self.used = defaultdict(set)

    def token(self, text):
        if not text:
            return text
        key = text.upper()
        if key == "000000AS":
            return key
        if key in self.tokens:
            return self.tokens[key]
        alphabet = "0123456789ABCDEF" if HEX.fullmatch(key) else "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
        if len(self.used[(len(key), alphabet)]) >= len(alphabet) ** len(key) - 1:
            raise ValueError("pseudonym space exhausted")
        while True:
            result = "".join(secrets.choice(alphabet) for _ in key)
            if result != key and result not in self.used[(len(key), alphabet)] and "000000AS" not in result:
                break
        self.tokens[key] = result
        self.used[(len(key), alphabet)].add(result)
        return result

    def identifier(self, text):
        return "000000AS".join(self.token(part) for part in text.upper().split("000000AS"))

    def data(self, f):
        data, cmd = f.data.upper(), f.command
        if f.integrity in ("invalid", "reported_invalid"):
            return "X" * len(data)
        out = list("X" * len(data))

        def keep(start, length):
            end = min(start + length, len(data))
            chunk = data[start:end]
            if len(chunk) == length and HEX.fullmatch(chunk):
                out[start:end] = chunk

        if cmd == "11":
            suffix = "X" * max(0, len(data) - 7)
            if f.direction == "TX" and len(data) == 11 and data[7:] == "0103":
                suffix = data[7:]
            return self.token(data[:7]) + suffix
        if cmd == "22":
            if len(data) <= 2:
                return self.identifier(data)
            keep(0, 2)
            prefix, rest = "".join(out[:2]), data[2:]
            tail = "FFFF" if f.direction == "TX" and rest.endswith("FFFF") else ""
            return prefix + self.identifier(rest[:-4] if tail else rest) + tail
        if cmd == "31" and f.direction == "TX":
            # Only the automatic identifier is known; mask all other data.
            if data.startswith("08000000AS"):
                return data[:10] + "X" * (len(data) - 10)
            return "X" * len(data)
        if cmd in ("26", "33") and f.direction == "RX" and f.dst == "80":
            if cmd == "26":
                ranges = [(0, 2), (2, 2), (4, 2), (12, 2), (18, 8), (52, 4)]
                ranges.extend((offset, 4) for offset in range(68, 92, 4))
            else:
                ranges = [(20, 4), (30, 2), (36, 2), (54, 2), (66, 2)]
            for start, width in ranges:
                keep(start, width)
            return "".join(out)
        if cmd in ("23", "24", "34"):
            return "X" * len(data)  # Unmapped metering payloads may contain IDs.
        if cmd == "6A" and f.direction == "RX":
            keep(0, 2)
        elif cmd in ("31", "32") and f.direction == "RX" and len(data) == 2:
            keep(0, 2)
        elif f.direction == "TX" and f.src == "80":
            controls = {"18": "02", "1C": "01", "32": "00000000", "6A": "AA00"}
            if data == controls.get(cmd):
                return data
            if cmd == "26" and data and set(data) == {"0"}:
                return data
            if cmd == "6B" and re.fullmatch(r"01003C[0-9A-F]{12}", data):
                return data
        return "".join(out)

    def frames(self, frames):
        return [Frame(f.capture, f.line, f.direction, f.dst, f.src, f.command, self.data(f),
                      "", f.seconds, f.segment, f.integrity, "anonymized_payload_log") for f in frames]


def sanitized_log(frames):
    lines, previous = ["# Sanitized EVBox protocol-only log; unknown data masked X; times relative per segment."], None
    for frame in frames:
        key = (frame.capture, frame.segment)
        if previous is not None and key != previous:
            lines.append("Booting CP init sequence")
        previous = key
        # No invented timestamp for untimed frames. Numeric relative clock in HH:MM:SS.
        prefix = ""
        if frame.seconds is not None:
            seconds = frame.seconds
            stamp = (datetime(2000, 1, 1) + timedelta(seconds=seconds)).isoformat(timespec="microseconds")
            prefix = "[" + stamp + "]"
        prefix += "[D][evbox:000]: "
        payload = frame.dst + frame.src + frame.command + frame.data
        if frame.integrity in ("invalid", "reported_invalid"):
            lines.append(prefix + frame.direction + " invalid checksum/parity | payload=" + payload)
        elif frame.direction == "TX":
            lines.append(prefix + "TX payload: " + payload)
        else:
            lines.append(prefix + f"RX dst={frame.dst} src={frame.src} cmd={frame.command} data={frame.data}")
    return "\n".join(lines) + "\n"


def flatten_config(config):
    result = {k: v for k, v in config.items() if k != "fields"}
    for name, field in config["fields"].items():
        for attribute in ("value", "raw", "status"):
            result[name + "_" + attribute] = field[attribute]
    return result


def comparison_rows(report):
    """One row per independent capture/address, with all configuration observations."""
    rows = []
    for device in report["devices"]:
        row = dict(device)
        configs = [c for c in report["configurations"] if (c["capture"], c["device"]) == (device["capture"], device["device"])]
        row["config_profiles"] = list(dict.fromkeys(c["profile"] for c in configs))
        for field in ("meter_update_interval_s", "meter_type", "led_brightness_percent", "auto_start", "remote_start"):
            observed = []
            for config in configs:
                item = config["fields"][field]
                v = item["value"] if item["status"] == "ok" else item["status"]
                if v not in observed:
                    observed.append(v)
            row[field] = observed
        row["confidence"] = CONFIDENCE
        rows.append(row)
    return rows


def csv_text(rows):
    output = io.StringIO(newline="")
    fields = list(dict.fromkeys(key for row in rows for key in row)) or ["no_records"]
    writer = csv.DictWriter(output, fieldnames=fields, lineterminator="\n")
    writer.writeheader()
    for row in rows:
        safe = {}
        for key, value_ in row.items():
            if isinstance(value_, (dict, list)):
                value_ = json.dumps(value_, ensure_ascii=False, sort_keys=True)
            # Prevent spreadsheet formula evaluation in opaque/raw text cells.
            if isinstance(value_, str) and value_.lstrip().startswith(("=", "+", "-", "@")):
                value_ = "'" + value_
            safe[key] = value_
        writer.writerow(safe)
    return output.getvalue()


def summary(report):
    counts = report["counts"]
    lines = [f"EVBox log analyzer {VERSION}", f"PROVISIONAL mapping (YAML blob {YAML_BLOB})",
             "G3/G4-like describes a payload length shared by candidate variants.",
             f"{counts['frames']} frames, {counts['meter_samples']} meter samples, {counts['findings']} findings"]
    for device in report["devices"]:
        meter = "No meter samples"
        if device["meter_samples"]:
            meter = (f"Meter {device['first_meter_kwh']} -> {device['last_meter_kwh']} kWh "
                     f"({device['meter_samples']} samples)")
        variants = ", ".join(f"{n} {label}" for label, n in device["generations"].items())
        coverage = ", ".join(k for k, v in device["coverage"].items() if v)
        lines += [f"\n{device['capture']} / address {device['device']}",
                  "  Command 26 / " + (variants or "unseen"),
                  f"  {meter}",
                  f"  Requests with the auto-start ID / {device['autostart_requests']}",
                  f"  ACK26 / {device['ack_matches']} as expected, {device['ack_mismatches']} different, "
                  f"{device['unpaired_status_updates']} unpaired (possible log gaps)",
                  "  Observed steps / " + (coverage or "none")]
    findings = Counter(f["code"] for f in report["findings"])
    if findings:
        lines += ["\nFindings"] + [f"  {code}: {count}" for code, count in sorted(findings.items())]
    if "physical_meter_comparison" in report:
        lines += ["\nPhysical meter comparison (requires time-aligned readings)",
                  json.dumps(report["physical_meter_comparison"], indent=2)]
    lines += ["\nSession estimates use only observed command 26 samples and may miss the exact boundaries.",
              "Meter readings require independent validation before any billing use."]
    return "\n".join(lines) + "\n"


def write_new(path: Path, text: str):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x", encoding="utf-8", newline="") as handle:
        handle.write(text)


def build_parser():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", action="version", version=VERSION)
    commands = parser.add_subparsers(dest="action", required=True)
    for action in ("analyze", "anonymize"):
        cmd = commands.add_parser(action)
        cmd.add_argument("logs", nargs="+", type=Path, help="UTF-8 ESPHome text logs; one independent capture per file")
        cmd.add_argument("--out", required=True, type=Path, help="New output directory; existing files are never overwritten")
        if action == "analyze":
            cmd.add_argument("--anonymize", action="store_true", help="Pseudonymize before analysis/export; omit all free text and original filenames")
            cmd.add_argument("--restart-window", type=float, default=120, help="Candidate restart window after accepted stop (seconds)")
            cmd.add_argument("--meter-start-kwh", type=float)
            cmd.add_argument("--meter-end-kwh", type=float)
    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.action == "analyze":
        if args.restart_window < 0 or not math.isfinite(args.restart_window):
            parser.error("--restart-window must be finite and nonnegative")
        refs = (args.meter_start_kwh, args.meter_end_kwh)
        if any(v is not None for v in refs) and (len(args.logs) != 1 or any(v is None or not math.isfinite(v) for v in refs)):
            parser.error("physical meter comparison requires one log and two finite meter readings")
        if refs[0] is not None and (refs[0] < 0 or refs[1] < refs[0]):
            parser.error("physical end reading must be >= nonnegative start reading")
    try:
        if args.out.exists():
            raise ValueError("Output directory already exists; choose a fresh --out directory")
        frames, issues, inputs = [], [], []
        for index, path in enumerate(args.logs, 1):
            with path.open(encoding="utf-8-sig", errors="strict") as handle:
                parsed, warnings, count = parse_lines(handle, f"capture-{index}")
            frames.extend(parsed)
            issues.extend(warnings)
            inputs.append({"capture": f"capture-{index}", "file": path.name, "lines": count})
        private = args.action == "anonymize" or args.anonymize
        if private:
            frames = Anonymizer().frames(frames)
            inputs = [{k: v for k, v in item.items() if k != "file"} for item in inputs]
        if not frames:
            print("No EVBox RX/TX frames recognized. No output written.", file=sys.stderr)
            return 2
        report = analyze(frames, issues, getattr(args, "restart_window", 120))
        report["inputs"] = inputs
        report["pseudonymized"] = private
        if args.action == "analyze" and args.meter_start_kwh is not None:
            if len(report["devices"]) != 1:
                raise ValueError("physical meter comparison requires exactly one observed device")
            samples = report["meters"]
            segments = {sample["segment"] for sample in samples}
            valid = len(samples) >= 2 and len(segments) == 1 and all(m["delta_kwh"] is None or m["delta_kwh"] >= 0 for m in samples)
            observed = round(samples[-1]["meter_kwh"] - samples[0]["meter_kwh"], 6) if valid else None
            physical = round(args.meter_end_kwh - args.meter_start_kwh, 6)
            report["physical_meter_comparison"] = {"physical_delta_kwh": physical,
                "physical_start_kwh": args.meter_start_kwh, "physical_end_kwh": args.meter_end_kwh,
                "observed_first_kwh": samples[0]["meter_kwh"] if samples else None,
                "observed_last_kwh": samples[-1]["meter_kwh"] if samples else None,
                "observed_delta_kwh": observed, "difference_kwh": round(observed - physical, 6) if observed is not None else None,
                "confidence": "requires_user_aligned_reading_times_and_validated_scaling"}
        # Build everything before writing, then create an exclusively new directory.
        exports = {"report.json": json.dumps(report, indent=2, ensure_ascii=False, allow_nan=False) + "\n",
                   "summary.txt": summary(report)}
        for kind in ("events", "meters", "transitions", "sessions", "findings"):
            exports[kind + ".csv"] = csv_text(report[kind])
        exports["configurations.csv"] = csv_text([flatten_config(row) for row in report["configurations"]])
        exports["comparison.csv"] = csv_text(comparison_rows(report))
        if private:
            for capture in dict.fromkeys(f.capture for f in frames):
                exports[capture + ".anonymized.log"] = sanitized_log([f for f in frames if f.capture == capture])
        args.out.mkdir(parents=True, exist_ok=False)
        for name, content in exports.items():
            write_new(args.out / name, content)
        print(summary(report), end="")
        print("Results written to the selected output directory.")
        return 0
    except (OSError, UnicodeError, ValueError) as error:
        # In private mode do not echo user input paths/identifiers in exception text.
        if args.action == "anonymize" or getattr(args, "anonymize", False):
            print(f"Error ({type(error).__name__}). Check UTF-8 input and use a new output directory.", file=sys.stderr)
        else:
            print(f"Error: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
