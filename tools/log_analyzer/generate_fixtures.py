#!/usr/bin/env python3
"""Regenerate synthetic fixtures only. No controller/network access.

These records exercise the current YAML's hypotheses, not captured hardware.
Run from any directory: python generate_fixtures.py
"""
from pathlib import Path

ROOT = Path(__file__).resolve().parent / "fixtures"


def state(length=68, code="48", meter_wh=1234567, flag="01", locked="01", address="01"):
    data = list("0" * length)
    for offset, raw in [(0, code + flag + locked), (12, "20"), (18, f"{meter_wh:08X}"),
                        (52, "00FA"), (68, "00E600E700E5"), (80, "03E803E803E8")]:
        if offset + len(raw) <= length:
            data[offset:offset + len(raw)] = raw
    return f"RX dst=80 src={address} cmd=26 data={''.join(data)}"


def config(length, auto="00", remote="01", meter_type="01"):
    data = list("0" * length)
    for offset, raw in [(20, "001E"), (30, meter_type), (36, "50"), (54, auto), (66, remote)]:
        if offset + len(raw) <= length:
            data[offset:offset + len(raw)] = raw
    return "RX dst=80 src=01 cmd=33 data=" + "".join(data)


def line(time, message):
    return f"[{time}][D][evbox:650]: {message}"


def capture(length, config_length, auto="00", bad_ack=False, restart=False):
    ack = "018026" + "0" * (8 if length < 264 or bad_ack else 16)
    messages = [
        ("10:00:00", "Booting CP init sequence"),
        ("10:00:01", "RX dst=80 src=01 cmd=11 data=765432100000000"),
        ("10:00:02", "TX payload: BC801176543210103"),
        ("10:00:03", "TX payload: 018033"),
        ("10:00:04", config(config_length, auto=auto, meter_type="00" if length == 68 else "01")),
        ("10:00:05", state(length, "02", flag="00", locked="00")),
        ("10:00:05.100", "TX payload: " + ack),
        ("10:00:15", "RX dst=80 src=01 cmd=22 data=08000000AS"),
        ("10:00:15.100", "TX payload: 01802201000000ASFFFF"),
        ("10:00:16", "RX dst=80 src=01 cmd=6A data=07"),
        ("10:00:16.100", "TX payload: 01806AAA00"),
        ("10:00:17", "TX payload: 01806B01003C00A000A000A0"),
        ("10:00:18", "RX dst=80 src=01 cmd=23 data=DEADBEEF12345678"),
        ("10:00:20", state(length)),
        ("10:00:20.100", "TX payload: " + ack),
        ("10:01:20", state(length, meter_wh=1234667)),
        ("10:01:20.100", "TX payload: " + ack),
        ("10:01:30", "TX payload: 01806B01003C006400640064"),
        ("10:02:20", state(length, meter_wh=1234667)),
        ("10:02:20.100", "TX payload: " + ack),
        ("10:02:21", "TX payload: 01803200000000"),
        ("10:02:21.100", "RX dst=80 src=01 cmd=32 data=01"),
        ("10:02:22", "RX dst=80 src=01 cmd=24 data=DEADBEEFABCDEFAB"),
        ("10:02:23", state(length, "4B", meter_wh=1234667, flag="00")),
        ("10:02:23.100", "TX payload: " + ack),
    ]
    if restart:
        messages += [("10:02:25", state(length, meter_wh=1234667)),
                     ("10:02:25.100", "TX payload: " + ack)]
    else:
        messages += [("10:02:30", "TX payload: 01803108000000AS00000000000000"),
                     ("10:02:30.100", "RX dst=80 src=01 cmd=31 data=01"),
                     ("10:02:31", "RX dst=80 src=01 cmd=23 data=1122334455667788"),
                     ("10:02:32", state(length, meter_wh=1234667)),
                     ("10:02:32.100", "TX payload: " + ack)]
    messages += [("10:03:00", "RX dst=80 src=01 cmd=6A data=80")]
    return "# SYNTHETIC ONLY: no captured charger data; generation labels are hypotheses.\n" + "\n".join(line(t, m) for t, m in messages) + "\n"


def raw_hex(payload, corrupt=False):
    # Independent reference encoder; additive checksum + XOR parity over ASCII.
    values = payload.encode("ascii")
    parity = 0
    for value in values:
        parity ^= value
    cs = (sum(values) + (1 if corrupt else 0)) % 256
    return b"\x02" + values + f"{cs:02X}{parity:02X}".encode() + b"\x03\xff"


def main():
    ROOT.mkdir(exist_ok=True)
    fixtures = {"g2_session.log": capture(68, 60),
                "g3_candidate.log": capture(264, 74, auto="01"),
                "g4_candidate.log": capture(280, 84, bad_ack=True, restart=True)}
    fixtures["edge_cases.log"] = "\n".join([
        "# SYNTHETIC: malformed, short, unknown, midnight, reset and two devices",
        line("23:59:59", state(meter_wh=1000)),
        line("00:00:01", state(meter_wh=1001)),
        line("00:00:02", state(meter_wh=10)),
        line("00:00:03", "RX dst=80 src=02 cmd=26 data=480100"),
        line("00:00:04", "RX dst=80 src=02 cmd=7F data=CONFIDENTIAL_UNKNOWN"),
        line("00:00:05", "RX dst=80 src=01 cmd=33 data=01"),
        line("00:00:06", "RX invalid checksum/parity | payload=800126CONFIDENTIAL_BROKEN"),
        line("00:00:07", state(code="99", meter_wh=11)),
        line("00:00:08", state(code="48", meter_wh=12, flag="00")),
        line("00:00:09", "RX dst=GG src=01 cmd=26 data=123"),
        line("00:00:10", state(length=69, meter_wh=13)),
        line("00:00:00", "Booting CP init sequence"),
        line("00:00:01", state(meter_wh=999)),
    ]) + "\n"
    payload = "800126" + state().split("data=", 1)[1]
    raw = raw_hex(payload)
    fixtures["raw_frames.log"] = "\n".join([
        "# SYNTHETIC: split chunks, concatenated frames, invalid parity/checksum, truncated frame",
        line("12:00:00", "RX hex: " + raw[:13].hex(" ")),
        line("12:00:01", "RX hex: " + raw[13:].hex(" ")),
        line("12:00:02", "RX hex: " + (raw_hex("800121") + raw_hex("80016A81")).hex(" ")),
        line("12:00:03", "RX hex: " + raw_hex(payload, corrupt=True).hex(" ")),
        line("12:00:04", "RX hex: 02 38 30"),
    ]) + "\n"
    fixtures["privacy.log"] = "\n".join([
        "# SYNTHETIC secrets; never real credentials",
        "[2026-12-22 14:00:00][I][wifi:001]: ssid=Home-Private password=DoNotShare email=owner@example.invalid 192.0.2.45 AA:BB:CC:DD:EE:FF",
        line("14:00:01", "RX dst=80 src=01 cmd=11 data=7654321SECRET_SERIAL_SUFFIX"),
        line("14:00:02", "TX payload: BC801176543210103"),
        line("14:00:03", "RX dst=80 src=01 cmd=22 data=08A1B2C3D4"),
        line("14:00:04", "TX payload: 01802201A1B2C3D4FFFF"),
        line("14:00:05", "RX dst=80 src=01 cmd=22 data=08000000AS"),
        line("14:00:06", "TX payload: 01803108000000AS00000000000000"),
        line("14:00:07", "RX dst=80 src=01 cmd=23 data=OPAQUE_PERSONAL_INFORMATION"),
        line("14:00:08", "RX dst=80 src=01 cmd=7F data=SECRET_EXTENSION"),
        line("14:00:09", "TX payload: 01807FPRIVATE_TX_SUFFIX"),
        "[14:00:10][D][text_sensor:010]: 'EVBox Debug': Sending state 'RX dst=80 src=01 cmd=22 data=08A1B2C3D4'",
        line("14:00:11", state()),
    ]) + "\n"
    for name, content in fixtures.items():
        (ROOT / name).write_text(content, encoding="utf-8")
    print(f"Wrote {len(fixtures)} synthetic log fixtures.")


if __name__ == "__main__":
    main()
