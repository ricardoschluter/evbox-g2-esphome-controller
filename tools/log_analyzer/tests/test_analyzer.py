"""Offline regression/integration tests; all inputs are synthetic.

Run from the package directory: python -m unittest discover -s tests -v
"""
import csv
import io
import json
import random
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import evbox_log_analyzer as a
from generate_fixtures import config, line, raw_hex, state


def parse(text):
    return a.parse_lines(text.splitlines())


def report(text):
    frames, issues, _ = parse(text)
    return a.analyze(frames, issues)


def fixture(name):
    return (ROOT / "fixtures" / name).read_text(encoding="utf-8")


class ParsingTests(unittest.TestCase):
    def test_exact_yaml_formats_and_nonhex_auto_identifier(self):
        frames, issues, _ = parse("\x1b[32m" + line("09:00:00", "RX dst=80 src=01 cmd=22 data=08000000AS") + "\x1b[0m\n" + line("09:00:01", "TX payload: 01802201000000ASFFFF"))
        self.assertEqual(len(frames), 2)
        self.assertEqual((frames[0].dst, frames[0].src, frames[0].command), ("80", "01", "22"))
        self.assertTrue(a.decode(frames[0])["autostart_identifier"])
        self.assertEqual(frames[1].data, "01000000ASFFFF")
        self.assertFalse(issues)

    def test_empty_data(self):
        frames, _, _ = parse("RX dst=80 src=01 cmd=21 data=\nTX payload: 018033")
        self.assertEqual([frame.data for frame in frames], ["", ""])

    def test_lowercase_headers_and_data(self):
        frames, _, _ = parse("RX dst=80 src=0a cmd=6a data=a7")
        self.assertEqual(a.decode(frames[0])["state_label"], "Ready")
        self.assertEqual(frames[0].src, "0A")

    def test_text_sensor_echo_is_ignored(self):
        frames, _, _ = parse("[12:00:00][D][text_sensor:001]: 'EVBox Debug': Sending state 'RX dst=80 src=01 cmd=21 data='\nRX dst=80 src=01 cmd=21 data=")
        self.assertEqual(len(frames), 1)

    def test_wrong_destination_not_decoded(self):
        frames, _, _ = parse(state().replace("dst=80", "dst=81"))
        self.assertEqual(a.decode(frames[0])["fields"], {})
        self.assertEqual(a.analyze(frames)["devices"], [])

    def test_invalid_integrity_never_interpreted(self):
        frames, issues, _ = parse("RX invalid checksum/parity | payload=800126" + "0" * 68)
        self.assertEqual(a.decode(frames[0])["fields"], {})
        self.assertFalse(a.analyze(frames, issues)["meters"])

    def test_raw_chunks_and_multiple_frames(self):
        frames, issues, _ = parse(fixture("raw_frames.log"))
        self.assertEqual([f.command for f in frames], ["26", "21", "6A", "26"])
        self.assertEqual([f.integrity for f in frames], ["verified", "verified", "verified", "invalid"])
        self.assertIn("truncated_raw_rx", [i["code"] for i in issues])

    def test_fixed_raw_checksum_vector(self):
        # ASCII '800121': additive checksum 0x2C; XOR parity 0x0A.
        frames, issues, _ = parse("RX hex: 02 38 30 30 31 32 31 32 43 30 41 03 FF")
        self.assertEqual(len(frames), 1)
        self.assertEqual(frames[0].integrity, "verified")
        self.assertFalse(issues)

    def test_raw_resynchronizes_after_truncated_frame(self):
        text = "RX hex: " + (b"\x02BAD" + raw_hex("800121")).hex(":")
        frames, issues, _ = parse(text)
        self.assertEqual([f.command for f in frames], ["21"])
        self.assertIn("truncated_raw_frame", [i["code"] for i in issues])

    def test_raw_control_digits_follow_yaml_literal_uppercase(self):
        frames, _, _ = parse("RX hex: 02 38 30 30 31 32 31 32 63 30 61 03 FF")
        self.assertEqual(frames[0].integrity, "invalid")

    def test_missing_time_stays_unknown(self):
        frames, _, _ = parse(state() + "\n" + state(meter_wh=1234667))
        result = a.analyze(frames)
        self.assertIsNone(result["meters"][1]["estimated_power_kw"])
        self.assertIsNone(frames[0].seconds)

    def test_midnight_and_clock_reset(self):
        frames, issues, _ = parse(line("23:59:59", state()) + "\n" + line("00:00:01", state()) + "\n" + line("00:00:00", state()))
        self.assertEqual(frames[1].seconds - frames[0].seconds, 2)
        self.assertEqual(frames[1].segment, 0)
        self.assertEqual(frames[2].segment, 1)
        self.assertIn("clock_reset_or_format_change", [i["code"] for i in issues])

    def test_iso_timezone_and_subseconds(self):
        frames, _, _ = parse(line("2026-12-22T10:00:00.125+01:00", state()) + "\n" + line("2026-12-22T09:00:01.625Z", state()))
        self.assertEqual(frames[1].seconds, 1.5)

    def test_boot_clears_meter_baseline(self):
        result = report(line("00:00:01", state(meter_wh=1000)) + "\n" + line("00:00:02", "Booting CP init sequence") + "\n" + line("00:00:03", state(meter_wh=10)))
        self.assertIsNone(result["meters"][1]["delta_kwh"])

    def test_only_protocol_prefixes_set_the_clock(self):
        readings = [
            line("10:00:00.1", state()),
            "diagnostic timestamp 2026-12-22T13:00:00Z",
            "RX dst=80 src=01 cmd=7F data=11:22:33",
            line("10:01:00.1", state(meter_wh=1234667)),
        ]
        result = report("\n".join(readings))
        self.assertIsNone(result["events"][1]["seconds"])
        self.assertEqual(result["meters"][1]["estimated_power_kw"], 6)

    def test_random_unrelated_lines_do_not_crash(self):
        rng = random.Random(37)
        lines = ["".join(rng.choice("ABCDEF0123456789 []:=+!\\") for _ in range(rng.randrange(200))) for _ in range(600)]
        frames, _, count = a.parse_lines(lines)
        self.assertEqual(count, 600)
        self.assertFalse(frames)


class InterpretationTests(unittest.TestCase):
    def test_generation_boundaries_are_character_counts(self):
        self.assertEqual([a.generation(n) for n in (0, 67, 68, 132, 263, 264, 528)],
                         ["Short/unknown", "Short/unknown", "G2-like", "G2-like", "G2-like", "G3/G4-like", "G3/G4-like"])

    def test_short_and_invalid_fields_are_not_zero(self):
        frames, _, _ = parse("RX dst=80 src=01 cmd=26 data=480100")
        decoded = a.decode(frames[0])
        self.assertEqual(decoded["fields"]["meter_kwh"]["status"], "missing")
        self.assertIsNone(decoded["fields"]["meter_kwh"]["value"])
        damaged = state().replace("0012D687", "NOTHEX00")
        frame = parse(damaged)[0][0]
        self.assertEqual(a.decode(frame)["fields"]["meter_kwh"]["status"], "invalid_hex")

    def test_g2_meter_temperature_and_flags(self):
        decoded = a.decode(parse(state())[0][0])
        self.assertEqual(a.value(decoded, "meter_kwh"), 1234.567)
        self.assertEqual(decoded["fields"]["meter_kwh"]["raw"], "0012D687")
        self.assertEqual(a.value(decoded, "temperature_c"), 25.0)
        self.assertEqual(a.value(decoded, "cable_max_current_a"), 32)
        self.assertIs(a.value(decoded, "charging_flag"), True)
        self.assertEqual(decoded["confidence"], "provisional_yaml_mapping")

    def test_extended_voltage_current_are_provisional_apparent_power(self):
        decoded = a.decode(parse(state(length=264))[0][0])
        self.assertEqual(a.value(decoded, "voltage_l1_v"), 230)
        self.assertEqual(a.value(decoded, "current_l1_a"), 10)
        self.assertEqual(decoded["apparent_power_kva_assuming_pf1"], 6.9)
        self.assertNotIn("power_kw", decoded)

    def test_all_configuration_profiles_and_missing_remote(self):
        for length, expected in ((60, "52-like"), (74, "125-like (74 chars)"), (78, "125-like (78 chars)"), (84, "140-like")):
            decoded = a.decode(parse(config(length, auto="01"))[0][0])
            self.assertEqual(decoded["config_profile"], expected)
            self.assertEqual(a.value(decoded, "meter_update_interval_s"), 30)
            self.assertEqual(a.value(decoded, "led_brightness_percent"), 80)
            self.assertEqual(a.value(decoded, "auto_start"), "Enabled")
            self.assertEqual(a.value(decoded, "remote_start"), None if length == 60 else "Enabled")
        self.assertEqual(a.decode(parse(config(86))[0][0])["config_profile"], "Unknown length")

    def test_out_of_range_electrical_not_used(self):
        text = state(length=264).replace("00E600E700E5", "000000000000")
        decoded = a.decode(parse(text)[0][0])
        self.assertIsNone(a.value(decoded, "voltage_l1_v"))
        self.assertNotIn("apparent_power_kva_assuming_pf1", decoded)

    def test_g2_authorized_substate_and_flag_conflict(self):
        decoded = a.decode(parse(state(code="02", flag="1A", locked="0B"))[0][0])
        self.assertEqual(decoded["state_label"], "G2 authorized / cable locked")
        self.assertIn("state_charging_flag_conflict", a.decode(parse(state(flag="00"))[0][0])["warnings"])

    def test_unknown_state_and_opaque_metering_payload(self):
        decoded = a.decode(parse(state(code="99"))[0][0])
        self.assertEqual(decoded["state_label"], "Unknown 99")
        decoded = a.decode(parse("RX dst=80 src=01 cmd=24 data=DEADBEEF")[0][0])
        self.assertEqual(decoded["fields"], {})
        self.assertIn("opaque", decoded["warnings"][0])

    def test_tx_current_limit_is_request_not_measured_current(self):
        decoded = a.decode(parse("TX payload: 01806B01003C006400640064")[0][0])
        self.assertEqual(a.value(decoded, "requested_limit_l1_a"), 10)
        self.assertNotIn("current_l1_a", decoded["fields"])


class AnalysisTests(unittest.TestCase):
    def test_synthetic_g2_session_energy_and_power(self):
        result = report(fixture("g2_session.log"))
        self.assertEqual(result["devices"][0]["generations"], {"G2-like": 6})
        self.assertEqual(result["sessions"][0]["observed_energy_kwh"], 0.1)
        self.assertEqual(result["sessions"][0]["end_reason"], "remote_stop_accepted_32")
        self.assertEqual(result["sessions"][1]["end_reason"], "partial_end_of_capture")
        self.assertEqual(result["meters"][2]["estimated_power_kw"], 6.0)
        self.assertEqual(result["meters"][3]["estimated_power_kw"], 0.0)
        self.assertNotIn("possible_restart_after_stop_without_visible_remote_start", [i["code"] for i in result["findings"]])

    def test_g3_and_g4_cannot_be_distinguished(self):
        for name in ("g3_candidate.log", "g4_candidate.log"):
            result = report(fixture(name))
            self.assertEqual(list(result["devices"][0]["generations"]), ["G3/G4-like"])

    def test_ack_and_possible_unrequested_restart(self):
        good = report(fixture("g3_candidate.log"))
        self.assertEqual(good["devices"][0]["ack_matches"], 6)
        result = report(fixture("g4_candidate.log"))
        self.assertEqual(result["devices"][0]["ack_mismatches"], 6)
        self.assertIn("possible_restart_after_stop_without_visible_remote_start", [i["code"] for i in result["findings"]])

    def test_acks_not_paired_across_long_gap(self):
        result = report(line("10:00:00", state()) + "\n" + line("10:00:09", "TX payload: 01802600000000"))
        self.assertEqual(result["devices"][0]["ack_matches"], 0)
        self.assertEqual(result["devices"][0]["unpaired_status_updates"], 1)

    def test_counter_decrease_invalidates_session_delta(self):
        text = "RX dst=80 src=01 cmd=23 data=\n" + state(meter_wh=1000) + "\n" + state(meter_wh=50) + "\nRX dst=80 src=01 cmd=24 data="
        result = report(text)
        self.assertIsNone(result["sessions"][0]["observed_energy_kwh"])
        self.assertTrue(result["sessions"][0]["meter_discontinuity"])

    def test_repeated_start_no_duplicate_session(self):
        result = report("RX dst=80 src=01 cmd=23 data=\nRX dst=80 src=01 cmd=23 data=\nRX dst=80 src=01 cmd=24 data=\nRX dst=80 src=01 cmd=24 data=")
        self.assertEqual(len(result["sessions"]), 1)
        self.assertIn("repeated_metering_start_no_new_session", [i["code"] for i in result["findings"]])

    def test_one_meter_sample_does_not_establish_session_delta(self):
        result = report("RX dst=80 src=01 cmd=23 data=\n" + state() + "\nRX dst=80 src=01 cmd=24 data=")
        self.assertEqual(result["sessions"][0]["meter_samples"], 1)
        self.assertIsNone(result["sessions"][0]["observed_energy_kwh"])

    def test_status_streams_tracked_separately_and_repeats_suppressed(self):
        result = report(state() + "\n" + state() + "\nRX dst=80 src=01 cmd=6A data=81")
        self.assertEqual([t["command"] for t in result["transitions"]], ["26", "6A"])

    def test_devices_and_captures_are_isolated(self):
        first = parse(line("10:00:00", state(meter_wh=1000)) + "\n" + line("10:00:01", state(meter_wh=3000, address="02")))[0]
        second = a.parse_lines([line("10:00:02", state(meter_wh=5000))], "capture-2")[0]
        result = a.analyze(first + second)
        self.assertEqual(len(result["devices"]), 3)
        self.assertTrue(all(m["delta_kwh"] is None for m in result["meters"]))

    def test_all_edge_case_fixtures_analyze(self):
        result = report(fixture("edge_cases.log"))
        codes = [i["code"] for i in result["findings"]]
        self.assertIn("meter_decreased_reset_wrap_or_wrong_mapping", codes)
        self.assertIn("odd_data_length", codes)
        self.assertIn("unparsed_protocol_line", codes)
        self.assertEqual(len(result["devices"]), 2)


class PrivacyTests(unittest.TestCase):
    def test_mask_unrecognized_control_layouts_and_short_identifiers(self):
        frames, _, _ = parse("\n".join([
            "TX payload: 01806BDEADBEEF1234567890",
            "TX payload: 018032A1B2C3D4",
            "RX dst=80 src=01 cmd=22 data=AB",
            "TX payload: 01806B01003C006400640064",
            "TX payload: 01803200000000",
            "TX payload: 01806AAA00",
        ]))
        sanitized = a.Anonymizer().frames(frames)
        for i in (0, 1):
            self.assertEqual(sanitized[i].data, "X" * len(frames[i].data))
        self.assertNotEqual(sanitized[2].data, "AB")
        self.assertEqual(len(sanitized[2].data), 2)
        self.assertEqual([f.data for f in sanitized[3:]], [f.data for f in frames[3:]])

    def test_mask_damaged_fields_individually(self):
        text = state(length=264).replace("00E600E700E5", "00E6ZZZZ00E5")
        original = parse(text)[0]
        sanitized = a.Anonymizer().frames(original)[0]
        self.assertEqual(sanitized.data[68:80], "00E6XXXX00E5")
        self.assertEqual(a.value(a.decode(sanitized), "current_l1_a"), 10)

    def test_tokens_are_consistent_length_preserving_and_keep_auto(self):
        original = parse(fixture("privacy.log"))[0]
        sanitized = a.Anonymizer().frames(original)
        for before, after in zip(original, sanitized):
            self.assertEqual(len(before.data), len(after.data))
        rfid = next(f for f in sanitized if f.command == "22" and f.direction == "RX").data[2:]
        tx_rfid = next(f for f in sanitized if f.command == "22" and f.direction == "TX").data[2:-4]
        self.assertEqual(rfid, tx_rfid)
        self.assertNotEqual(rfid, "A1B2C3D4")
        serials = [f.data[:7] for f in sanitized if f.command == "11"]
        self.assertEqual(serials[0], serials[1])
        self.assertIn("000000AS", a.sanitized_log(sanitized))

    def test_no_private_free_text_or_opaque_suffix_in_any_report(self):
        frames, issues, _ = parse(fixture("privacy.log"))
        sanitized = a.Anonymizer().frames(frames)
        result = a.analyze(sanitized, issues)
        exported = a.sanitized_log(sanitized) + json.dumps(result) + a.csv_text(result["events"])
        for secret in ("Home-Private", "DoNotShare", "owner@example.invalid", "192.0.2.45", "AA:BB:CC:DD:EE:FF",
                       "7654321", "SECRET_SERIAL_SUFFIX", "A1B2C3D4", "OPAQUE_PERSONAL_INFORMATION", "SECRET_EXTENSION", "PRIVATE_TX_SUFFIX", "2026-12-22"):
            self.assertNotIn(secret, exported)

    def test_anonymized_log_roundtrip_preserves_known_values(self):
        frames = parse(fixture("g3_candidate.log"))[0]
        sanitized = a.Anonymizer().frames(frames)
        reread = parse(a.sanitized_log(sanitized))[0]
        self.assertEqual(len(reread), len(frames))
        first, second = a.analyze(frames), a.analyze(reread)
        self.assertEqual([m["meter_kwh"] for m in first["meters"]], [m["meter_kwh"] for m in second["meters"]])
        self.assertEqual([m["estimated_power_kw"] for m in first["meters"]], [m["estimated_power_kw"] for m in second["meters"]])
        self.assertEqual([s["observed_energy_kwh"] for s in first["sessions"]], [s["observed_energy_kwh"] for s in second["sessions"]])

    def test_roundtrip_multiday_clock_uses_one_format(self):
        frames = parse(line("2026-12-20T23:59:00Z", state()) + "\n" + line("2026-12-22T01:00:00Z", state()))[0]
        reread = parse(a.sanitized_log(a.Anonymizer().frames(frames)))[0]
        self.assertEqual(reread[1].seconds, 90060)
        self.assertEqual(reread[1].segment, 0)

    def test_invalid_frames_remain_invalid_after_anonymizing(self):
        frames = parse("TX hex: " + raw_hex("01802600000000", corrupt=True).hex(" "))[0]
        reread = parse(a.sanitized_log(a.Anonymizer().frames(frames)))[0]
        self.assertEqual(reread[0].direction, "TX")
        self.assertEqual(reread[0].integrity, "reported_invalid")

    def test_csv_quotes_and_formula_protection(self):
        text = a.csv_text([{"raw": "=HYPERLINK(\"x\")", "value": -1, "unknown": "abc,def\nsecond"}])
        row = next(csv.DictReader(io.StringIO(text)))
        self.assertTrue(row["raw"].startswith("'="))
        self.assertEqual(row["value"], "-1")
        self.assertEqual(row["unknown"], "abc,def\nsecond")


class CLITests(unittest.TestCase):
    def run_cli(self, *args):
        return subprocess.run([sys.executable, str(ROOT / "evbox_log_analyzer.py"), *map(str, args)],
                              capture_output=True, text=True, encoding="utf-8")

    def test_cli_exports_json_csv_and_physical_meter_comparison(self):
        with tempfile.TemporaryDirectory() as temp:
            out = Path(temp) / "results"
            process = self.run_cli("analyze", ROOT / "fixtures/g2_session.log", "--out", out,
                                   "--meter-start-kwh", "1234.567", "--meter-end-kwh", "1234.667")
            self.assertEqual(process.returncode, 0, process.stderr)
            result = json.loads((out / "report.json").read_text())
            self.assertEqual(result["physical_meter_comparison"]["difference_kwh"], 0)
            self.assertEqual(len(list(out.glob("*.csv"))), 7)
            rows = list(csv.DictReader(io.StringIO((out / "configurations.csv").read_text())))
            self.assertEqual(rows[0]["remote_start_status"], "missing")

    def test_comparison_export_keeps_captures_independent(self):
        with tempfile.TemporaryDirectory() as temp:
            out = Path(temp) / "results"
            process = self.run_cli("analyze", ROOT / "fixtures/g2_session.log", ROOT / "fixtures/g3_candidate.log", "--out", out)
            self.assertEqual(process.returncode, 0, process.stderr)
            rows = list(csv.DictReader(io.StringIO((out / "comparison.csv").read_text())))
            self.assertEqual(len(rows), 2)
            self.assertEqual(json.loads(rows[0]["remote_start"]), ["missing"])
            self.assertEqual(json.loads(rows[1]["remote_start"]), ["Enabled"])
            self.assertEqual(json.loads(rows[1]["command26_data_lengths"]), {"264": 6})

    def test_cli_private_exports_all_files_without_original_filename(self):
        with tempfile.TemporaryDirectory() as temp:
            for action, extra in (("anonymize", []), ("analyze", ["--anonymize"])):
                out = Path(temp) / action
                process = self.run_cli(action, ROOT / "fixtures/privacy.log", "--out", out, *extra)
                self.assertEqual(process.returncode, 0, process.stderr)
                all_text = "".join(f.read_text() for f in out.iterdir()) + process.stdout + process.stderr
                for secret in ("privacy.log", "7654321", "A1B2C3D4", "DoNotShare", "SECRET_EXTENSION"):
                    self.assertNotIn(secret, all_text)
                self.assertTrue((out / "capture-1.anonymized.log").exists())

    def test_no_overwrite_and_input_unchanged(self):
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / "original.log"
            source.write_text(fixture("g2_session.log"))
            before = source.read_bytes()
            process = self.run_cli("analyze", source, "--out", temp)
            self.assertEqual(process.returncode, 1)
            self.assertEqual(source.read_bytes(), before)

    def test_empty_logs_and_invalid_arguments(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "empty.log"
            path.write_text("unrelated startup output")
            self.assertEqual(self.run_cli("analyze", path, "--out", Path(temp) / "out").returncode, 2)
            self.assertFalse((Path(temp) / "out").exists())
            self.assertEqual(self.run_cli("analyze", path, "--out", Path(temp) / "out", "--meter-start-kwh", "1").returncode, 2)
            self.assertEqual(self.run_cli("analyze", path, "--out", Path(temp) / "out", "--restart-window", "nan").returncode, 2)

    def test_bom_crlf_and_invalid_utf8(self):
        with tempfile.TemporaryDirectory() as temp:
            source = Path(temp) / "source.log"
            source.write_bytes(b"\xef\xbb\xbfRX dst=80 src=01 cmd=21 data=\r\n")
            process = self.run_cli("analyze", source, "--out", Path(temp) / "out")
            self.assertEqual(process.returncode, 0, process.stderr)
            source.write_bytes(b"\xff invalid utf8")
            process = self.run_cli("anonymize", source, "--out", Path(temp) / "out2")
            self.assertEqual(process.returncode, 1)
            self.assertNotIn("source.log", process.stderr)


if __name__ == "__main__":
    unittest.main()
