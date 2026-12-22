# EVBox log analyzer

Compare saved ESPHome logs, check an energy reading against a physical meter and review the sequence of authorization, start and stop messages. The analyzer runs offline with **Python 3.10 or later** and the standard library. The single [Python file](evbox_log_analyzer.py) also works outside this repository.

## Try it with synthetic data

From the repository root, enter the tool directory and run the comparison. Use `py -3` on Windows or `python3` on Linux and macOS if your interpreter uses that name.

```sh
cd tools/log_analyzer
python evbox_log_analyzer.py analyze fixtures/g2_session.log fixtures/g3_candidate.log fixtures/g4_candidate.log --out results/demo
```

Open `results/demo/summary.txt` and `results/demo/comparison.csv`. The three synthetic captures contain 87 frames and 18 meter samples. All three cover an increase of 0.100 kWh. The last capture contains six deliberately short acknowledgments and a possible restart after an accepted stop.

Choose a new output directory for each run. Input files are read only. Each file and charger address gets a separate timeline. File order defines the labels `capture-1`, `capture-2` and so on. If one session spans multiple log files, join them in chronological order before running the analyzer.

## Use your own logs

Save UTF-8 console logs with timestamps and complete RX/TX lines. The [test plan](TESTPLAN.md) covers cold boot, meter readings, RFID, automatic authorization, remote control and restart tests. See the [field reference](PROTOCOL.md) for offsets, state codes and interpretation limits.

```text
[10:01:02][D][evbox:650]: RX dst=80 src=01 cmd=22 data=08000000AS
[10:01:02.100][D][evbox:561]: TX payload: 01802201000000ASFFFF
[10:01:03][D][evbox:650]: RX dst=80 src=01 cmd=21 data=
```

```sh
python evbox_log_analyzer.py analyze "my session.log" --out results/local
python evbox_log_analyzer.py anonymize "my session.log" --out results/review
```

**Keep the original log and regular analysis private.** They can contain serial numbers, RFID values and absolute timestamps. The `anonymize` command, also available as `analyze --anonymize`, pseudonymizes the frames before generating reports. It writes one additional `capture-N.anonymized.log` per recognized capture.

- Each run uses fresh replacements for serial numbers and RFID values. The same identifier receives the same replacement within a run. Field lengths and `000000AS` are preserved.
- Original file names, unrelated text and calendar timestamps are omitted. The shareable log uses relative timing with a synthetic date. Unknown data is masked with `X`, including unresolved fields in commands `23` and `24`. Re-reading the copy can produce expected redaction warnings.
- Addresses, configuration, meter readings, relative timing and activity patterns remain visible. Review the specific excerpt before posting it. Keep personal captures and reports out of Git. The local `results/` directory is ignored.

## Interpret the results

| File | What to check |
| --- | --- |
| `summary.txt` | Per-device counts, meter range and reported issues |
| `comparison.csv` | Protocol length distribution, ACKs and configuration across devices |
| `events.csv` | Full RX/TX timeline, source lines, data and decoded fields |
| `meters.csv` | Cumulative kWh, changes, elapsed time and estimated average kW |
| `configurations.csv` | Command 33 values, raw fields and missing or invalid fields |
| `transitions.csv` | Changes in command 26 and 6A states, tracked independently |
| `sessions.csv` | Observed boundaries, samples and session energy estimates |
| `findings.csv` | Log gaps, unmapped data, conflicting indications and anomalies |
| `report.json` | Full structured analysis, provisional interpretations and reference YAML blob ID |

Import CSV as comma-separated UTF-8. Structured cells contain JSON. Import raw identifiers and codes as text to preserve leading zeros.

**All protocol interpretations are provisional.** The current [ESPHome example](../../esphome/evbox-g2-chargepoint.example.yaml) uses the length of command `26` data to identify a likely variant. The label `G3/G4-like` cannot distinguish G3 from G4. A truncated line can alter the result. An absent configuration field leaves that setting unknown.

- Sessions begin on RX `23` and close on RX `24` or an accepted RX `32`. Missing boundaries are possible. Energy estimates require at least two observed meter samples within the session and no counter decrease. Compare with the [physical meter](TESTPLAN.md#check-energy-locally) before relying on a scale or unit. These estimates are unsuitable for billing.
- The analyzer pairs command `26` responses by address and order, allowing up to five seconds when timestamps are present. Missing replies can indicate gaps in the capture.
- Charging indications within 120 seconds of an accepted stop without a visible new TX `31` are flagged for review. Adjust the window with `--restart-window 300`. Missing timestamps allow only a sequence check. Other authorization paths or missing logs may explain a restart.

## Input details

Bare payload lines and logs with ANSI colors, a UTF-8 BOM or CRLF line endings are supported. Time may be a clock reading (`HH:MM:SS` with optional fractions) or ISO date and time with an optional UTC offset. Time-only clocks jumping back more than 12 hours count as midnight. Other backward jumps, format changes and recognizable boot markers start a new segment. Missing timestamps leave interval power unknown.

Optional raw captures can use `RX hex:` or `TX hex:` followed by space- or colon-separated bytes. Split frames and multiple frames on one line are supported. The last chunk supplies the line number and timestamp.

```text
RX hex: 02 38 30 30 31 32 31 32 43 30 41 03 FF
```

Raw frames allow independent checksum and parity checks. Normal payload logs omit those bytes. Frames flagged as invalid are retained for diagnosis and excluded from interpretation. For accurate counts, use one representation per capture. The analyzer keeps all events in memory.

## Development

Run from `tools/log_analyzer/`. The tests use temporary directories and synthetic inputs. No charger or network access is required.

```sh
python -m unittest discover -s tests -v
```

`python generate_fixtures.py` regenerates the six synthetic logs in `fixtures/`. These files exercise hypotheses without claiming that the simulated behavior occurs on any particular hardware. Keep real captures outside this directory.

Exit status is `0` for a completed analysis, `1` for a file or processing error and `2` for invalid arguments or no recognized frames.
