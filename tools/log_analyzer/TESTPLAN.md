# Testing EVBox logs

Start with an existing capture. The analyzer reads saved traffic offline. A partial capture is useful if you describe what it covers.

- For the H3321-5001 in [issue #4](https://github.com/ricardoschluter/evbox-g2-esphome-controller/issues/4), start with boot and energy readings. Remote control can wait. RS485 traffic alone cannot confirm support for another backend.
- For the HomeLine H3160-50062 in [issue #3](https://github.com/ricardoschluter/evbox-g2-esphome-controller/issues/3), compare the Saia MID display with the log, then look for automatic authorization and stop/restart behavior.

## What to capture

Keep both RX and TX lines, timestamps and complete payloads. For new ESPHome logs, use logger level `DEBUG`, EVBox Debug Mode `Verbose` and Debug Interval `0`. If the original modem is active, use passive observation only. Do not add a second active controller to the bus.

| Scenario | What to look for |
| --- | --- |
| Cold boot with no vehicle | Record 60–120 seconds. Check registration, command `26` lengths and acknowledgements, and the full `33` response. A missing Remote Start field leaves the setting unknown. |
| Charging for several minutes | Match two physical meter readings to the first and last `26` samples in the interval. Record active phases and approximate current. Include an idle interval if available. |
| Plug in without a card | Look for RX `22` containing `000000AS`. Check for a preceding TX `31`, which can also use this identifier. Confirm charging independently. |
| RFID or remote start | Follow `22`, `31`, `6A`, `6B`, `23` and `26` where present. Compare any requested current change with measured current. |
| Stop and restart while plugged in | Follow TX/RX `32`, then record whether charging resumes before an explicit restart. Note other possible start sources and any interruptions or reboots. |
| Unplug | Keep `6A`, `26`, `24` and any final readings. A session's observed samples may miss the exact start or end meter value. |

## Check energy locally

From `tools/log_analyzer/`, use a single capture with one charger address. Replace the example kWh values with your aligned readings and choose a new output directory.

```sh
python evbox_log_analyzer.py analyze interval.log --meter-start-kwh 1234.567 --meter-end-kwh 1234.667 --out meter-check
```

Compare the meter increase with the logged increase in `summary.txt`. If they disagree, check timing, display precision, gaps and counter resets. Report the difference and the interval. Treat the field mappings as provisional. `G3/G4-like` describes a payload length shared by candidate variants. Confirm the generation separately from the hardware.

## Share a minimal report

Include the charger model, controller part number and PCB revision, firmware, meter model, ESP32/RS485 hardware and YAML revision where known. Note the modem status, who initiated each action, what you observed and any gaps. Record GPIO state separately if relevant. The log alone cannot verify an interlock or identify which external controller issued a request.

```sh
python evbox_log_analyzer.py anonymize interval.log --out for-review
```

Keep the original and the local meter report private. Review `for-review/capture-1.anonymized.log` before sharing. The file preserves `000000AS`, field lengths, meter values and relative timing. These may still reveal usage patterns. Share only the relevant excerpt or a summary of the differences. Omit serial numbers, RFID values and credentials.
