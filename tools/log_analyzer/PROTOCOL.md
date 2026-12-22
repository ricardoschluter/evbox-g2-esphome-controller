# EVBox log field reference

The analyzer follows the [ESPHome example](../../esphome/evbox-g2-chargepoint.example.yaml).
It marks decoded values as `provisional_yaml_mapping`. Check the interpretation
against the controller and physical meter used for each [test capture](TESTPLAN.md).

## Reading the log

The ASCII payload starts with two characters each for destination, source and
command. All offsets and widths below count **characters in the remaining
`data` string, starting at zero**. Numeric fields use unsigned hexadecimal.
RX messages to `80` carry the reported state. TX messages from `80` show what
ESPHome requested or acknowledged.

Raw frames contain STX (`02`), the ASCII payload, two uppercase hex characters
each for the byte sum modulo 256 and the bytewise XOR, then ETX (`03`) and an
optional `FF`. Both checks cover the payload alone. Standard ESPHome payload
logs omit the check characters, so only raw frames allow independent verification.

## Command 26 — state and meter

| RX data length | Provisional variant | Expected TX acknowledgment data |
| ---: | --- | --- |
| 0–67 | Short/unknown | 8 zeros |
| 68–263 | G2-like | 8 zeros |
| 264 or more | G3/G4-like | 16 zeros |

Length alone cannot distinguish G3 from G4 or identify a controller model.
Truncation can change the inferred variant.

| Field | Offset | Width | Interpretation |
| --- | ---: | ---: | --- |
| State code | 0 | 2 | See the state table below |
| Charging flag / G2 substate | 2 | 2 | `00` false, `01` true |
| Locked flag / G2 detail | 4 | 2 | `00` false, `01` true |
| Cable rating | 12 | 2 | A |
| Cumulative energy | 18 | 8 | Divide by 1,000 for kWh |
| Chassis temperature | 52 | 4 | Divide by 10 for °C, accepted between −40 and 125 exclusive |
| L1, L2, L3 voltage | 68, 72, 76 | 4 each | V, above 100 and below 300 |
| L1, L2, L3 current | 80, 84, 88 | 4 each | Divide by 100 for A, from 0 to below 100 |

For example, `data[18:26]` equal to `0012D687` gives 1,234.567 kWh.
Missing or invalid fields remain unknown. The analyzer estimates average kW
as `delta_kwh * 3600 / interval_s` for a nondecreasing counter, positive time
interval and result up to 30 kW. The separate phase estimate `sum(V * A) / 1000`
gives apparent power in kVA. Actual active power depends on power factor.

## Command 33 — configuration

| Field | Offset | Width | Interpretation |
| --- | ---: | ---: | --- |
| Meter update interval | 20 | 4 | Seconds |
| Meter type | 30 | 2 | `00` pulse, `01` serial |
| LED brightness | 36 | 2 | Percent, 0–100 |
| Auto Start | 54 | 2 | `00` disabled, `01` enabled |
| Remote Start | 66 | 2 | `00` disabled, `01` enabled |

| RX data length | Provisional profile |
| ---: | --- |
| 60 | 52-like |
| 74 or 78 | 125-like |
| 84 | 140-like |
| Other | Unknown length |

Firmware versions remain unverified.
A 60-character response leaves Remote Start **missing**. Only an explicit `00`
indicates disabled. A serial meter code alone cannot establish the meter model
or MID provenance.

## State changes

The analyzer tracks each command separately. Identical repeats stay in the
event log. A flag change on command 26 can also produce a transition.

| RX command | State code | Provisional meaning |
| --- | --- | --- |
| `26` | `02` | Available, or authorized / cable locked if substate is `1A` or detail is `0B` |
| `26` | `07` | Unknown G2 state |
| `26` | `17` | In use / plugged in |
| `26` | `47` | Preparing |
| `26` | `4A` | Ready |
| `26` | `48` | Charging |
| `26` | `4B` | Finished with EV still plugged in |
| `26` | `0A` | Error |
| `6A` | `00` | Waiting for command 26 |
| `6A` | `01` | Active |
| `6A` | `07` | Authorized / ready |
| `6A` | `80` | Unplugged |
| `6A` | `81` | Charging |
| `6A` | `A0` | Available |
| `6A` | `A7` | Ready |
| `6A` | `C1` | Finished |
| `6A` | `E7` | Failed |

## Other command roles

| Command | What the capture can show |
| --- | --- |
| `11` | Registration. For RX data of at least 14 characters, the first seven form the serial number. |
| `18`, `1B`, `1C`, `1E` | State request, connection state, LED enable and registration restart respectively. |
| `21` | Heartbeat. |
| `22` | Authorization. Look for the automatic identifier `000000AS` after the two-character prefix. |
| `23`, `24` | RX starts and ends metering. Exact meter fields in these messages remain unresolved. Session energy uses observed command 26 readings. |
| `31`, `32` | Remote start and stop. RX `01` indicates acceptance, `23` indicates failure. Verify actual charging separately. |
| `34` | Response with unresolved fields. |
| `6A` | TX `AA00` acknowledges the state report. |
| `6B` | TX `01003C` followed by three four-character fields requests phase limits in tenths of an ampere. Measure the actual current separately. |
