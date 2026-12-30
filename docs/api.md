# API for Home Assistant

**English** · [Français](api.fr.md)

The honeypot **tells**, Home Assistant **acts**. The app has no rights over your home: it is made to be
attacked. Your automations can do anything with what it publishes.

Everything goes through MQTT. Messages are in JSON.

| Topic | Direction | Content |
|---|---|---|
| `miellat/event` | app → Home Assistant | Every alert |
| `miellat/state` | app → Home Assistant | The whole state, retained by the broker |
| `miellat/status` | app → Home Assistant | `online` or `offline` |
| `miellat/command` | Home Assistant → app | A command |
| `miellat/result` | app → Home Assistant | The answer to each command |

`miellat/notify` is reserved for the **Miellat** blueprint: do not use it.

## Alerts

The `event.miellat_alert` entity carries the same fields as `miellat/event`.

| Field | Content |
|---|---|
| `event_type` | `connection`, `login_attempt`, `trap_path`, `brute_force`, `port_scan`, `setting` or `test` |
| `severity` | `low`, `high`, `critical`, `info` (setting changed) or `test` |
| `service` | The decoy: `http`, `ftp`, `telnet`, `ssh`, `smb`, `rdp`, `vnc`, `mysql`, `redis`, `mqtt`, `printer`, `rtsp`, or `null` |
| `ip` | Address of the device, or `null` |
| `username` | Username tried, or `null`. The password is never kept |
| `detail` | More information, such as the page requested, or `null` |
| `grouped` | Number of similar events grouped since the previous alert |
| `masked` | `true` if the address is internal to Home Assistant: the real one may be hidden |
| `timestamp` | Date and time, in UTC |
| `title`, `message` | Texts ready to show |

`username` and `detail` come from the attacker. They are cleaned, but never use them in a system
command. Always filter on `severity`, or a simple test will set off your siren.

## Commands

Publish them to `miellat/command`, **without** the “retain” option.

| Command | Effect |
|---|---|
| `{"action": "test"}` | Sends a test alert |
| `{"action": "ignore", "ip": "192.168.1.20", "minutes": 60}` | Ignores a device, from 1 minute to 7 days |
| `{"action": "ignore_always", "ip": "192.168.1.20"}` | Ignores it for good |
| `{"action": "watch", "ip": "192.168.1.20"}` | Raises alerts for it again |
| `{"action": "forget"}` | Raises alerts for all devices again |
| `{"action": "pause", "minutes": 60}` | Pauses all alerts, 24 h at most |
| `{"action": "resume"}` | Ends the pause |
| `{"action": "decoy", "service": "ftp", "on": false}` | Turns a decoy off, or on with `true` |
| `{"action": "clear"}` | Clears alerts and counters, for good |

A duration out of bounds is brought back to the closest one. The addresses of the *Ignored addresses*
setting can only be changed in the configuration of the app.

### Answers

Each command gets an answer on `miellat/result`. Add a `request` field of your choice to recognize
yours:

```json
{"action": "pause", "request": "my-request", "ok": true, "error": null}
```

If `ok` is `false`, `error` says why.

### What the phone is told

Anyone with access to your MQTT broker can send these commands. A pause, a decoy turned off and alerts
cleared therefore send a `setting` alert, which the blueprint passes on whatever the chosen severity.
Ignoring a device sends nothing, but it appears in the panel.

## State

`miellat/state` contains among others:

| Field | Content |
|---|---|
| `api` | Version of this API, `1` today |
| `language` | Language of the texts: `en` or `fr` |
| `alerts_24h`, `alerts_7d`, `total` | Counters |
| `services` | Number of alerts per decoy |
| `decoys` | Decoys that are on: `{"ftp": true, ...}` |
| `ignored` | Ignored devices: `[{"ip": "192.168.1.20", "until": "..."}]`, `until` is `null` for good |
| `paused_until` | End of the pause, or `null` |
| `last` | Last alert |

New fields may appear at any time. `api` only changes when an existing automation may stop working.

## Entities

| Entity | Role |
|---|---|
| `event.miellat_alert` | Every alert |
| `binary_sensor.miellat_running` | The app is running |
| `switch.miellat_pause` | One-hour pause |
| `switch.miellat_decoy_<decoy>` | A decoy |
| `sensor.miellat_known_devices` | Number of ignored devices, list as an attribute |
| `sensor.miellat_alerts_24h`, `_alerts_7d`, `_alerts_<decoy>` | Counters |
| `sensor.miellat_last_alert`, `_last_ip`, `_last_severity` | Last alert |
| `button.miellat_test`, `_forget`, `_clear` | Test, alerts again for all devices, clear |

*Clear* and the decoys whose port is closed by default are disabled: enable them in the page of the
**Miellat** device.

## Examples

Act when an attack is serious:

```yaml
triggers:
  - trigger: mqtt
    topic: miellat/event
conditions:
  - "{{ trigger.payload_json.severity == 'critical' }}"
actions:
  - action: light.turn_on
    target:
      entity_id: light.living_room
    data:
      color_name: red
```

Ignore a network scanner while it runs:

```yaml
actions:
  - action: mqtt.publish
    data:
      topic: miellat/command
      payload: '{"action": "ignore", "ip": "192.168.1.20", "minutes": 30}'
```

Add a “Warn the house” button to notifications: in the **Miellat** automation, open **Options**, fill
in **Your own button**, then choose its actions. The variables `ip` and `device` can be used there.
