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

`miellat/notify` and `miellat/isolate` are reserved for the blueprints of Miellat: do not use them.

## Alerts

The `event.miellat_alert` entity carries the same fields as `miellat/event`.

| Field | Content |
|---|---|
| `event_type` | `connection`, `login_attempt`, `trap_path`, `brute_force`, `port_scan`, `bait_login` (trap password used), `trap_link` (trap link opened), `intrusion` (an intruder believes they are in), `malware` (installation attempted), `tool` (attack tool recognized), `web_attack`, `slow_scan` (exploration over a day), `spread` (same username from several devices), `fault` (decoy out of order), `new_device` (new device found by the scan), `isolation` (automatic isolation requested), `setting` or `test` |
| `severity` | `low`, `high`, `critical`, `info` (setting changed, decoy out of order, new device) or `test` |
| `service` | The decoy: `http`, `ftp`, `telnet`, `ssh`, `smb`, `rdp`, `vnc`, `mysql`, `redis`, `mqtt`, `printer`, `rtsp`, `postgres`, `mongodb`, `elastic`, `docker`, `smtp`, `sip`, `modbus`, `custom1`, `custom2`, `snmp`, `tftp`, `ntp`, or `null` |
| `ip` | Address of the device, or `null` |
| `username` | Username tried, or `null`. The password is never kept |
| `detail` | More information, such as the page requested, or `null` |
| `grouped` | Number of similar events grouped since the previous alert |
| `masked` | `true` if the address is internal to Home Assistant: the real one may be hidden |
| `timestamp` | Date and time, in UTC |
| `title`, `message` | Texts ready to show |
| `advice` | Advice ready to show, or `null` |
| `tool` | Software recognized on this device, like `Nmap` or `curl`, or `null` |
| `returning` | `true` when the device was already reported for something serious: one level more severe |
| `incident` | `id`, number of `alerts` and `text` summing up the alerts of the same device, as long as less than 30 minutes separate them |
| `seal` | SHA-256 fingerprint of this alert and all those before it. Kept elsewhere, it proves that the history has not changed |
| `technique` | MITRE ATT&CK technique, like `T1046`, or `null` |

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
| `{"action": "all_decoys"}` | Turns every decoy on |
| `{"action": "trap", "name": "Note on the NAS"}` | Creates a trap, shown in the panel |
| `{"action": "untrap", "name": "Note on the NAS"}` | Removes a trap |
| `{"action": "scan"}` | Runs a network scan |
| `{"action": "nightly", "on": true}` | Scan each night |
| `{"action": "tell_new", "on": true}` | Tells about new devices |
| `{"action": "restore", "ip": "192.168.1.20"}` | Restores an isolated device |
| `{"action": "clear"}` | Clears alerts and counters, for good |

A duration out of bounds is brought back to the closest one. The addresses of the *Ignored addresses*
setting can only be changed in the configuration of the app.

### Answers

Isolating a device, protecting it, declaring it normal or no longer being offered phone notifications is only
possible from the panel.

Each command gets an answer on `miellat/result`. Add a `request` field of your choice to recognize
yours:

```json
{"action": "pause", "request": "my-request", "ok": true, "error": null}
```

If `ok` is `false`, `error` says why.

### What the phone is told

Anyone with access to your MQTT broker can send these commands. A pause, a decoy turned off, a removed trap, a restored device and alerts
cleared therefore send a `setting` alert, which the blueprint passes on whatever the chosen severity.
Ignoring a device sends nothing, but it appears in the panel.

## State

`miellat/state` contains among others:

| Field | Content |
|---|---|
| `api` | Version of this API, `1` today |
| `language` | Language of the texts: `en` or `fr` |
| `threat` | Threat level: `calm`, `suspicious` or `attack` |
| `alerts_24h`, `alerts_7d`, `total` | Counters |
| `services` | Number of alerts per decoy |
| `decoys` | Decoys that are on: `{"ftp": true, ...}` |
| `ignored` | Ignored devices: `[{"ip": "192.168.1.20", "until": "..."}]`, `until` is `null` for good |
| `paused_until` | End of the pause, or `null` |
| `broken` | Decoys that no longer answer |
| `to_check` | Number of devices to check after a scan |
| `isolated` | Addresses of the devices isolated, or about to be |
| `last` | Last alert |

New fields may appear at any time. `api` only changes when an existing automation may stop working.

## Entities

| Entity | Role |
|---|---|
| `event.miellat_alert` | Every alert |
| `sensor.miellat_threat` | Threat level |
| `binary_sensor.miellat_running` | The app is running |
| `switch.miellat_pause` | One-hour pause |
| `switch.miellat_decoy_<decoy>` | A decoy |
| `sensor.miellat_to_check` | Number of devices to check after a scan |
| `sensor.miellat_known_devices` | Number of ignored devices, list as an attribute |
| `sensor.miellat_alerts_24h`, `_alerts_7d`, `_alerts_<decoy>` | Counters |
| `sensor.miellat_last_alert`, `_last_ip`, `_last_severity` | Last alert |
| `button.miellat_test`, `_forget`, `_clear` | Test, alerts again for all devices, clear |

*Clear* and the decoys whose port is closed by default are disabled: enable them in the page of the
**Miellat** device.

### Threat level

| Value | When |
|---|---|
| `calm` | No decoy touched for 30 minutes |
| `suspicious` | A decoy has just been touched |
| `attack` | A critical alert has just been raised |

The level goes up at once. After an attack, it goes down to `suspicious` after 30 minutes without another
critical alert, then to `calm`. Clearing the alerts brings it back to `calm`.

## Examples

Turn off the television and light the garden during an attack:

```yaml
triggers:
  - trigger: state
    entity_id: sensor.miellat_threat
    to: attack
actions:
  - action: media_player.turn_off
    target:
      entity_id: media_player.living_room
  - action: light.turn_on
    target:
      entity_id: light.garden
```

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
