# Honeypot

**English** · [Français](https://github.com/Code-and-Sorcery/home-assistant-honeypot/blob/main/honeypot/DOCS.fr.md)

## Getting started

### 1. Show the panel

Start the app then, in the **Info** tab, turn on **Show in sidebar**. *Honeypot* appears in the menu.
Only administrators of Home Assistant see this panel.

If the app refuses to start, a port is probably taken: see *Decoys* below.

### 2. Get alerts

Open the panel and follow the guide: import the automation, choose your phone, send a test. It
disappears once everything works. No ID to make up, no technical name to type.

This single automation also tells you when the honeypot stops (a broken honeypot looks like a healthy
network) and adds two buttons to notifications: *Ignore for 1 h* and *Always ignore*. An alert raised
while Home Assistant restarts is sent again afterwards.

You need the **Mosquitto broker** app and the **MQTT** integration; the guide says so when they are
missing. You can choose several phones. If your automation is older than this feature, import the
blueprint again (menu of *Honeypot* in the list of blueprints), then delete and create the automation
again. Otherwise it keeps notifying its only phone.

### 3. Check with a real device

1. Open `http://ADDRESS_OF_HOME_ASSISTANT` and type a **fake** username.
2. You should get two alerts: the connection, then the login attempt.
3. Check that the alert shows the address of the device you used. If it shows an address internal to
   Home Assistant (`172.30.x.x`), the real address is hidden: open an issue.

### Without MQTT

In the guide, choose **Continue without MQTT**. The app creates two secret IDs, to copy into two
automations: [Alert](https://my.home-assistant.io/redirect/blueprint_import/?blueprint_url=https%3A%2F%2Fgithub.com%2FCode-and-Sorcery%2Fhome-assistant-honeypot%2Fblob%2Fmain%2Fblueprints%2Fautomation%2Fhoneypot%2Falert_en.yaml) and [Silence](https://my.home-assistant.io/redirect/blueprint_import/?blueprint_url=https%3A%2F%2Fgithub.com%2FCode-and-Sorcery%2Fhome-assistant-honeypot%2Fblob%2Fmain%2Fblueprints%2Fautomation%2Fhoneypot%2Fsilence_en.yaml).
A wrong ID gives **no error**: always send a test.

### Sensors and weekly summary (optional)

With MQTT, a *Honeypot* device also appears in Home Assistant: counters over 24 h and 7 days, last
alert, test button. A [dashboard](https://github.com/Code-and-Sorcery/home-assistant-honeypot/blob/main/dashboard/honeypot_en.yaml)
to paste into your own pages and the **Weekly summary** blueprint use these sensors.

[![Import the Weekly summary blueprint](https://my.home-assistant.io/badges/blueprint_import.svg)](https://my.home-assistant.io/redirect/blueprint_import/?blueprint_url=https%3A%2F%2Fgithub.com%2FCode-and-Sorcery%2Fhome-assistant-honeypot%2Fblob%2Fmain%2Fblueprints%2Fautomation%2Fhoneypot%2Fsummary_en.yaml)

### From a version older than 0.4

Your *Alerte* and *Silence* automations still work. To move to the new one: empty both webhook IDs in
the **Configuration** tab, restart the app, delete the two old automations, then follow the guide of
the panel.

## Decoys

A decoy is on when a port is given to it in **Configuration > Network**. Web page, FTP and Telnet are
on by default. For the others, enter the usual port:

| Decoy | Usual port | Good to know |
|---|---|---|
| Web page | 80 | Login page and trap pages (`/admin`, `/backup.zip`...) |
| FTP, Telnet | 21, 23 | Fake login |
| SSH | 22 | Taken if the *Terminal & SSH* app uses this port |
| SMB | 445 | Taken if the *Samba* app is installed |
| MQTT | 1883 | Taken if the *Mosquitto* app is installed |
| RDP, VNC | 3389, 5900 | Detects connections |
| MySQL, Redis | 3306, 6379 | Detects connections |
| Printer, RTSP camera | 9100, 554 | Detects connections |

## Severity of alerts

| Level | When |
|---|---|
| `low` | Simple connection to a decoy |
| `high` | Login attempt or trap page requested |
| `critical` | 5 attempts in one minute, or 3 decoys touched in one minute |

Similar events from the same address are grouped for 5 minutes (can be changed). A higher severity
always raises a new alert.

## Ignored devices

An ignored device raises no alert, whatever it does. Most of the time there is nothing to ignore: it
helps when one of your devices, a network scanner for example, gives false alerts.

| From | How | How long |
|---|---|---|
| A notification | *Ignore for 1 h* or *Always ignore* | Your choice |
| The panel, *Latest alerts* | **Ignore** on the alert | 1 h or always |
| The panel, *Ignored devices* | **Add a device**, chosen by name or address | From 1 h to 7 days, or always |
| The Configuration tab | *Ignored addresses* | As long as the address is there |

Names come from the integrations of Home Assistant, such as the one of your router. Without them, type
the IP address. A limited time also ends when the app restarts. In the panel, **Alert again** undoes
it. The app remembers the **address**, not the device: give it a fixed address in your router before
ignoring it for good.

## Automate

Everything the honeypot does can trigger your automations, and everything can be driven from Home
Assistant: pause, decoys, ignored devices. The simplest way is through the entities and the options of
the **Honeypot** blueprint (*Extra actions*, *Your own button*). To go further:
[API documentation](https://github.com/Code-and-Sorcery/home-assistant-honeypot/blob/main/docs/api.md).

A **pause** keeps no trace of what happens, and ends when the app restarts. A decoy that is **turned
off** stays off; its port still accepts connections, but hangs up at once.

## Useful settings

Rare settings are hidden: turn on **Show unused optional configuration options** in the
**Configuration** tab.

- **Language**: `auto` follows Home Assistant, read when the panel is opened. English is used for other
  languages than French. Choose `en` or `fr` to force it.
- **Ignored addresses**: for a network scanner of yours, for example. Be precise: whatever is ignored
  becomes invisible.
- **Custom web page**: put an `index.html` file (256 KB at most) in the configuration folder of the
  app. The username field of the form must be named `username`.
- **Home Assistant URL**: change it if you do not use port 8123. `https://` addresses are not
  supported; in that case, use the MQTT entities.

## Limits

- The honeypot **detects**, it does not block anything.
- It runs on the same machine as Home Assistant. The isolation is strong, not absolute.
- It only sees what touches its decoys, not the rest of the network.
- With MQTT, anyone with access to your broker can have a device ignored.
- A decoy identical to a real service does not fool a careful attacker. It does not matter: the visit
  has already raised the alert.
