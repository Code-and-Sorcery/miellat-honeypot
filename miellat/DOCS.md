# Miellat

**English** · [Français](https://github.com/Code-and-Sorcery/miellat-honeypot/blob/main/miellat/DOCS.fr.md)

## Getting started

### 1. Show the panel

Start the app then, in the **Info** tab, turn on **Show in sidebar**. *Miellat* appears in the menu.
Only administrators of Home Assistant see this panel.

If the app refuses to start, a port is probably taken: see *Decoys* below.

### 2. Get alerts

The panel has four tabs: home, which tells whether all is quiet or what is going on, devices with their alerts, traps
and settings. Open it and follow the guide: import the automation, choose your phone, send a test. It
disappears once everything works. No ID to make up, no technical name to type.

If you do not want notifications, **Hide the notifications help**, in the
**Settings** tab, hides this guide.
This is not recommended: you would only see an attack by opening the panel.

This single automation also tells you when the honeypot stops (a broken honeypot looks like a healthy
network) and adds two buttons to notifications: *Ignore for 1 h* and *Always ignore*. An alert raised
while Home Assistant restarts is sent again afterwards.

You need the **Mosquitto broker** app and the **MQTT** integration; the guide says so when they are
missing. You can choose several phones. If your automation is older than this feature, import the
blueprint again (menu of *Miellat* in the list of blueprints), then delete and create the automation
again. Otherwise it keeps notifying its only phone.

### 3. Check with a real device

1. Open `http://ADDRESS_OF_HOME_ASSISTANT` and type a **fake** username.
2. You should get two alerts: the connection, then the login attempt.
3. Check that the alert shows the address of the device you used. If it shows an address internal to
   Home Assistant (`172.30.x.x`), the real address is hidden: open an issue.

### Without MQTT

In the guide, choose **Continue without MQTT**. The app creates two secret IDs, to copy into two
automations: [Alert](https://my.home-assistant.io/redirect/blueprint_import/?blueprint_url=https%3A%2F%2Fgithub.com%2FCode-and-Sorcery%2Fmiellat-honeypot%2Fblob%2Fmain%2Fblueprints%2Fautomation%2Fmiellat%2Falert_en.yaml) and [Silence](https://my.home-assistant.io/redirect/blueprint_import/?blueprint_url=https%3A%2F%2Fgithub.com%2FCode-and-Sorcery%2Fmiellat-honeypot%2Fblob%2Fmain%2Fblueprints%2Fautomation%2Fmiellat%2Fsilence_en.yaml).
A wrong ID gives **no error**: always send a test.

### Sensors and weekly summary (optional)

With MQTT, a *Miellat* device also appears in Home Assistant: counters over 24 h and 7 days, last
alert, test button. A [dashboard](https://github.com/Code-and-Sorcery/miellat-honeypot/blob/main/dashboard/miellat_en.yaml)
to paste into your own pages and the **Weekly summary** blueprint use these sensors.

[![Import the Weekly summary blueprint](https://my.home-assistant.io/badges/blueprint_import.svg)](https://my.home-assistant.io/redirect/blueprint_import/?blueprint_url=https%3A%2F%2Fgithub.com%2FCode-and-Sorcery%2Fmiellat-honeypot%2Fblob%2Fmain%2Fblueprints%2Fautomation%2Fmiellat%2Fsummary_en.yaml)

### From a version older than 0.4

Your *Alerte* and *Silence* automations still work. To move to the new one: empty both webhook IDs in
the **Configuration** tab, restart the app, delete the two old automations, then follow the guide of
the panel.

## Notifications

The bell, at the top right of the panel, lists everything Miellat has sent, day by day: the alerts, but also new
devices, automatic isolations, changed settings and tests. New ones have a blue background, and the bell shows how
many there are. Press a line to open what it is about.

*Waiting for Home Assistant* marks a message left without an answer for two minutes; the app tries again by itself.
Miellat knows what Home Assistant received, not what the phone displayed: an alert below the severity chosen in the
automation is in the list too. In **Settings**, *Saved data*, **Clear alerts** empties the
list.

The **Activity** tab of the bell keeps the last 200 actions: devices isolated, restored or ignored, scans, pauses,
decoys, traps and settings. Each line tells whether the action comes from the panel, from Home Assistant or from
Miellat, but not from which person. Nothing is sent to the phone, and **Clear alerts** does not empty this list.

## Decoys

A decoy is on when a port is given to it in **Configuration > Network**. Web page, FTP and Telnet are
on by default. For the others, enter the usual port:

| Decoy | Usual port | Good to know |
|---|---|---|
| Web page | 80 | Login page and trap pages (`/admin`, `/backup.zip`...) |
| FTP, Telnet | 21, 23 | Fake login |
| SSH | 22 | Taken if the *Terminal & SSH* app uses this port |
| SMB | 445 | Reads the user and the computer. Taken if the *Samba* app is installed |
| MQTT | 1883 | Taken if the *Mosquitto* app is installed |
| RDP, VNC | 3389, 5900 | Detects connections |
| MySQL, Redis | 3306, 6379 | Detects connections |
| Printer, RTSP camera | 9100, 554 | Detects connections |
| PostgreSQL, MongoDB, Elasticsearch | 5432, 27017, 9200 | Databases |
| Docker | 2375 | Any attempt to take control is critical |
| SMTP, SIP | 25, 5060 | Mail server, telephony |
| Modbus | 502 | Industrial controllers and solar inverters |
| SNMP, TFTP, NTP | 161, 69, 123 (UDP) | Never answer: the address of a UDP message can be forged |
| Custom 1 and 2 | Your choice | Texts to write in *Custom decoys* |

## Severity of alerts

| Level | When |
|---|---|
| `low` | Simple connection to a decoy |
| `high` | Login attempt, trap page, attack tool, or 3 decoys touched in a day |
| `critical` | 5 attempts or 3 decoys in one minute, web attack, trap used, or same username from several devices |

Similar events from the same address are grouped for 5 minutes (can be changed). A higher severity
always raises a new alert.

## Ignored devices

An ignored device raises no alert, whatever it does. Most of the time there is nothing to ignore: it
helps when one of your devices, a network scanner for example, gives false alerts.

| From | How | How long |
|---|---|---|
| A notification | *Ignore for 1 h* or *Always ignore* | Your choice |
| The panel, *Devices* | **Ignore** on the device page | From 1 h to 7 days, or always |
| The panel, *Devices*, *Ignored* filter | **Ignore a device**, chosen by name or address | From 1 h to 7 days, or always |
| The Configuration tab | *Ignored addresses* | As long as the address is there |

Names come from the integrations of Home Assistant, such as the one of your router. Without them, type
the IP address. A limited time also ends when the app restarts. In the panel, **Alert again** undoes
it. The app remembers the **address**, not the device: give it a fixed address in your router before
ignoring it for good.

## Trap password

The pages `/passwords.txt`, `/.env` and `/config.json` of the web decoy show a fake password, made up for your
home alone. It opens nothing. If someone tries it on a decoy, they have searched, read, then acted: the
alert is critical, and practically never false.

## When an intruder "gets in"

After three tries, or with a trap password, FTP and Telnet make intruders believe they succeeded. They see fake
files and a fake terminal. **Nothing is ever run**: every answer is a text written beforehand. You get an
*Intruder inside a decoy* alert, then *Installation attempted* if they try to download something. Their page, in
the **Devices** tab, shows what they typed, without the passwords.

To send a file over FTP, the app connects to the device that asks for it, never to another one. The **Let
intruders in** option turns all this off.

## Night and absence

In the **Options** of the automation, give the people of the house or the hours of the night. When everyone is
away, or at night, every alert is one level more severe: a simple connection becomes `high`, a login attempt
`critical`. This applies to the notification and the reactions, not to the panel.

## Traps to sow

In the panel, **Traps** tab, name the place you choose: the app creates a unique link and password. Leave
either in a note, an email or a shared folder. If someone opens the link or tries the password on a decoy, you
know **where** they found it. Files ready to drop and a QR code to print are offered under each trap. The link needs the web decoy to use port 80, and only works from your network.

## Reactions

In the **Miellat** automation, open **Reactions** and pick from the lists: lights to turn red, siren or
plug, speakers that announce the alert, camera whose picture comes with the notification. Everything
stops after 30 seconds (adjustable), and the lights go back to their state. A simple test never triggers
them.

If your automation is older than version 0.8, import the blueprint again first (menu of *Miellat* in the
list of blueprints): your settings are kept. Restarting Home Assistant during a reaction can leave the
lights red.

## Devices

The **Devices** tab can be read in two ways, chosen above the list:

- **By device**: a page for each, with the buttons to isolate or ignore it. The **Summary** tells the essentials, the
  **Alerts** shows each incident with its steps and what to do, and **Services** what is open. The devices to deal with
  come first; the filters also show those that are isolated or ignored.
- **By alert**: every alert, from the latest to the oldest, with a filter by severity. Choose one: the page of the
  device opens on that incident. Handy when several devices are involved.

The alerts can be exported as CSV or JSON from the **Settings** tab.

After a serious alert, the page gives some advice: follow what seems useful to you. The device
stays on the list to deal with for 24 hours, or until you open its page if that is later.

### Scanning the network

**Scan** looks for the devices of your home and their open services, then points out those to close or to check.
Nothing happens until you run a first scan. After that, in the **Settings** tab, you may choose a scan each night, around
3 a.m., and a notification for new devices.

- The scan stays on your local network and only opens then closes connections, on about twenty common ports. It
  tries no password. It touches neither Home Assistant nor IPv6.
- It points out a risk, not a flaw. **Accept the risk**, next to a service, takes it off the list to deal with; a
  new service puts the device back on it.
- A device asleep or behind a firewall may not answer.
- Another tool that watches your network may report this scan.

To know your network and the names of the devices, the app needs you to open the panel: it alone reads this in Home
Assistant and gives it to the app (name, IP address, MAC address). It stays on your machine and is not part of the
exports. In **Settings**, *Saved data*, **Forget the devices** erases it; the panel gives it again at the next visit.

A phone that changes its MAC address may show up again as a new device.

## Isolating a device

**Miellat asks, your home acts.** The app cannot cut anything off by itself: a Home Assistant automation does. MQTT is
needed. In **Settings**, *How to isolate a device*, a guide helps you choose a means, import its blueprint, then try it.

| Means | What is cut off | What it needs |
|---|---|---|
| **TP-Link** router | The device alone | The [TP-Link Router](https://github.com/AlexandrErohin/home-assistant-tplink-router) integration (HACS). On the router, access control on, **in blacklist mode**: in whitelist mode, it would cut off the devices that are not in the list |
| **UniFi** router | The device alone | The UniFi Network integration, and Home Assistant 2027.1 or newer. In its options, add the devices to isolate to the network access controlled clients |
| **Netgear** router | The device alone | The NETGEAR integration. On the router, access control on. In Home Assistant, the switch of each device to isolate, disabled at first |
| **Smart plug** | The device plugged into it | One automation for each device, with its MAC address. Never the plug of your router, nor that of Home Assistant |
| **Wi-Fi** | Every device of that Wi-Fi | The switch of that Wi-Fi in Home Assistant. Never the one Home Assistant uses |
| **Your scripts** | What your script does | One script to isolate, another to restore. They get `ip`, `mac`, `name` and `minutes` |

The trial cuts off a device that does not matter, for 5 minutes at most, and asks you whether it worked. The UniFi and
Netgear blueprints follow the code of their integration, but were not tried on real routers: do this trial.

**Several means together**: Miellat takes the closest one to each device, in this order: plug, router, script, Wi-Fi.
When none suits a device, its page says so, and the phone is told when automatic isolation could do nothing.

**With a Wi-Fi**, isolated devices come back together: at the end of the last isolation, or as soon as you restore one.

**With a script**, an action that fails is reported. But Home Assistant does not tell Miellat that a script ended with
`stop`, even with `error: true`: it would be taken for a success.

When an automation is deleted or disabled, Miellat forgets it the next time the isolation settings or the **Devices** tab
are opened. The isolation settings of the former **Miellat** automation are no longer used: import its blueprint again
to remove them.

The **Isolate** button is on the page of a device.
The *Isolated* filter also offers **Isolate a device**, chosen by name or address. During an attack,
the one on the home tab isolates at once every device involved in the last hour. It always asks for confirmation. For a
critical device, the suggested duration is *Until I decide*, otherwise 1 h. At the end of the duration, the
app asks for the device to be restored. If Home Assistant does not confirm, the panel says so, and the phone is
told when a device could not be restored.

### Isolating automatically

In **Settings**, *Scan and isolation*, **Isolate automatically** cuts a device off without asking you, as soon as it
raises an alert. The option is off at first. As long as no way to isolate is set up, a badge
reminds you that it cannot cut anything off.

Each severity has its own time: *No*, 1 h, 6 h, 24 h, 7 days, or ∞ (until you decide).

| Severity | Examples | Time at first |
| --- | --- | --- |
| **Critical** | Intrusion in a decoy, installation of a virus | Until you decide |
| **High** | Passwords tried, trap page requested | 7 days |
| **Low** | The slightest contact with a decoy, even by mistake | 24 h |

Not to cut a device off at the slightest contact, choose *No* for **Low**.

If a more serious alert comes during an automatic isolation, the longest time wins: it never gets shorter. A change
applies to the next isolations. With a limited time, an infected device is back on the network at the end: for a
critical alert, prefer ∞.

The phone is told each time.

**A device you do not want cut off by mistake**, like an alarm? Choose **Ask me first** on its page. Miellat no longer
cuts it off by itself: it tells your phone, and the device stays *To deal with* until you choose **Isolate** or **Do not
isolate**. As long as you do not answer, it stays connected.

The SNMP, TFTP and NTP decoys never isolate by themselves: the address that contacts them can be forged, and someone
could have an innocent device cut off. Miellat uses the MAC address known when the panel was last opened: if your
router often changes IP addresses, reserve them, or prefer isolating by hand.

Never isolated: your router, Home Assistant, the phones with the Home Assistant app when their name allows it, and
the device you are using to read the panel. A device whose MAC address is
unknown cannot be isolated.

**Unknown MAC address?** Home Assistant learns these addresses by listening to the network, with any router. It
adds those given by integrations, such as the one of your router. If some are missing, add the **Nmap Tracker**
integration of Home Assistant: it asks each device of the network. The panel offers it in **Settings**. When two
sources disagree, Miellat keeps neither: better not to isolate than to cut off the wrong device.

If you stop or uninstall the app, an isolated device stays isolated: restore it first.

In the **Devices** tab, the **Isolated** filter shows the devices cut off.

## Automate

Everything the honeypot does can trigger your automations, and everything can be driven from Home
Assistant: pause, decoys, ignored devices. The simplest way is through the entities and the options of
the **Miellat** blueprint (*Extra actions*, *Your own button*). To go further:
[API documentation](https://github.com/Code-and-Sorcery/miellat-honeypot/blob/main/docs/api.md).

A **pause** keeps no trace of what happens, and ends when the app restarts. A decoy that is **turned
off** stays off; its port still accepts connections, but hangs up at once.

## Sealed history

Every alert carries a fingerprint computed from all those before it. Changing or removing an alert breaks the
chain, and the *History* line in the **Settings** of the panel says so. Someone in full control of the machine could compute the
chain again: for real evidence, also send the alerts to a syslog server.

## Useful settings

Rare settings are hidden: turn on **Show unused optional configuration options** in the
**Configuration** tab.

- **Language**: `auto` follows Home Assistant, read when the panel is opened. English is used for other
  languages than French. Choose `en` or `fr` to force it.
- **Ignored addresses**: for a network scanner of yours, for example. Be precise: whatever is ignored
  becomes invisible.
- **Slow down intruders**: on by default. After a few actions, the decoys make a device wait up to
  5 seconds before each answer. Ignored devices are not concerned.
- **Syslog server**: also sends every alert, over UDP, to a log server.
- **Custom decoys**: two decoys whose greeting and answer you write. Then give them a port.
- **Custom web page**: put an `index.html` file (256 KB at most) in the configuration folder of the
  app. The username field of the form must be named `username`, and the password one `password`.
- **Home Assistant URL**: change it if you do not use port 8123. `https://` addresses are not
  supported; in that case, use the MQTT entities.

## Limits

- The honeypot blocks nothing by itself.
- It runs on the same machine as Home Assistant. The isolation is strong, not absolute.
- It sees what touches its decoys and what answers its scan, not the traffic of the network.
- With MQTT, anyone with access to your broker can have a device ignored, or run your isolation
  actions by imitating the app. Protect it with a password.
- A decoy identical to a real service does not fool a careful attacker. It does not matter: the visit
  has already raised the alert.
