# Changelog

**English** · [Français](https://github.com/Code-and-Sorcery/miellat-honeypot/blob/main/miellat/CHANGELOG.fr.md)

## 0.10.0

- **Alerts and devices together** in a single tab, to read *by device* or *by date*. The CSV and JSON exports are in
  the settings.
- **MAC addresses**: the panel also reads those given by your router and the other integrations of Home
  Assistant. If some are missing, the settings offer a way to find them, whatever your router.
- **Page of a device** in three sections: summary, full history and services, with a button to accept the risk of
  each. The actions stay in sight at the bottom.
- **Devices**: a clearer ring, which reacts under the pointer and leads to the devices to deal with.
- **Notifications**: a bell, at the top right, opens the list of everything that was sent, day by day.
- **Isolate automatically**: an option of the settings, off at first, with the alert level of your choice.
- **Isolate a device** from the *Isolated* filter, by choosing its name.
- The search of the devices also finds the usernames tried and the decoys touched.
- **Lower banners**. When there are two, the most urgent is open and the other folded beside it: a click or a swipe
  opens it.
- A filter without results offers to show everything.
- The menu at the bottom no longer moves from one page to another on a phone, and scroll bars no longer shift anything.
- When the honeypot does not answer, the buttons that act are greyed until it is back.
- **Confirm** turns back into **Delete** as soon as you click elsewhere.
- A greyed **Isolate** button says why under the pointer or when touched.
- The two cards of the home page end at the same height.

## 0.9.0

- **Network scan**: the app looks for the devices of your home and their open services, then tells what to
  fix. On demand, or each night if you choose to. It also points out new devices.
- **A single page per device**: alerts, open services, advice after an attack and actions, with filters for those
  to deal with, isolated or ignored.
- **Isolate a device**, for 1 h, 24 h or until you decide. Miellat asks, your home acts: router, plug or
  script, chosen in the automation. Import the blueprint again to get it.
- **Menu** at the top of the page on a computer, at the bottom on a phone, with the number of things to deal with.
  Pages fit the height of the screen on a computer, and are animated, unless your device asks for less motion.
- **Optional notifications**: a setting, not recommended, to no longer be offered them.
- The panel now gives the app the name, IP address and MAC address of the devices known to Home Assistant.
  They stay in your home, and a button erases them.

## 0.8.0

- **Trap password**: fake pages (`/passwords.txt`, `/.env`, `/config.json`) leave a password lying around,
  different in each home. If it is used on a decoy, the alert is critical.
- **Intruders slowed down**: the more a device insists, the longer decoys take to answer (`slow_down` option).
- **Threat level**: `sensor.miellat_threat` is `calm`, `suspicious` or `attack`, and goes down by itself.
- **What to do?**: every alert comes with simple advice, in the panel and on the phone.
- **Reactions**: red lights, siren, spoken announcement and camera picture, chosen in the automation.
  Import the blueprint again to get them.
- **Attacks recognized**: tools (Nmap, Hydra, Mirai...), known web flaws, slow exploration over a day, same
  username tried from several devices. A device already reported for something serious is judged more
  severely at its next visit.
- **Usernames read** on RDP, MySQL, MQTT, Redis, PostgreSQL and SMTP.
- **Nine new decoys**, closed by default: PostgreSQL, MongoDB, Elasticsearch, Docker, SMTP, SIP, Modbus, and
  two to write yourself.
- **Traps to sow**: the panel creates links and passwords to leave wherever you want.
- **Maze**: robots that ignore `robots.txt` get lost in endless pages.
- **History**: search, filter by severity, CSV and JSON export, sending to a syslog server.
- **Self-test**: every hour the app checks that its decoys answer, and tells you otherwise.
- MITRE ATT&CK technique given for each alert.
- **Device pages**: risk out of 100, decoys touched, usernames tried, and what was typed, without the
  passwords.
- **Intruders "inside"**: after three tries, FTP and Telnet pretend to open on fake files and a fake terminal.
  No command is ever run. `open_decoys` option.
- **One notification per incident**: alerts of the same device replace each other instead of piling up.
- **Night and absence**: every alert is one level more severe, if you choose so in the automation.
- **Ready-made traps**: text file, shortcut and web page, and a QR code to print.
- **Profiles** for a router and a home controller, and UDP decoys: SNMP, TFTP, NTP.
- **Windows share**: the SMB decoy reads the username and the name of the computer.
- **Sealed history**: every alert carries a fingerprint that depends on those before it. The panel tells whether
  someone changed the history.
- **New panel with tabs**: the home tab tells at a glance whether all is quiet or what is going on, and what to
  do. Alerts of the same attack are told as one story. Devices and traps come as a list with their details,
  and each decoy has its switch in the settings.
- Dates with the month in letters ("Dec 30"), which cannot be misread.

## 0.7.0

- The app is now called **Miellat**, with its own logo. Everything is renamed: repository, app, entities
  (`miellat_...`), MQTT topics (`miellat/...`) and blueprints. Remove the old app, then install this one.
- Ignored devices are shown in a table, with a bar for the time left. The longest time left comes
  first, and those ignored for good come last.
- Full-page lists: clearer title bar, which stays visible while scrolling, and page numbers.
- Alerts per day: the date is shown under each day.
- The button to clear alerts only appears when there is something to clear.

## 0.6.0

- English and French: the app, its alerts and its entities follow the language of Home Assistant.
  English is used for other languages. Blueprints, dashboard and documentation in both languages.
- Ignore a device by choosing it by name, for 1 h, 24 h, 7 days or always.
- The panel shows the names of devices when Home Assistant knows them.
- Latest alerts and ignored devices can be opened in a full page, in pages of 10. The last 200 alerts
  are kept, instead of 20.
- Documented API for your automations: events, state, commands and answers.
- Pause alerts (24 h at most) from the panel, a switch or an automation.
- Turn each decoy off or on with a switch.
- A pause, a decoy turned off or alerts cleared over MQTT are told to the phone.
- Blueprint: a notification button of your own, with your own actions (import the blueprint again).
- The sensor of ignored devices also counts those ignored for a while, and gives the end time.

## 0.5.0

- A single notion of ignored device, for 1 hour or always, instead of “known” and “ignored”.
- Panel: ignore a device from an alert or by typing its address, see the list and get alerts again for
  each device.

## 0.4.0

- Built-in panel: one switch is enough to show it in the sidebar of Home Assistant. Status, counters,
  alerts per day, 20 latest alerts and setup, without MQTT or a dashboard.
- Simpler notifications: a single automation, where you only choose your phone. Step-by-step guide in
  the panel. It also tells you when the app fails.
- An alert raised while Home Assistant restarts is sent again afterwards.
- Without MQTT, the app creates the webhook IDs itself. Older automations still work.
- Lighter Configuration tab: rare settings are hidden by default.
- Button to clear alerts and counters, without installing the app again.

## 0.3.0

First version.

- Web, FTP, Telnet, SSH, SMB, RDP, VNC, MySQL, Redis, MQTT, printer and RTSP decoys.
- NAS, camera and printer profiles, custom web page, trap pages.
- Three severity levels, grouping, detection of scans and repeated attacks.
- Webhook alerts, kept while Home Assistant does not answer, and a life signal.
- MQTT entities, test and forget buttons, ignored or known devices.
- Alert, Silence and Weekly summary blueprints, dashboard.
