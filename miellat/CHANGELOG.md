# Changelog

**English** · [Français](https://github.com/Code-and-Sorcery/miellat-honeypot/blob/main/miellat/CHANGELOG.fr.md)

## 0.11.4

- On the page of a device that cannot be isolated, *Isolate* and *Ignore* no longer overlap.
- A press on the IP or MAC address of a device copies it.

## 0.11.3

- On a phone, the title of the folded banner no longer shows, cut off, beside its icon.
- In the Devices tab, *By date* is now called *By alert*.
- **Decoys**: they are in alphabetical order, and no longer move when you turn them on or off.
- *Custom 1 and 2* have a “?” button that explains what they are for and how to set them up.
- **Settings**: at the bottom of the page, the installed version, what is new, the documentation, the source code, the
  license, and a link to report a problem.
- After an automatic isolation, the advice names the *Ask me first* button, which replaces *Never isolate*.

## 0.11.2

- On a narrow screen, the folded banner always takes a quarter of the width, and the open one three quarters. Both
  banners are also taller, on every screen.
- On a narrow screen, the short list of decoys shows four full rows, with no half-empty one. The decoys that were
  touched come first, then those that are off.

## 0.11.1

- **Ask me first** replaces *Never isolate*: automatic isolation does not cut these devices off, it tells your phone and
  waits for your decision. The device stays to deal with until then. The *Isolate* button can always be used. Devices
  that were protected get this new setting.

## 0.11.0

- **Activity**: the bell has a second tab with the last 200 actions, day by day: devices isolated, restored or ignored,
  scans, pauses, decoys, traps and settings. Each line tells whether it comes from the panel, from Home Assistant or
  from Miellat.
- **How to isolate a device**: a guide helps you choose a means, set it up and try it. Five blueprints are offered:
  TP-Link, UniFi or Netgear router, smart plug, and Wi-Fi or script. You can use several of them.
  **If you had filled in the actions to isolate** in the Miellat automation, they are no longer used: follow the
  guide, in the settings, then import the Miellat blueprint again.
- *Isolate automatically* can be turned on before a means is set up: a badge says that it will have no effect.
- The phone is told when automatic isolation could not cut a device off.
- **Automatic isolation**: each severity has its own time, from 1 h to 7 days, until you decide, or none. A more
  serious alert can make an isolation longer, never shorter. **If you had turned it on, turn it on again in the
  settings**: more alerts isolate now.
- In the settings, the *Saved data* card brings together *Clear alerts* and *Forget the devices*.
- On a computer, the name of the app stays in sight at the top of the panel and the tabs are centred.
- On a phone, the name of the app and the bell stay at the top of the screen.
- In a window of medium width, the menu stays at the top, as icons, with the name of the open page.
  The menu goes from one layout to the other with an animation.
- When the app cannot be reached, a sign at the top, to the left of the bell, says so. A press on it gives the possible
  causes and the date of the last answer. The usual banners stay in place.
- The buttons are filled, and no longer look like the icons. A button that cannot be used is grey
  and no longer reacts to the pointer.
- On the page of a device, the *IP* and *MAC* addresses each have their own label. On a phone, the risk
  score is across from *Back*.
- The bubble of a blocked button goes away with the mouse, even after a click.
- *Pause*, *Resume*, *Test* and the state of the alerts change with an animation.
- In the bell, the notifications marked as read fade, and the button that marks them confirms with a check.
- A button that asks to *Confirm* changes its word with an animation and no longer moves under the pointer.
- When all is quiet, the banner says that the decoys answer and are intact.
- The MITRE ATT&CK code of an alert stands out from the advice above it.
- On a very narrow screen, the banners take turns every 5 seconds, with dots on the right.
  Sliding up or down changes the banner too. On a computer, only a click does it now.
- Pressing a tab or *View device* several times no longer plays the animation again.

## 0.10.1

- On the home tab, the icon of the alerts is green when there has been none for 7 days.
- On the page of a device, the *History* section is now called *Alerts*.
- *By device* and *By date*: a press anywhere on the button switches from one to the other, with an animation.
- **Two banners on every page**: the state of the network, and the scan with the devices to deal with. A green check
  tells the end of a scan.
- The banners open and fold smoothly: title, text and button slide to their place.
- The banner of the first scan is as high as the others.
- The outage message now says *The app cannot be reached right now*, with the possible causes.
- During an outage, a bubble tells why a button is greyed, on hover, with the keyboard or by touch.
- Settings: a clearer *Alerts* card, with the state of the notifications and buttons to export.
- Settings: each card keeps its own height, instead of stretching. The *Latest actions* card is gone.
- Settings: the icon of an option in *Scan and isolation* is green when the option is on.
- Settings: the *Never isolated* line is gone. Your router, Home Assistant and your phones are still protected.
- The lines of the lists go to the edge, under the scrollbar.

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
