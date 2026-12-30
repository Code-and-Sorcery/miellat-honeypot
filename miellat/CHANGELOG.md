# Changelog

**English** · [Français](https://github.com/Code-and-Sorcery/miellat-honeypot/blob/main/miellat/CHANGELOG.fr.md)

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
