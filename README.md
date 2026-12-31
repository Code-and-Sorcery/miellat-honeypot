<p align="right"><b>English</b> · <a href="README.fr.md">Français</a></p>

<p align="center"><img alt="" src="docs/images/logo.svg" width="112"></p>

<h1 align="center">Miellat</h1>

<p align="center">
  <b>A honeypot for your home network, inside Home Assistant.</b><br>
  Fake services that nobody has a reason to touch. Someone does? You are told.
</p>

<p align="center"><sub>Miellat is honeydew: a “honey” that does not come from flowers, and attracts insects all the same.</sub></p>

<p align="center">
  <a href="https://github.com/Code-and-Sorcery/miellat-honeypot/actions/workflows/ci.yaml"><img alt="CI" src="https://github.com/Code-and-Sorcery/miellat-honeypot/actions/workflows/ci.yaml/badge.svg"></a>
  <a href="LICENSE"><img alt="MIT license" src="https://img.shields.io/badge/license-MIT-blue"></a>
  <img alt="Architectures: aarch64 and amd64" src="https://img.shields.io/badge/arch-aarch64%20%7C%20amd64-blue">
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/panel-dark.webp">
    <img alt="The home tab of the panel during an attack: what happened, what to do, and a summary of the other tabs" src="docs/images/panel-light.webp" width="820">
  </picture>
  <br><sub>The built-in panel, with made-up data.</sub>
</p>

## How it works

1. The app opens **fake services** on your network: NAS, FTP, Telnet, and twenty-one more to choose from.
2. An infected device or an intruder explores the network and **comes across them**.
3. You get **a notification** with the address of the device and what it tried.

| What the intruder sees | What you see |
|:---:|:---:|
| <img alt="Fake login page of a NAS" src="docs/images/leurre.webp" width="400"> | <img alt="The panel on a phone" src="docs/images/phone.webp" width="240"> |

## Highlights

- **Built-in panel**: one switch shows it in the menu, no dashboard to create.
- **Easy to set up**: a guide in three steps, no ID to make up and no file to edit.
- **In English and French**: the app follows the language of Home Assistant.
- **Useful alerts**: three severity levels, similar events grouped, detection of scans and repeated
  attacks, and simple advice on what to do.
- **Network scan**: finds the services left open on your devices, and tells what to fix.
- **Isolate a device**: one button, your router or a plug takes care of it, and all is restored on time.
- **Trap password**: a fake password left lying around. Whoever uses it gives themselves away.
- **Your home reacts**: red lights, siren, spoken announcement, camera picture. Pick your devices from a
  list, whatever their brand.
- **You stay in control**: pause alerts, turn a decoy off, or ignore a device by choosing it by name,
  for an hour or for good.
- **Made for your automations**: every alert can trigger your actions, a button of your own can be added
  to notifications, and a [documented API](docs/api.md) drives the rest.
- **Tiny**: an image of about 0.8 MB, about 1 MB of memory. A Home Assistant Green is more than enough.
- **Few permissions**: the app has no access to the Home Assistant API. No root, no shell, an AppArmor
  profile. The panel, in your browser, only gives it the language, the address of your network, and the name,
  IP and MAC of your devices. The app cannot control anything: it asks, you choose who acts.
- **Discreet with your data**: typed passwords are never stored nor sent.
- **Nothing leaves your home**: no external service, no telemetry. Only notifications go through the
  Home Assistant mobile app.

> [!WARNING]
> **Never expose this honeypot to the Internet.** No port forwarding on your router: it is made to
> watch the inside of your network.

## Installation

You need a Home Assistant installation with apps (Home Assistant OS), version 2025.10 or later.

**1. Add the repository**, then install **Miellat** from the app store.

[![Add the repository](https://my.home-assistant.io/badges/supervisor_add_addon_repository.svg)](https://my.home-assistant.io/redirect/supervisor_add_addon_repository/?repository_url=https%3A%2F%2Fgithub.com%2FCode-and-Sorcery%2Fmiellat-honeypot)

**2. Start the app** and turn on **Show in sidebar**. The panel is ready.

**3. Follow the guide of the panel** to get alerts: import the automation, choose your phone, send a
test. It uses MQTT; without MQTT, it offers another way.

<img alt="The guide of the panel, in three steps" src="docs/images/guide-en.webp" width="620">

<details>
<summary>The button does not work?</summary>

In the app store of Home Assistant, menu **Repositories**, add
`https://github.com/Code-and-Sorcery/miellat-honeypot`.
</details>

## Decoys

| On from the start | Your choice |
|---|---|
| Web page of a NAS, FTP, Telnet | SSH, SMB, RDP, VNC, MySQL, Redis, MQTT, printer, RTSP camera |

The web page can also imitate a camera or a printer, or be replaced with your own.

## What it does not do

- It blocks nothing **by itself**: isolating a device needs your consent, and an action you choose.
- It does not read network traffic. It sees what touches its decoys, and what answers its scan.

Details, settings and limits: [documentation](miellat/DOCS.md). For your automations: [API](docs/api.md).

## Development

| Command | Checks |
|---|---|
| `miellat/coverage.sh` | Format, lint, tests and 100 % coverage of lines and functions |
| `scripts/check-image.sh miellat:test` | Size, memory under load, root given up, AppArmor on Linux |
| `scripts/check-homeassistant.sh miellat:test` | Alerts, entities and blueprints in a real Home Assistant |

The English blueprints and dashboard come from `python3 scripts/translate.py`: edit the French files,
then run it again. The documentation is translated by hand (`.fr.md` for French).

Only Docker is needed. Test image: `docker build -t miellat:test miellat`.

To release: the same version in `miellat/config.yaml`, `miellat/Cargo.toml` and
`miellat/CHANGELOG.md` (and its French version), then a `vX.Y.Z` tag.

## Later, maybe

Several sensors and correlation, full fake SSH login, more realistic SMB and RDP decoys, fake shell,
dedicated Home Assistant integration.

Excluded on principle: striking back, exposure to the Internet, storing passwords.

## License

[MIT](LICENSE)
