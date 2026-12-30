# Home Assistant Honeypot

[![CI](https://github.com/Code-and-Sorcery/home-assistant-honeypot/actions/workflows/ci.yaml/badge.svg)](https://github.com/Code-and-Sorcery/home-assistant-honeypot/actions/workflows/ci.yaml)

Une app Home Assistant qui place de **faux services** (NAS, FTP, Telnet...) sur votre réseau
domestique. Personne n'a de raison d'y toucher : une visite signale un appareil infecté ou un
intrus, et vous recevez une notification.

*A lightweight LAN honeypot app for Home Assistant, written in Rust. Alerts and settings are
available in English; the documentation is in French.*

- **Légère** : image d'environ 1 Mo, environ 1 Mo de mémoire.
- **Peu de droits** : pas d'accès à l'API de Home Assistant, pas de root, pas de shell, profil AppArmor.
- **Discrète avec vos données** : les mots de passe tapés ne sont jamais enregistrés ni envoyés.
- **Rien ne sort de chez vous** : aucun service externe, aucune télémétrie.

> **N'exposez jamais ce honeypot sur Internet.** Aucune redirection de port sur votre box ou votre
> routeur : il est fait pour surveiller l'intérieur de votre réseau.

## Installation

[![Ajouter le dépôt](https://my.home-assistant.io/badges/supervisor_add_addon_repository.svg)](https://my.home-assistant.io/redirect/supervisor_add_addon_repository/?repository_url=https%3A%2F%2Fgithub.com%2FCode-and-Sorcery%2Fhome-assistant-honeypot)

Ou, dans la boutique d'apps de Home Assistant, menu **Dépôts**, ajoutez
`https://github.com/Code-and-Sorcery/home-assistant-honeypot`, puis installez **Honeypot**.

La suite (alertes, test, réglages) est dans la [documentation](honeypot/DOCS.md).

## Développement

| Commande | Vérifie |
|---|---|
| `honeypot/coverage.sh` | Format, lint, tests et couverture de 100 % des lignes et fonctions |
| `scripts/check-image.sh honeypot:test` | Taille, mémoire sous charge, abandon de root, AppArmor sous Linux |
| `scripts/check-homeassistant.sh honeypot:test` | Alertes, entités et blueprints dans un vrai Home Assistant |

Seul Docker est nécessaire. Image de test : `docker build -t honeypot:test honeypot`.

Pour publier : même version dans `honeypot/config.yaml`, `honeypot/Cargo.toml` et
`honeypot/CHANGELOG.md`, puis un tag `vX.Y.Z`.

## Plus tard, peut-être

Plusieurs capteurs et corrélation, faux login SSH complet, leurres SMB et RDP plus réalistes,
faux shell, intégration Home Assistant dédiée, blocage d'un appareil après validation, détection
réseau (ARP, DHCP, nouvel appareil) dans une app séparée.

Exclus par principe : contre-attaque, exposition sur Internet, enregistrement des mots de passe.

## Licence

[MIT](LICENSE)
