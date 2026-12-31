<p align="right"><a href="README.md">English</a> · <b>Français</b></p>

<p align="center"><img alt="" src="docs/images/logo.svg" width="112"></p>

<h1 align="center">Miellat</h1>

<p align="center">
  <b>Un honeypot, ou piège à intrus, pour votre réseau domestique, dans Home Assistant.</b><br>
  De faux services que personne n'a de raison de toucher. Quelqu'un y touche ? Vous êtes prévenu.
</p>

<p align="center"><sub>Le miellat est un « miel » qui ne vient pas des fleurs, et qui attire quand même les insectes.</sub></p>

<p align="center">
  <a href="https://github.com/Code-and-Sorcery/miellat-honeypot/actions/workflows/ci.yaml"><img alt="CI" src="https://github.com/Code-and-Sorcery/miellat-honeypot/actions/workflows/ci.yaml/badge.svg"></a>
  <a href="LICENSE"><img alt="Licence MIT" src="https://img.shields.io/badge/licence-MIT-blue"></a>
  <img alt="Architectures : aarch64 et amd64" src="https://img.shields.io/badge/arch-aarch64%20%7C%20amd64-blue">
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/panneau-sombre.webp">
    <img alt="L'accueil du panneau pendant une attaque : ce qui s'est passé, que faire, et le résumé des autres onglets" src="docs/images/panneau-clair.webp" width="820">
  </picture>
  <br><sub>Le panneau intégré, avec des données fictives.</sub>
</p>

## Comment ça marche

1. L'app ouvre de **faux services** sur votre réseau : NAS, FTP, Telnet, et vingt et un autres au choix.
2. Un appareil infecté ou un intrus explore le réseau et **tombe dessus**.
3. Vous recevez **une notification** avec l'adresse de l'appareil et ce qu'il a tenté.

| Ce que voit l'intrus | Ce que vous voyez |
|:---:|:---:|
| <img alt="Fausse page de connexion d'un NAS" src="docs/images/leurre.webp" width="400"> | <img alt="Le panneau sur un téléphone" src="docs/images/telephone.webp" width="240"> |

## Points forts

- **Panneau intégré** : un interrupteur pour l'afficher dans le menu, aucun tableau de bord à créer.
- **Simple à régler** : un guide en trois étapes, aucun ID à inventer ni fichier à modifier.
- **En français et en anglais** : l'app suit la langue de Home Assistant.
- **Alertes utiles** : trois niveaux de gravité, événements similaires regroupés, détection des
  balayages et des attaques répétées, et un conseil simple sur la marche à suivre.
- **Scan du réseau** : trouve les services laissés ouverts sur vos appareils, et dit quoi corriger.
- **Isoler un appareil** : un bouton, votre routeur ou une prise s'en charge, et tout est rétabli à l'heure dite.
- **Mot de passe piège** : un faux mot de passe laissé en évidence. Qui s'en sert se trahit.
- **Votre maison réagit** : lampes en rouge, sirène, annonce vocale, image de caméra. Choisissez vos
  appareils dans une liste, quelle que soit leur marque.
- **Vous gardez la main** : mettez les alertes en pause, coupez un leurre, ou ignorez un appareil en le
  choisissant par son nom, pour une heure ou pour toujours.
- **Fait pour vos automatisations** : chaque alerte peut déclencher vos actions, un bouton à vous
  s'ajoute aux notifications, et une [API documentée](docs/api.fr.md) commande le reste.
- **Minuscule** : image d'environ 0,8 Mo, environ 1 Mo de mémoire. Un Home Assistant Green suffit largement.
- **Peu de droits** : l'app n'a pas accès à l'API de Home Assistant. Pas de root, pas de shell, profil
  AppArmor. Le panneau, dans votre navigateur, lui transmet seulement la langue, l'adresse de votre réseau, et
  le nom, l'IP et la MAC de vos appareils. L'app ne peut rien commander : elle demande, vous choisissez qui agit.
- **Discrète avec vos données** : les mots de passe tapés ne sont jamais enregistrés ni envoyés.
- **Rien ne sort de chez vous** : aucun service externe, aucune télémétrie. Seules les notifications
  passent par l'app mobile de Home Assistant.

> [!WARNING]
> **N'exposez jamais ce honeypot sur Internet.** Aucune redirection de port sur votre box ou votre
> routeur : il est fait pour surveiller l'intérieur de votre réseau.

## Installation

Il faut une installation de Home Assistant avec des apps (Home Assistant OS), en version 2025.10 ou plus.

**1. Ajoutez le dépôt**, puis installez **Miellat** depuis la boutique d'apps.

[![Ajouter le dépôt](https://my.home-assistant.io/badges/supervisor_add_addon_repository.svg)](https://my.home-assistant.io/redirect/supervisor_add_addon_repository/?repository_url=https%3A%2F%2Fgithub.com%2FCode-and-Sorcery%2Fmiellat-honeypot)

**2. Démarrez l'app** et activez **Afficher dans la barre latérale**. Le panneau est prêt.

**3. Suivez le guide du panneau** pour recevoir les alertes : importez l'automatisation, choisissez
votre téléphone, envoyez un test. Il utilise MQTT ; sans MQTT, il propose une autre voie.

<img alt="Le guide du panneau, en trois étapes" src="docs/images/guide.webp" width="620">

<details>
<summary>Le bouton ne fonctionne pas ?</summary>

Dans la boutique d'apps de Home Assistant, menu **Dépôts**, ajoutez
`https://github.com/Code-and-Sorcery/miellat-honeypot`.
</details>

## Les leurres

| Actifs dès l'installation | Au choix |
|---|---|
| Page web de NAS, FTP, Telnet | SSH, SMB, RDP, VNC, MySQL, Redis, MQTT, imprimante, caméra RTSP |

La page web peut aussi imiter une caméra ou une imprimante, ou être remplacée par la vôtre.

## Ce qu'il ne fait pas

- Il ne bloque rien **de lui-même** : isoler un appareil demande votre accord, et une action que vous choisissez.
- Il ne lit pas le trafic du réseau. Il voit ce qui touche ses leurres, et ce qui répond à son scan.

Détails, réglages et limites : [documentation](miellat/DOCS.fr.md). Pour vos automatisations : [API](docs/api.fr.md).

## Développement

| Commande | Vérifie |
|---|---|
| `miellat/coverage.sh` | Format, lint, tests et couverture de 100 % des lignes et fonctions |
| `scripts/check-image.sh miellat:test` | Taille, mémoire sous charge, abandon de root, AppArmor sous Linux |
| `scripts/check-homeassistant.sh miellat:test` | Alertes, entités et blueprints dans un vrai Home Assistant |

Les blueprints et le tableau de bord en anglais viennent de `python3 scripts/translate.py` : modifiez les
fichiers français, puis relancez-le. La documentation se traduit à la main (`.fr.md` pour le français).

Seul Docker est nécessaire. Image de test : `docker build -t miellat:test miellat`.

Pour publier : même version dans `miellat/config.yaml`, `miellat/Cargo.toml` et
`miellat/CHANGELOG.md` (et sa version française), puis un tag `vX.Y.Z`.

## Plus tard, peut-être

Plusieurs capteurs et corrélation, faux login SSH complet, leurres SMB et RDP plus réalistes,
faux shell, intégration Home Assistant dédiée.

Exclus par principe : contre-attaque, exposition sur Internet, enregistrement des mots de passe.

## Licence

[MIT](LICENSE)
