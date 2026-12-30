# Honeypot

[English](DOCS.md) · **Français**

## Mise en route

### 1. Afficher le panneau

Démarrez l'app puis, dans l'onglet **Info**, activez **Afficher dans la barre latérale**. *Honeypot*
apparaît dans le menu. Seuls les administrateurs de Home Assistant voient ce panneau.

Si l'app refuse de démarrer, un port est sans doute déjà pris : voir *Leurres* plus bas.

### 2. Recevoir les alertes

Ouvrez le panneau et suivez le guide : importer l'automatisation, choisir votre téléphone, envoyer un
test. Il disparaît quand tout fonctionne. Aucun ID à inventer, aucun nom technique à taper.

Cette unique automatisation prévient aussi quand le honeypot s'arrête (un honeypot en panne ressemble
à un réseau sain) et ajoute deux boutons aux notifications : *Ignorer 1 h* et *Toujours ignorer*. Une
alerte levée pendant un redémarrage de Home Assistant est renvoyée ensuite.

Il faut l'app **Mosquitto broker** et l'intégration **MQTT** ; le guide le signale si elles manquent.
Vous pouvez choisir plusieurs téléphones. Si votre automatisation date d'avant cette possibilité,
réimportez le blueprint (menu de *Honeypot* dans la liste des blueprints), puis supprimez-la et
recréez-la. Sans cela, elle continue de prévenir son unique téléphone.

### 3. Vérifier avec un vrai appareil

1. Ouvrez `http://ADRESSE_DE_HOME_ASSISTANT` et tapez un **faux** identifiant.
2. Vous devez recevoir deux alertes : la connexion, puis la tentative d'identification.
3. Vérifiez que l'alerte montre bien l'adresse de l'appareil utilisé. Si elle indique une adresse
   interne à Home Assistant (`172.30.x.x`), l'adresse réelle est masquée : ouvrez un ticket.

### Sans MQTT

Dans le guide, choisissez **Continuer sans MQTT**. L'app crée deux ID secrets, à copier dans deux
automatisations : [Alerte](https://my.home-assistant.io/redirect/blueprint_import/?blueprint_url=https%3A%2F%2Fgithub.com%2FCode-and-Sorcery%2Fhome-assistant-honeypot%2Fblob%2Fmain%2Fblueprints%2Fautomation%2Fhoneypot%2Falerte.yaml) et [Silence](https://my.home-assistant.io/redirect/blueprint_import/?blueprint_url=https%3A%2F%2Fgithub.com%2FCode-and-Sorcery%2Fhome-assistant-honeypot%2Fblob%2Fmain%2Fblueprints%2Fautomation%2Fhoneypot%2Fsilence.yaml).
Un ID erroné ne produit **aucune erreur** : envoyez toujours un test.

### Capteurs et résumé hebdomadaire (facultatif)

Avec MQTT, un appareil *Honeypot* apparaît aussi dans Home Assistant : compteurs sur 24 h et 7 jours,
dernière alerte, bouton de test. Un [tableau de bord](https://github.com/Code-and-Sorcery/home-assistant-honeypot/blob/main/dashboard/honeypot.yaml)
à coller dans vos propres pages et le blueprint **Résumé hebdomadaire** utilisent ces capteurs.

[![Importer le blueprint Résumé](https://my.home-assistant.io/badges/blueprint_import.svg)](https://my.home-assistant.io/redirect/blueprint_import/?blueprint_url=https%3A%2F%2Fgithub.com%2FCode-and-Sorcery%2Fhome-assistant-honeypot%2Fblob%2Fmain%2Fblueprints%2Fautomation%2Fhoneypot%2Fresume.yaml)

### Depuis une version antérieure à la 0.4

Vos automatisations *Alerte* et *Silence* continuent de fonctionner. Pour passer à la nouvelle : videz
les deux ID de webhook dans l'onglet **Configuration**, redémarrez l'app, supprimez les deux anciennes
automatisations, puis suivez le guide du panneau.

## Leurres

Un leurre est actif quand un port lui est attribué dans **Configuration > Réseau**. Page web, FTP et
Telnet le sont par défaut. Pour les autres, saisissez le port habituel :

| Leurre | Port habituel | À savoir |
|---|---|---|
| Page web | 80 | Page de connexion et pages pièges (`/admin`, `/backup.zip`...) |
| FTP, Telnet | 21, 23 | Fausse identification |
| SSH | 22 | Déjà pris si l'app *Terminal & SSH* utilise ce port |
| SMB | 445 | Déjà pris si l'app *Samba* est installée |
| MQTT | 1883 | Déjà pris si l'app *Mosquitto* est installée |
| RDP, VNC | 3389, 5900 | Détection de connexion |
| MySQL, Redis | 3306, 6379 | Détection de connexion |
| Imprimante, caméra RTSP | 9100, 554 | Détection de connexion |

## Gravité des alertes

| Niveau | Quand |
|---|---|
| `low` | Simple connexion à un leurre |
| `high` | Tentative d'identification ou page piège consultée |
| `critical` | 5 tentatives en une minute, ou 3 leurres touchés en une minute |

Les événements similaires d'une même adresse sont regroupés pendant 5 minutes (réglable). Une gravité
plus forte déclenche toujours une nouvelle alerte.

## Appareils ignorés

Un appareil ignoré ne déclenche plus d'alerte, quoi qu'il fasse. La plupart du temps, il n'y a rien à
ignorer : c'est utile si l'un de vos appareils, un scanner réseau par exemple, donne de fausses alertes.

| Depuis | Comment | Durée |
|---|---|---|
| Une notification | *Ignorer 1 h* ou *Toujours ignorer* | Au choix |
| Le panneau, *Dernières alertes* | **Ignorer** sur l'alerte | 1 h ou toujours |
| Le panneau, *Appareils ignorés* | **Ajouter un appareil**, choisi par son nom ou son adresse | De 1 h à 7 jours, ou toujours |
| L'onglet Configuration | *Adresses ignorées* | Tant que l'adresse y figure |

Les noms viennent des intégrations de Home Assistant, celle de votre routeur par exemple. Sans elles, tapez
l'adresse IP. Une durée limitée s'arrête aussi au redémarrage de l'app. Dans le panneau, **Réactiver** annule. L'app
retient l'**adresse**, pas l'appareil : réservez-lui une adresse fixe dans votre routeur avant de
l'ignorer pour toujours.

## Automatiser

Tout ce que fait le honeypot peut déclencher vos automatisations, et tout peut se commander depuis
Home Assistant : pause, leurres, appareils ignorés. Le plus simple passe par les entités et par les
options du blueprint **Honeypot** (*Actions en plus*, *Bouton à vous*). Pour aller plus loin :
[documentation de l'API](https://github.com/Code-and-Sorcery/home-assistant-honeypot/blob/main/docs/api.fr.md).

Une **pause** ne garde aucune trace de ce qui se passe, et s'arrête au redémarrage de l'app. Un leurre
**coupé** le reste ; son port accepte encore les connexions, mais raccroche aussitôt.

## Réglages utiles

Les réglages rares sont masqués : activez **Afficher les options de configuration facultatives
inutilisées** dans l'onglet **Configuration**.

- **Langue** : `auto` suit celle de Home Assistant, lue à l'ouverture du panneau. L'anglais sert pour les
  autres langues que le français. Choisissez `fr` ou `en` pour l'imposer.
- **Adresses ignorées** : pour un scanner réseau à vous, par exemple. Restez précis : tout ce qui est
  ignoré devient invisible.
- **Page web personnalisée** : placez un fichier `index.html` (256 Ko au plus) dans le dossier de
  configuration de l'app. Le champ d'identifiant du formulaire doit s'appeler `username`.
- **URL de Home Assistant** : à changer si vous n'utilisez pas le port 8123. Les adresses `https://`
  ne sont pas prises en charge ; dans ce cas, utilisez les entités MQTT.

## Limites

- Le honeypot **détecte**, il ne bloque rien.
- Il tourne sur la même machine que Home Assistant. L'isolation est forte, pas absolue.
- Il ne voit que ce qui touche ses leurres, pas le reste du réseau.
- Avec MQTT, toute personne ayant accès à votre broker peut faire ignorer un appareil.
- Un leurre identique à un vrai service ne trompe pas un attaquant attentif. Peu importe : sa visite a
  déjà déclenché l'alerte.
