# Honeypot

## Mise en route

### 1. Recevoir les alertes

1. Importez le blueprint **Alerte** (bouton ci-dessous) et créez une automatisation.
2. Inventez un ID de webhook long et aléatoire (lettres, chiffres, `-`, `_`). Gardez-le secret.
3. Copiez le même ID dans l'onglet **Configuration** de l'app, champ *ID du webhook d'alerte*.
4. Pour un téléphone, *Action de notification* vaut `notify.mobile_app_` suivi du nom de l'appareil.

[![Importer le blueprint Alerte](https://my.home-assistant.io/badges/blueprint_import.svg)](https://my.home-assistant.io/redirect/blueprint_import/?blueprint_url=https%3A%2F%2Fgithub.com%2FCode-and-Sorcery%2Fhome-assistant-honeypot%2Fblob%2Fmain%2Fblueprints%2Fautomation%2Fhoneypot%2Falerte.yaml)

### 2. Tester

1. Démarrez l'app. Si elle refuse de démarrer, un port est sans doute déjà pris : voir plus bas.
2. Ouvrez `http://ADRESSE_DE_HOME_ASSISTANT` et tapez un **faux** identifiant.
3. Vous devez recevoir deux alertes : la connexion, puis la tentative d'identification.
4. Vérifiez que l'alerte montre bien l'adresse de l'appareil utilisé. Si elle indique une adresse
   interne à Home Assistant (`172.30.x.x`), l'adresse réelle est masquée : ouvrez un ticket.

Un ID de webhook erroné ne produit **aucune erreur** : Home Assistant répond pareil. D'où ce test.

### 3. Être prévenu d'une panne (conseillé)

Un honeypot en panne ressemble à un réseau sain. Le blueprint **Silence** prévient quand le signal
de vie s'arrête. Utilisez un second ID, différent du premier.

[![Importer le blueprint Silence](https://my.home-assistant.io/badges/blueprint_import.svg)](https://my.home-assistant.io/redirect/blueprint_import/?blueprint_url=https%3A%2F%2Fgithub.com%2FCode-and-Sorcery%2Fhome-assistant-honeypot%2Fblob%2Fmain%2Fblueprints%2Fautomation%2Fhoneypot%2Fsilence.yaml)

### 4. Capteurs et boutons (facultatif)

Installez l'app **Mosquitto broker** et l'intégration **MQTT**, puis redémarrez Honeypot. Un appareil
*Honeypot* apparaît : compteurs sur 24 h et 7 jours, dernière alerte, bouton de test.

MQTT ajoute aussi, en option dans le blueprint Alerte, deux boutons à la notification :
*Ignorer 1 h* et *Appareil connu*. Le [tableau de bord](https://github.com/Code-and-Sorcery/home-assistant-honeypot/blob/main/dashboard/honeypot.yaml)
et le blueprint **Résumé hebdomadaire** utilisent ces capteurs.

[![Importer le blueprint Résumé](https://my.home-assistant.io/badges/blueprint_import.svg)](https://my.home-assistant.io/redirect/blueprint_import/?blueprint_url=https%3A%2F%2Fgithub.com%2FCode-and-Sorcery%2Fhome-assistant-honeypot%2Fblob%2Fmain%2Fblueprints%2Fautomation%2Fhoneypot%2Fresume.yaml)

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

## Réglages utiles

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
- Avec MQTT, toute personne ayant accès à votre broker peut faire ignorer une adresse.
- Un leurre identique à un vrai service ne trompe pas un attaquant attentif. Peu importe : sa visite a
  déjà déclenché l'alerte.
