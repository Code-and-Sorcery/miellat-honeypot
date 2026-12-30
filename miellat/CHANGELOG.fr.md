# Journal des modifications

[English](CHANGELOG.md) · **Français**

## 0.7.0

- L'app s'appelle désormais **Miellat**, avec son logo. Tout est renommé : dépôt, app, entités
  (`miellat_...`), sujets MQTT (`miellat/...`) et blueprints. Supprimez l'ancienne app, puis installez celle-ci.
- Appareils ignorés présentés en tableau, avec une barre du temps restant. Le temps le plus long vient
  en premier, et les appareils ignorés pour toujours en dernier.
- Listes en pleine page : barre de titre plus claire, visible pendant le défilement, et numéros de page.
- Alertes par jour : la date figure sous chaque jour.
- Le bouton pour effacer les alertes n'apparaît que s'il y a quelque chose à effacer.

## 0.6.0

- Français et anglais : l'app, ses alertes et ses entités suivent la langue de Home Assistant. L'anglais
  sert pour les autres langues. Blueprints, tableau de bord et documentation dans les deux langues.
- Ignorer un appareil en le choisissant par son nom, pour 1 h, 24 h, 7 jours ou toujours.
- Le panneau affiche le nom des appareils quand Home Assistant le connaît.
- Dernières alertes et appareils ignorés en pleine page, 10 par page. Les 200 dernières alertes sont
  gardées, au lieu de 20.
- API documentée pour vos automatisations : événements, état, commandes et réponses.
- Mettre les alertes en pause (24 h au plus), depuis le panneau, un interrupteur ou une automatisation.
- Couper ou remettre chaque leurre avec un interrupteur.
- Une pause, un leurre coupé ou un effacement demandé par MQTT prévient le téléphone.
- Blueprint : un bouton de notification à vous, avec vos propres actions (blueprint à réimporter).
- Le capteur des appareils ignorés compte aussi ceux qui le sont pour un temps, et donne leur échéance.

## 0.5.0

- Une seule notion d'appareil ignoré, pour 1 heure ou pour toujours, au lieu de « connu » et « ignoré ».
- Panneau : ignorer un appareil depuis une alerte ou en tapant son adresse, voir la liste et réactiver
  chaque appareil.

## 0.4.0

- Panneau intégré : un interrupteur suffit pour l'afficher dans la barre latérale de Home Assistant.
  État, compteurs, alertes par jour, 20 dernières alertes et réglages, sans MQTT ni tableau de bord.
- Notifications simplifiées : une seule automatisation, où il suffit de choisir son téléphone. Guide
  pas à pas dans le panneau. Elle prévient aussi en cas de panne.
- Une alerte levée pendant un redémarrage de Home Assistant est renvoyée ensuite.
- Sans MQTT, l'app crée elle-même les ID de webhook. Les anciennes automatisations restent valables.
- Onglet Configuration allégé : les réglages rares sont masqués par défaut.
- Bouton pour effacer les alertes et les compteurs, sans réinstaller l'app.

## 0.3.0

Première version.

- Leurres web, FTP, Telnet, SSH, SMB, RDP, VNC, MySQL, Redis, MQTT, imprimante et RTSP.
- Profils NAS, caméra et imprimante, page web personnalisable, pages pièges.
- Trois niveaux de gravité, regroupement, détection de balayage et d'attaque répétée.
- Alertes par webhook, gardées tant que Home Assistant ne répond pas, et signal de vie.
- Entités MQTT, boutons de test et d'oubli, appareils ignorés ou connus.
- Blueprints Alerte, Silence et Résumé hebdomadaire, tableau de bord.
