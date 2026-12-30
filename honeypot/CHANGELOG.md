# Changelog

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
