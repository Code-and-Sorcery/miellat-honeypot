# API pour Home Assistant

[English](api.md) · **Français**

Le honeypot **informe**, Home Assistant **agit**. L'app n'a aucun droit sur votre maison : elle est faite
pour être attaquée. Vos automatisations, elles, peuvent tout faire à partir de ce qu'elle publie.

Tout passe par MQTT. Les messages sont en JSON.

| Sujet | Sens | Contenu |
|---|---|---|
| `honeypot/event` | app → Home Assistant | Chaque alerte |
| `honeypot/state` | app → Home Assistant | L'état complet, conservé par le serveur MQTT |
| `honeypot/status` | app → Home Assistant | `online` ou `offline` |
| `honeypot/command` | Home Assistant → app | Une commande |
| `honeypot/result` | app → Home Assistant | La réponse à chaque commande |

`honeypot/notify` est réservé au blueprint **Honeypot** : ne vous en servez pas.

## Alertes

L'entité `event.honeypot_alert` porte les mêmes champs que `honeypot/event`.

| Champ | Contenu |
|---|---|
| `event_type` | `connection`, `login_attempt`, `trap_path`, `brute_force`, `port_scan`, `setting` ou `test` |
| `severity` | `low`, `high`, `critical`, `info` (réglage modifié) ou `test` |
| `service` | Le leurre : `http`, `ftp`, `telnet`, `ssh`, `smb`, `rdp`, `vnc`, `mysql`, `redis`, `mqtt`, `printer`, `rtsp`, ou `null` |
| `ip` | Adresse de l'appareil, ou `null` |
| `username` | Identifiant essayé, ou `null`. Le mot de passe n'est jamais gardé |
| `detail` | Précision, comme la page demandée, ou `null` |
| `grouped` | Nombre d'événements semblables regroupés depuis l'alerte précédente |
| `masked` | `true` si l'adresse est interne à Home Assistant : la vraie est peut-être masquée |
| `timestamp` | Date et heure, en UTC |
| `title`, `message` | Textes prêts à afficher |

`username` et `detail` viennent de l'attaquant. Ils sont nettoyés, mais ne les utilisez jamais dans une
commande système. Filtrez toujours sur `severity`, sinon un simple test déclenchera votre sirène.

## Commandes

À publier sur `honeypot/command`, **sans** l'option « retain ».

| Commande | Effet |
|---|---|
| `{"action": "test"}` | Envoie une alerte de test |
| `{"action": "ignore", "ip": "192.168.1.20", "minutes": 60}` | Ignore un appareil, de 1 minute à 7 jours |
| `{"action": "ignore_always", "ip": "192.168.1.20"}` | L'ignore pour toujours |
| `{"action": "watch", "ip": "192.168.1.20"}` | Réactive ses alertes |
| `{"action": "forget"}` | Réactive les alertes de tous les appareils |
| `{"action": "pause", "minutes": 60}` | Suspend toutes les alertes, 24 h au plus |
| `{"action": "resume"}` | Met fin à la pause |
| `{"action": "decoy", "service": "ftp", "on": false}` | Coupe un leurre, ou le remet avec `true` |
| `{"action": "clear"}` | Efface les alertes et les compteurs, définitivement |

Une durée hors limites est ramenée à la plus proche. Les adresses du réglage *Adresses ignorées* ne se
changent que dans la configuration de l'app.

### Réponses

Chaque commande reçoit une réponse sur `honeypot/result`. Ajoutez un champ `request` de votre choix pour
reconnaître la vôtre :

```json
{"action": "pause", "request": "ma-demande", "ok": true, "error": null}
```

Si `ok` vaut `false`, `error` dit pourquoi, en anglais.

### Ce qui prévient le téléphone

Quiconque accède à votre serveur MQTT peut envoyer ces commandes. Une pause, un leurre coupé et un
effacement envoient donc une alerte `setting`, que le blueprint transmet quelle que soit la gravité
choisie. Ignorer un appareil n'envoie rien, mais il apparaît dans le panneau.

## État

`honeypot/state` contient notamment :

| Champ | Contenu |
|---|---|
| `api` | Version de cette API, `1` aujourd'hui |
| `language` | Langue des textes : `fr` ou `en` |
| `alerts_24h`, `alerts_7d`, `total` | Compteurs |
| `services` | Nombre d'alertes par leurre |
| `decoys` | Leurres actifs : `{"ftp": true, ...}` |
| `ignored` | Appareils ignorés : `[{"ip": "192.168.1.20", "until": "..."}]`, `until` à `null` pour toujours |
| `paused_until` | Fin de la pause, ou `null` |
| `last` | Dernière alerte |

De nouveaux champs peuvent apparaître à tout moment. `api` ne change que si une automatisation existante
risque de ne plus fonctionner.

## Entités

| Entité | Rôle |
|---|---|
| `event.honeypot_alert` | Chaque alerte |
| `binary_sensor.honeypot_running` | L'app fonctionne |
| `switch.honeypot_pause` | Pause d'une heure |
| `switch.honeypot_decoy_<leurre>` | Un leurre |
| `sensor.honeypot_known_devices` | Nombre d'appareils ignorés, liste en attribut |
| `sensor.honeypot_alerts_24h`, `_alerts_7d`, `_alerts_<leurre>` | Compteurs |
| `sensor.honeypot_last_alert`, `_last_ip`, `_last_severity` | Dernière alerte |
| `button.honeypot_test`, `_forget`, `_clear` | Test, réactiver tous les appareils, effacer |

*Effacer* et les leurres dont le port est fermé d'origine sont désactivés : activez-les dans la page de
l'appareil **Honeypot**.

## Exemples

Agir quand une attaque est sérieuse :

```yaml
triggers:
  - trigger: mqtt
    topic: honeypot/event
conditions:
  - "{{ trigger.payload_json.severity == 'critical' }}"
actions:
  - action: light.turn_on
    target:
      entity_id: light.salon
    data:
      color_name: red
```

Ignorer un scanner réseau le temps de son passage :

```yaml
actions:
  - action: mqtt.publish
    data:
      topic: honeypot/command
      payload: '{"action": "ignore", "ip": "192.168.1.20", "minutes": 30}'
```

Ajouter un bouton « Prévenir la maison » aux notifications : dans l'automatisation **Honeypot**, ouvrez
**Options**, remplissez **Bouton à vous**, puis choisissez ses actions. Les variables `ip` et `device` y
sont utilisables.
