# API pour Home Assistant

[English](api.md) · **Français**

Le honeypot **informe**, Home Assistant **agit**. L'app n'a aucun droit sur votre maison : elle est faite
pour être attaquée. Vos automatisations, elles, peuvent tout faire à partir de ce qu'elle publie.

Tout passe par MQTT. Les messages sont en JSON.

| Sujet | Sens | Contenu |
|---|---|---|
| `miellat/event` | app → Home Assistant | Chaque alerte |
| `miellat/state` | app → Home Assistant | L'état complet, conservé par le serveur MQTT |
| `miellat/status` | app → Home Assistant | `online` ou `offline` |
| `miellat/command` | Home Assistant → app | Une commande |
| `miellat/result` | app → Home Assistant | La réponse à chaque commande |

`miellat/notify` et `miellat/isolate` sont réservés aux blueprints de Miellat : ne vous en servez pas.

## Alertes

L'entité `event.miellat_alert` porte les mêmes champs que `miellat/event`.

| Champ | Contenu |
|---|---|
| `event_type` | `connection`, `login_attempt`, `trap_path`, `brute_force`, `port_scan`, `bait_login` (mot de passe piège utilisé), `trap_link` (lien piège ouvert), `intrusion` (un intrus croit être entré), `malware` (installation tentée), `tool` (outil d'attaque reconnu), `web_attack`, `slow_scan` (exploration sur une journée), `spread` (même identifiant depuis plusieurs appareils), `fault` (leurre en panne), `new_device` (nouvel appareil trouvé par le scan), `isolation` (isolement automatique demandé), `setting` ou `test` |
| `severity` | `low`, `high`, `critical`, `info` (réglage modifié, leurre en panne, nouvel appareil) ou `test` |
| `service` | Le leurre : `http`, `ftp`, `telnet`, `ssh`, `smb`, `rdp`, `vnc`, `mysql`, `redis`, `mqtt`, `printer`, `rtsp`, `postgres`, `mongodb`, `elastic`, `docker`, `smtp`, `sip`, `modbus`, `custom1`, `custom2`, `snmp`, `tftp`, `ntp`, ou `null` |
| `ip` | Adresse de l'appareil, ou `null` |
| `username` | Identifiant essayé, ou `null`. Le mot de passe n'est jamais gardé |
| `detail` | Précision, comme la page demandée, ou `null` |
| `grouped` | Nombre d'événements semblables regroupés depuis l'alerte précédente |
| `masked` | `true` si l'adresse est interne à Home Assistant : la vraie est peut-être masquée |
| `timestamp` | Date et heure, en UTC |
| `title`, `message` | Textes prêts à afficher |
| `advice` | Conseil prêt à afficher, ou `null` |
| `tool` | Logiciel reconnu sur cet appareil, comme `Nmap` ou `curl`, ou `null` |
| `returning` | `true` si l'appareil a déjà été signalé pour un fait grave : la gravité monte d'un cran |
| `incident` | `id`, nombre d'`alerts` et `text` résumant les alertes du même appareil, tant que 30 minutes ne les séparent pas |
| `seal` | Empreinte SHA-256 de cette alerte et de toutes les précédentes. Gardée ailleurs, elle prouve que l'historique n'a pas changé |
| `technique` | Technique MITRE ATT&CK, comme `T1046`, ou `null` |

`username` et `detail` viennent de l'attaquant. Ils sont nettoyés, mais ne les utilisez jamais dans une
commande système. Filtrez toujours sur `severity`, sinon un simple test déclenchera votre sirène.

## Commandes

À publier sur `miellat/command`, **sans** l'option « retain ».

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
| `{"action": "all_decoys"}` | Active tous les leurres |
| `{"action": "trap", "name": "Note sur le NAS"}` | Crée un piège, visible dans le panneau |
| `{"action": "untrap", "name": "Note sur le NAS"}` | Supprime un piège |
| `{"action": "scan"}` | Lance un scan du réseau |
| `{"action": "nightly", "on": true}` | Scan chaque nuit |
| `{"action": "tell_new", "on": true}` | Prévient des nouveaux appareils |
| `{"action": "restore", "ip": "192.168.1.20"}` | Rétablit un appareil isolé |
| `{"action": "clear"}` | Efface les alertes et les compteurs, définitivement |

Une durée hors limites est ramenée à la plus proche. Les adresses du réglage *Adresses ignorées* ne se
changent que dans la configuration de l'app.

Isoler un appareil, le protéger, le déclarer normal ou ne plus se voir proposer les notifications ne se fait que
depuis le panneau.

### Réponses

Chaque commande reçoit une réponse sur `miellat/result`. Ajoutez un champ `request` de votre choix pour
reconnaître la vôtre :

```json
{"action": "pause", "request": "ma-demande", "ok": true, "error": null}
```

Si `ok` vaut `false`, `error` dit pourquoi, en anglais.

### Ce qui prévient le téléphone

Quiconque accède à votre serveur MQTT peut envoyer ces commandes. Une pause, un leurre coupé, un
piège supprimé, un appareil rétabli et un effacement envoient donc une alerte `setting`, que le blueprint transmet quelle que soit la gravité
choisie. Ignorer un appareil n'envoie rien, mais il apparaît dans le panneau.

## État

`miellat/state` contient notamment :

| Champ | Contenu |
|---|---|
| `api` | Version de cette API, `1` aujourd'hui |
| `language` | Langue des textes : `fr` ou `en` |
| `threat` | Niveau de menace : `calm`, `suspicious` ou `attack` |
| `alerts_24h`, `alerts_7d`, `total` | Compteurs |
| `services` | Nombre d'alertes par leurre |
| `decoys` | Leurres actifs : `{"ftp": true, ...}` |
| `ignored` | Appareils ignorés : `[{"ip": "192.168.1.20", "until": "..."}]`, `until` à `null` pour toujours |
| `paused_until` | Fin de la pause, ou `null` |
| `broken` | Leurres qui ne répondent plus |
| `to_check` | Nombre d'appareils à vérifier après un scan |
| `isolated` | Adresses des appareils isolés, ou en passe de l'être |
| `last` | Dernière alerte |

De nouveaux champs peuvent apparaître à tout moment. `api` ne change que si une automatisation existante
risque de ne plus fonctionner.

## Entités

| Entité | Rôle |
|---|---|
| `event.miellat_alert` | Chaque alerte |
| `sensor.miellat_threat` | Niveau de menace |
| `binary_sensor.miellat_running` | L'app fonctionne |
| `switch.miellat_pause` | Pause d'une heure |
| `switch.miellat_decoy_<leurre>` | Un leurre |
| `sensor.miellat_to_check` | Nombre d'appareils à vérifier après un scan |
| `sensor.miellat_known_devices` | Nombre d'appareils ignorés, liste en attribut |
| `sensor.miellat_alerts_24h`, `_alerts_7d`, `_alerts_<leurre>` | Compteurs |
| `sensor.miellat_last_alert`, `_last_ip`, `_last_severity` | Dernière alerte |
| `button.miellat_test`, `_forget`, `_clear` | Test, réactiver tous les appareils, effacer |

*Effacer* et les leurres dont le port est fermé d'origine sont désactivés : activez-les dans la page de
l'appareil **Miellat**.

### Niveau de menace

| Valeur | Quand |
|---|---|
| `calm` | Aucun leurre touché depuis 30 minutes |
| `suspicious` | Un leurre vient d'être touché |
| `attack` | Une alerte critique vient d'arriver |

Le niveau monte aussitôt. Après une attaque, il redescend à `suspicious` au bout de 30 minutes sans autre
alerte critique, puis à `calm`. Effacer les alertes le ramène à `calm`.

## Exemples

Éteindre la télévision et allumer dehors pendant une attaque :

```yaml
triggers:
  - trigger: state
    entity_id: sensor.miellat_threat
    to: attack
actions:
  - action: media_player.turn_off
    target:
      entity_id: media_player.salon
  - action: light.turn_on
    target:
      entity_id: light.jardin
```

Agir quand une attaque est sérieuse :

```yaml
triggers:
  - trigger: mqtt
    topic: miellat/event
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
      topic: miellat/command
      payload: '{"action": "ignore", "ip": "192.168.1.20", "minutes": 30}'
```

Ajouter un bouton « Prévenir la maison » aux notifications : dans l'automatisation **Miellat**, ouvrez
**Options**, remplissez **Bouton à vous**, puis choisissez ses actions. Les variables `ip` et `device` y
sont utilisables.
