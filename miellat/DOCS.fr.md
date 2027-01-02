# Miellat

[English](DOCS.md) · **Français**

## Mise en route

### 1. Afficher le panneau

Démarrez l'app puis, dans l'onglet **Info**, activez **Afficher dans la barre latérale**. *Miellat*
apparaît dans le menu. Seuls les administrateurs de Home Assistant voient ce panneau.

Si l'app refuse de démarrer, un port est sans doute déjà pris : voir *Leurres* plus bas.

### 2. Recevoir les alertes

Le panneau a quatre onglets : l'accueil, qui dit si tout est calme ou ce qui se passe, les appareils avec leurs
alertes, les pièges et les réglages. Ouvrez-le et suivez le guide : importer l'automatisation, choisir votre téléphone,
envoyer un test. Il disparaît quand tout fonctionne. Aucun ID à inventer, aucun nom technique à taper.

Si vous ne voulez pas de notifications, **Masquer l'aide aux notifications**, dans l'onglet **Réglages**, masque ce
guide. Ce n'est pas recommandé : vous ne verriez une attaque qu'en ouvrant le panneau.

Cette unique automatisation prévient aussi quand le honeypot s'arrête (un honeypot en panne ressemble
à un réseau sain) et ajoute deux boutons aux notifications : *Ignorer 1 h* et *Toujours ignorer*. Une
alerte levée pendant un redémarrage de Home Assistant est renvoyée ensuite.

Il faut l'app **Mosquitto broker** et l'intégration **MQTT** ; le guide le signale si elles manquent.
Vous pouvez choisir plusieurs téléphones. Si votre automatisation date d'avant cette possibilité,
réimportez le blueprint (menu de *Miellat* dans la liste des blueprints), puis supprimez-la et
recréez-la. Sans cela, elle continue de prévenir son unique téléphone.

### 3. Vérifier avec un vrai appareil

1. Ouvrez `http://ADRESSE_DE_HOME_ASSISTANT` et tapez un **faux** identifiant.
2. Vous devez recevoir deux alertes : la connexion, puis la tentative d'identification.
3. Vérifiez que l'alerte montre bien l'adresse de l'appareil utilisé. Si elle indique une adresse
   interne à Home Assistant (`172.30.x.x`), l'adresse réelle est masquée : ouvrez un ticket.

### Sans MQTT

Dans le guide, choisissez **Continuer sans MQTT**. L'app crée deux ID secrets, à copier dans deux
automatisations : [Alerte](https://my.home-assistant.io/redirect/blueprint_import/?blueprint_url=https%3A%2F%2Fgithub.com%2FCode-and-Sorcery%2Fmiellat-honeypot%2Fblob%2Fmain%2Fblueprints%2Fautomation%2Fmiellat%2Falerte.yaml) et [Silence](https://my.home-assistant.io/redirect/blueprint_import/?blueprint_url=https%3A%2F%2Fgithub.com%2FCode-and-Sorcery%2Fmiellat-honeypot%2Fblob%2Fmain%2Fblueprints%2Fautomation%2Fmiellat%2Fsilence.yaml).
Un ID erroné ne produit **aucune erreur** : envoyez toujours un test.

### Capteurs et résumé hebdomadaire (facultatif)

Avec MQTT, un appareil *Miellat* apparaît aussi dans Home Assistant : compteurs sur 24 h et 7 jours,
dernière alerte, bouton de test. Un [tableau de bord](https://github.com/Code-and-Sorcery/miellat-honeypot/blob/main/dashboard/miellat.yaml)
à coller dans vos propres pages et le blueprint **Résumé hebdomadaire** utilisent ces capteurs.

[![Importer le blueprint Résumé](https://my.home-assistant.io/badges/blueprint_import.svg)](https://my.home-assistant.io/redirect/blueprint_import/?blueprint_url=https%3A%2F%2Fgithub.com%2FCode-and-Sorcery%2Fmiellat-honeypot%2Fblob%2Fmain%2Fblueprints%2Fautomation%2Fmiellat%2Fresume.yaml)

### Depuis une version antérieure à la 0.4

Vos automatisations *Alerte* et *Silence* continuent de fonctionner. Pour passer à la nouvelle : videz
les deux ID de webhook dans l'onglet **Configuration**, redémarrez l'app, supprimez les deux anciennes
automatisations, puis suivez le guide du panneau.

## Notifications

La cloche, en haut à droite du panneau, liste tout ce que Miellat a envoyé, jour par jour : les alertes, mais aussi
les nouveaux appareils, les isolements automatiques, les réglages modifiés et les tests. Les nouvelles sont sur fond
bleu, et la cloche en affiche le nombre. Appuyez sur une ligne pour ouvrir ce qu'elle concerne.

*En attente de Home Assistant* signale un envoi resté sans réponse depuis deux minutes ; l'app réessaie seule. Miellat
sait ce que Home Assistant a reçu, pas ce que le téléphone a affiché : une alerte sous la gravité choisie dans
l'automatisation est aussi dans la liste. Dans **Réglages**, *Données enregistrées*,
**Effacer les alertes** vide la liste.

L'onglet **Activité** de la cloche garde les 200 dernières actions : appareils isolés, rétablis ou ignorés, scans,
pauses, leurres, pièges et réglages. Chaque ligne dit si l'action vient du panneau, de Home Assistant ou de Miellat,
mais pas de quelle personne. Rien n'est envoyé au téléphone, et **Effacer les alertes** ne vide pas cette liste.

## Leurres

Un leurre est actif quand un port lui est attribué dans **Configuration > Réseau**. Page web, FTP et
Telnet le sont par défaut. Pour les autres, saisissez le port habituel :

| Leurre | Port habituel | À savoir |
|---|---|---|
| Page web | 80 | Page de connexion et pages pièges (`/admin`, `/backup.zip`...) |
| FTP, Telnet | 21, 23 | Fausse identification |
| SSH | 22 | Déjà pris si l'app *Terminal & SSH* utilise ce port |
| SMB | 445 | Relève l'utilisateur et l'ordinateur. Déjà pris si l'app *Samba* est installée |
| MQTT | 1883 | Déjà pris si l'app *Mosquitto* est installée |
| RDP, VNC | 3389, 5900 | Détection de connexion |
| MySQL, Redis | 3306, 6379 | Détection de connexion |
| Imprimante, caméra RTSP | 9100, 554 | Détection de connexion |
| PostgreSQL, MongoDB, Elasticsearch | 5432, 27017, 9200 | Bases de données |
| Docker | 2375 | Toute tentative de prise de contrôle est critique |
| SMTP, SIP | 25, 5060 | Serveur de courrier, téléphonie |
| Modbus | 502 | Automates et onduleurs |
| SNMP, TFTP, NTP | 161, 69, 123 (UDP) | Ne répondent jamais : l'adresse d'un message UDP peut être imitée |
| Personnalisé 1 et 2 | Au choix | Textes à écrire dans *Leurres personnalisés* |

## Gravité des alertes

| Niveau | Quand |
|---|---|
| `low` | Simple connexion à un leurre |
| `high` | Tentative d'identification, page piège, outil d'attaque, ou 3 leurres touchés en une journée |
| `critical` | 5 tentatives en une minute, 3 leurres en une minute, attaque web, piège utilisé, ou même identifiant depuis plusieurs appareils |

Les événements similaires d'une même adresse sont regroupés pendant 5 minutes (réglable). Une gravité
plus forte déclenche toujours une nouvelle alerte.

## Appareils ignorés

Un appareil ignoré ne déclenche plus d'alerte, quoi qu'il fasse. La plupart du temps, il n'y a rien à
ignorer : c'est utile si l'un de vos appareils, un scanner réseau par exemple, donne de fausses alertes.

| Depuis | Comment | Durée |
|---|---|---|
| Une notification | *Ignorer 1 h* ou *Toujours ignorer* | Au choix |
| Le panneau, *Appareils* | **Ignorer** sur la fiche | De 1 h à 7 jours, ou toujours |
| Le panneau, *Appareils*, filtre *Ignorés* | **Ignorer un appareil**, choisi par son nom ou son adresse | De 1 h à 7 jours, ou toujours |
| L'onglet Configuration | *Adresses ignorées* | Tant que l'adresse y figure |

Les noms viennent des intégrations de Home Assistant, celle de votre routeur par exemple. Sans elles, tapez
l'adresse IP. Une durée limitée s'arrête aussi au redémarrage de l'app. Dans le panneau, **Réactiver** annule. L'app
retient l'**adresse**, pas l'appareil : réservez-lui une adresse fixe dans votre routeur avant de
l'ignorer pour toujours.

## Mot de passe piège

Les pages `/passwords.txt`, `/.env` et `/config.json` du leurre web montrent un faux mot de passe, inventé
pour votre seule installation. Il n'ouvre rien. Si quelqu'un l'essaie sur un leurre, c'est qu'il a cherché,
lu, puis agi : l'alerte est critique, et quasiment jamais fausse.

## Quand un intrus « entre »

Après trois essais, ou avec un mot de passe piège, FTP et Telnet font croire à l'intrus qu'il a réussi. Il voit
de faux fichiers et un faux terminal. **Rien n'est jamais exécuté** : chaque réponse est un texte écrit
d'avance. Vous recevez une alerte *Intrus dans un leurre*, puis *Installation tentée* s'il essaie de télécharger
quelque chose. Sa fiche, dans l'onglet **Appareils**, montre ce qu'il a tapé, sans les mots de passe.

Pour envoyer un fichier par FTP, l'app se connecte à l'appareil qui le demande, jamais à un autre. Le réglage
**Laisser entrer les intrus** désactive tout cela.

## Nuit et absence

Dans les **Options** de l'automatisation, indiquez les personnes de la maison ou les heures de nuit. Quand tout
le monde est absent, ou la nuit, chaque alerte monte d'un cran : une simple connexion devient `high`, une
tentative d'identification `critical`. Cela vaut pour la notification et les réactions, pas pour le panneau.

## Pièges à semer

Dans le panneau, onglet **Pièges**, donnez un nom à l'endroit choisi : l'app crée un lien et un mot de passe
uniques. Laissez l'un ou l'autre dans une note, un e-mail ou un dossier partagé. Si quelqu'un ouvre le lien ou
essaie le mot de passe sur un leurre, vous savez **où** il l'a trouvé. Des fichiers prêts à déposer et un QR
code à imprimer sont proposés sous chaque piège. Le lien demande que le leurre web
utilise le port 80, et ne fonctionne que depuis votre réseau.

## Réactions

Dans l'automatisation **Miellat**, ouvrez **Réactions** et choisissez dans les listes : lampes à passer en
rouge, sirène ou prise, enceintes qui annoncent l'alerte, caméra dont l'image accompagne la notification.
Tout s'arrête au bout de 30 secondes (réglable), et les lampes reprennent leur état. Un simple test ne les
déclenche jamais.

Si votre automatisation date d'avant la version 0.8, réimportez d'abord le blueprint (menu de *Miellat*
dans la liste des blueprints) : vos réglages sont conservés. Si Home Assistant redémarre pendant une
réaction, les lampes peuvent rester rouges.

## Appareils

L'onglet **Appareils** se lit de deux façons, à choisir en haut de la liste :

- **Par appareil** : une fiche pour chacun, avec les boutons pour l'isoler ou l'ignorer. Le **Résumé** dit l'essentiel,
  **Alertes** montre chaque incident avec ses étapes et que faire, et **Services** ce qui est ouvert. Les appareils
  à traiter viennent en premier ; les filtres montrent aussi ceux qui sont isolés ou ignorés.
- **Par alerte** : toutes les alertes, de la plus récente à la plus ancienne, avec un filtre par gravité. Choisissez-en
  une : la fiche de l'appareil s'ouvre sur cet incident. Pratique quand plusieurs appareils sont en cause.

Les alertes s'exportent en CSV ou en JSON depuis l'onglet **Réglages**.

Après une alerte sérieuse, la fiche donne des conseils : suivez ceux qui vous semblent utiles. L'appareil
reste à traiter pendant 24 heures, ou jusqu'à ce que vous ouvriez sa fiche si c'est plus tard.

### Scanner le réseau

**Scanner** cherche les appareils de la maison et leurs services ouverts, puis indique ceux à fermer ou à vérifier.
Rien ne se passe tant que vous n'avez pas lancé un premier scan. Ensuite, dans l'onglet **Réglages**, à vous de choisir un
scan chaque nuit, vers 3 h, et une notification pour les nouveaux appareils.

- Le scan reste sur votre réseau local et se contente d'ouvrir puis de fermer des connexions, sur une vingtaine
  de ports courants. Il n'essaie aucun mot de passe. Il ne touche ni Home Assistant, ni l'IPv6.
- Il signale un risque, pas une faille. **Accepter le risque**, en face d'un service, le retire de la liste à
  traiter ; un nouveau service y remet l'appareil.
- Un appareil en veille ou protégé par un pare-feu peut ne pas répondre.
- Un autre outil de surveillance de votre réseau peut signaler ce scan.

Pour connaître votre réseau et le nom des appareils, l'app a besoin que vous ouvriez le panneau : lui seul lit ces
informations dans Home Assistant et les transmet à l'app (nom, adresse IP, adresse MAC). Elles restent sur votre
machine et ne figurent pas dans les exports. Dans **Réglages**,
*Données enregistrées*, **Oublier les appareils** les efface ; le panneau les transmet à
nouveau à la visite suivante.

Un téléphone qui change d'adresse MAC peut réapparaître comme nouvel appareil.

## Isoler un appareil

**Miellat demande, votre maison agit.** L'app ne peut rien couper elle-même : une automatisation de Home Assistant le
fait. Il faut MQTT. Dans **Réglages**, *Moyen d'isolement*, un guide vous aide à choisir un moyen, à importer son
blueprint, puis à l'essayer.

| Moyen | Ce qui est coupé | Ce qu'il faut |
|---|---|---|
| Routeur **TP-Link** | L'appareil seul | L'intégration [TP-Link Router](https://github.com/AlexandrErohin/home-assistant-tplink-router) (HACS). Sur le routeur, le contrôle d'accès activé, **en mode liste noire** : en liste blanche, il couperait les appareils absents de la liste |
| Routeur **UniFi** | L'appareil seul | L'intégration UniFi Network, et Home Assistant 2027.1 ou plus récent. Ajoutez les appareils à isoler aux clients dont l'accès au réseau est contrôlé, dans ses options |
| Routeur **Netgear** | L'appareil seul | L'intégration NETGEAR. Sur le routeur, le contrôle d'accès activé. Dans Home Assistant, l'interrupteur de chaque appareil à isoler, désactivé au départ |
| **Prise connectée** | L'appareil branché dessus | Une automatisation par appareil, avec son adresse MAC. Jamais la prise de votre box ni celle de Home Assistant |
| **Wi-Fi** | Tous les appareils de ce Wi-Fi | L'interrupteur de ce Wi-Fi dans Home Assistant. Jamais celui dont Home Assistant se sert |
| **Vos scripts** | Ce que fait votre script | Un script pour isoler, un autre pour rétablir. Ils reçoivent `ip`, `mac`, `name` et `minutes` |

L'essai coupe un appareil sans importance, 5 minutes au plus, et vous demande si cela a marché. Les blueprints UniFi et
Netgear suivent le code de leur intégration, mais n'ont pas été essayés sur de vrais routeurs : faites cet essai.

**Plusieurs moyens ensemble** : Miellat prend le plus précis pour chaque appareil, dans cet ordre : prise, routeur,
script, Wi-Fi. Si aucun ne convient à un appareil, sa fiche le dit, et le téléphone est prévenu quand l'isolement
automatique n'a rien pu faire.

**Avec un Wi-Fi**, les appareils isolés reviennent ensemble : à la fin du dernier isolement, ou dès que vous en
rétablissez un.

**Avec un script**, une action qui échoue est bien signalée. Mais Home Assistant ne dit pas à Miellat qu'un script
s'est arrêté par `stop`, même avec `error: true` : il le croirait réussi.

Si une automatisation est supprimée ou désactivée, Miellat l'oublie à la prochaine ouverture des réglages d'isolement ou
de l'onglet **Appareils**. Les réglages d'isolement de l'ancienne automatisation **Miellat** ne servent plus : réimportez son
blueprint pour les retirer.

Le bouton **Isoler** se trouve sur la fiche d'un appareil.
Le filtre *Isolés* propose aussi **Isoler un appareil**, choisi par son nom ou son adresse. Pendant une
attaque, celui de l'accueil isole d'un coup tous les appareils en cause dans l'heure. Il demande toujours confirmation. Pour un
appareil critique, la durée proposée est *Jusqu'à nouvel ordre*, sinon 1 h. À la fin de la durée, l'app
demande de rétablir l'appareil. Si Home Assistant ne confirme pas, le panneau le dit, et le téléphone est
prévenu quand un appareil n'a pas pu être rétabli.

### Isoler automatiquement

Dans **Réglages**, *Scan et isolement*, **Isoler automatiquement** coupe un appareil sans vous demander, dès qu'il
déclenche une alerte. L'option est désactivée au départ. Tant qu'aucun moyen
d'isolement n'est défini, une pastille rappelle qu'elle ne peut rien couper.

Chaque gravité a sa propre durée : *Non*, 1 h, 6 h, 24 h, 7 jours, ou ∞ (jusqu'à nouvel ordre).

| Gravité | Exemples | Durée au départ |
| --- | --- | --- |
| **Critique** | Intrusion dans un leurre, installation d'un virus | Jusqu'à nouvel ordre |
| **Élevée** | Mots de passe essayés, page piège demandée | 7 jours |
| **Faible** | Le moindre contact avec un leurre, même par erreur | 24 h |

Pour ne pas couper un appareil au moindre contact, choisissez *Non* pour **Faible**.

Si une alerte plus grave arrive pendant un isolement automatique, la durée la plus longue l'emporte : elle ne
raccourcit jamais. Un changement de réglage vaut pour les prochains isolements. Avec une durée limitée, un appareil
infecté retrouve le réseau à la fin : pour une alerte critique, préférez ∞.

Le téléphone est prévenu à chaque fois.

**Un appareil que vous ne voulez pas voir coupé par erreur**, comme une alarme ? Choisissez **Me demander avant** sur sa
fiche. Miellat ne le coupe plus seul : il prévient votre téléphone, et l'appareil reste *À traiter* jusqu'à ce que vous
choisissiez **Isoler** ou **Ne pas isoler**. Tant que vous ne répondez pas, il reste connecté.

Les leurres SNMP, TFTP et NTP n'isolent jamais seuls : l'adresse qui les contacte se falsifie, et quelqu'un
pourrait ainsi faire couper un appareil innocent. Miellat utilise l'adresse MAC connue à la dernière ouverture du
panneau : si votre box change souvent les adresses IP, réservez-les, ou préférez l'isolement à la main.

Ne sont jamais isolés : votre routeur, Home Assistant, les téléphones qui ont l'app Home Assistant quand leur nom
permet de les reconnaître, et l'appareil sur lequel vous consultez le panneau. Un appareil dont l'adresse MAC est inconnue ne peut pas être isolé.

**Adresse MAC inconnue ?** Home Assistant apprend ces adresses en écoutant le réseau, avec n'importe quelle box.
Il complète avec les intégrations qui les donnent, comme celle de votre routeur. S'il en manque, ajoutez
l'intégration **Nmap Tracker** de Home Assistant : elle interroge chaque appareil du réseau. Le panneau vous le
propose dans **Réglages**. Si deux sources se contredisent, Miellat n'en retient aucune : mieux vaut ne pas isoler
que couper le mauvais appareil.

Si vous arrêtez ou désinstallez l'app, un appareil isolé le reste : rétablissez-le avant.

Dans l'onglet **Appareils**, le filtre **Isolés** montre les appareils coupés.

## Automatiser

Tout ce que fait le honeypot peut déclencher vos automatisations, et tout peut se commander depuis
Home Assistant : pause, leurres, appareils ignorés. Le plus simple passe par les entités et par les
options du blueprint **Miellat** (*Actions en plus*, *Bouton à vous*). Pour aller plus loin :
[documentation de l'API](https://github.com/Code-and-Sorcery/miellat-honeypot/blob/main/docs/api.fr.md).

Une **pause** ne garde aucune trace de ce qui se passe, et s'arrête au redémarrage de l'app. Un leurre
**coupé** le reste ; son port accepte encore les connexions, mais raccroche aussitôt.

## Historique scellé

Chaque alerte porte une empreinte calculée à partir de toutes les précédentes. Modifier ou retirer une alerte
rompt la chaîne, et la ligne *Historique* des **Réglages** du panneau le signale. Quelqu'un qui contrôle entièrement la machine
pourrait recalculer la chaîne : pour une vraie preuve, envoyez aussi les alertes à un serveur syslog.

## Réglages utiles

Les réglages rares sont masqués : activez **Afficher les options de configuration facultatives
inutilisées** dans l'onglet **Configuration**.

- **Langue** : `auto` suit celle de Home Assistant, lue à l'ouverture du panneau. L'anglais sert pour les
  autres langues que le français. Choisissez `fr` ou `en` pour l'imposer.
- **Adresses ignorées** : pour un scanner réseau à vous, par exemple. Restez précis : tout ce qui est
  ignoré devient invisible.
- **Ralentir les intrus** : activé par défaut. Après quelques actions, les leurres font attendre un appareil
  jusqu'à 5 secondes avant chaque réponse. Les appareils ignorés ne sont pas concernés.
- **Serveur syslog** : envoie aussi chaque alerte, en UDP, à un serveur de journaux.
- **Leurres personnalisés** : deux leurres dont vous écrivez l'accueil et la réponse. Donnez-leur ensuite un port.
- **Page web personnalisée** : placez un fichier `index.html` (256 Ko au plus) dans le dossier de
  configuration de l'app. Le champ d'identifiant du formulaire doit s'appeler `username`, celui du mot de passe `password`.
- **URL de Home Assistant** : à changer si vous n'utilisez pas le port 8123. Les adresses `https://`
  ne sont pas prises en charge ; dans ce cas, utilisez les entités MQTT.

## Limites

- Le honeypot ne bloque rien de lui-même.
- Il tourne sur la même machine que Home Assistant. L'isolation est forte, pas absolue.
- Il voit ce qui touche ses leurres et ce qui répond à son scan, pas le trafic du réseau.
- Avec MQTT, toute personne ayant accès à votre broker peut faire ignorer un appareil,
  ou lancer vos actions d'isolement en imitant l'app. Protégez-le par un mot de passe.
- Un leurre identique à un vrai service ne trompe pas un attaquant attentif. Peu importe : sa visite a
  déjà déclenché l'alerte.
