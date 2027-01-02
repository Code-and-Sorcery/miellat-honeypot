# Journal des modifications

[English](CHANGELOG.md) · **Français**

## 0.11.4

- Dans la fiche d'un appareil qui ne peut pas être isolé, *Isoler* et *Ignorer* ne se chevauchent plus.
- Un clic sur l'adresse IP ou Mac d'un appareil la copie.

## 0.11.3

- Sur un téléphone, le titre de la bannière repliée n'apparaît plus, coupé, à côté de son icône.
- Dans l'onglet Appareils, *Par date* s'appelle maintenant *Par alerte*.
- **Leurres** : ils sont rangés par ordre alphabétique et ne changent plus de place quand vous les activez ou les coupez.
- *Sur mesure 1 et 2* s'appellent maintenant *Personnalisé 1 et 2*, avec un bouton « ? » qui explique à quoi ils servent
  et comment les régler.
- **Réglages** : en bas de page, la version installée, les nouveautés, la documentation, le code source, la licence et un
  lien pour signaler un problème.
- Après un isolement automatique, le conseil cite le bouton *Me demander avant*, qui remplace *Ne jamais isoler*.

## 0.11.2

- Sur un écran étroit, la bannière repliée occupe toujours un quart de la largeur, et celle qui est ouverte les trois
  quarts. Les deux bannières sont aussi plus hautes, sur tous les écrans.
- Sur un écran étroit, la liste réduite des leurres affiche quatre lignes complètes, sans ligne à moitié vide. Les leurres
  touchés viennent en premier, puis ceux qui sont coupés.

## 0.11.1

- **Me demander avant d'isoler** remplace *Ne jamais isoler* : l'isolement automatique ne coupe pas ces appareils, il
  prévient votre téléphone et attend votre décision. L'appareil reste à traiter jusque-là. Le bouton *Isoler* reste
  toujours utilisable. Les appareils déjà protégés passent à ce nouveau réglage.

## 0.11.0

- **Activité** : la cloche a un deuxième onglet, avec les 200 dernières actions, jour par jour : appareils isolés,
  rétablis ou ignorés, scans, pauses, leurres, pièges et réglages. Chaque ligne dit si l'action vient du panneau, de
  Home Assistant ou de Miellat.
- **Moyen d'isolement** : un guide vous aide à le choisir, à le régler et à l'essayer. Cinq blueprints sont proposés :
  routeur TP-Link, UniFi ou Netgear, prise connectée, et Wi-Fi ou script. Vous pouvez en utiliser plusieurs.
  **Si vous aviez rempli les actions pour isoler** dans l'automatisation Miellat, elles ne servent plus : suivez le
  guide, dans les réglages, puis réimportez le blueprint Miellat.
- *Isoler automatiquement* peut être activé avant d'avoir défini un moyen : une pastille dit qu'il n'aura pas d'effet.
- Le téléphone est prévenu quand l'isolement automatique n'a pas pu couper un appareil.
- **Isolement automatique** : chaque gravité d'alerte a sa propre durée, de 1 h à 7 jours, jusqu'à nouvel ordre, ou
  aucune. Une alerte plus grave peut prolonger un isolement en cours, jamais le raccourcir. **Si vous l'aviez activé,
  réactivez-le dans les réglages** : plus d'alertes isolent désormais.
- Dans les réglages, la carte *Données enregistrées* regroupe *Effacer les alertes* et *Oublier les appareils*.
- Sur ordinateur, le nom de l'app reste visible en haut du panneau et les onglets sont centrés.
- Sur téléphone, le nom de l'app et la cloche restent fixés en haut de l'écran.
- Sur une fenêtre de largeur moyenne, le menu reste en haut, en icônes, avec le nom de la page ouverte.
  Le menu passe d'un affichage à l'autre avec une animation.
- Quand l'app est injoignable, une icône le signale en haut, à gauche de la cloche. Un clic dessus donne les causes
  possibles et la date de la dernière réponse. Les bannières habituelles restent affichées.
- Les boutons ont une couleur pleine : ils ne se confondent plus avec les icônes. Un bouton indisponible est gris
  et ne réagit plus au survol.
- Sur la fiche d'un appareil, les adresses *IP* et *Mac* ont chacune leur étiquette. Sur téléphone, le score
  de risque est en face de *Retour*.
- La bulle d'un bouton bloqué disparaît avec la souris, même après un clic.
- *Pause*, *Reprendre*, *Tester* et l'état des alertes changent avec une animation.
- Dans la cloche, les notifications marquées comme lues s'estompent, et le bouton qui les marque confirme avec une coche.
- Un bouton qui demande *Confirmer* change de mot avec une animation et ne bouge plus sous la souris.
- Quand tout est calme, la bannière dit que les leurres répondent et sont intacts.
- Le code MITRE ATT&CK d'une alerte se distingue du conseil qui le précède.
- Sur un écran très étroit, les bannières passent l'une après l'autre toutes les 5 secondes, avec des points à droite.
  Un glissement vers le haut ou le bas change aussi de bannière. Sur ordinateur, seul le clic le fait désormais.
- Cliquer plusieurs fois sur un onglet ou sur *Voir la fiche* ne rejoue plus l'animation.

## 0.10.1

- Sur l'accueil, l'icône des alertes est verte quand il n'y en a eu aucune depuis 7 jours.
- Sur la fiche d'un appareil, la rubrique *Historique* s'appelle *Alertes*.
- *Par appareil* et *Par date* : un clic n'importe où sur le bouton bascule de l'un à l'autre, avec une animation.
- **Deux bannières sur toutes les pages** : l'état du réseau, et le scan avec les appareils à traiter. Une coche verte
  annonce la fin d'un scan.
- Les bannières s'ouvrent et se replient sans à-coup : titre, texte et bouton glissent à leur place.
- La bannière du premier scan a la même hauteur que les autres.
- Le message de coupure dit maintenant *L'application est actuellement injoignable*, avec les causes possibles.
- Pendant une coupure, une bulle dit pourquoi un bouton est grisé, au survol, au clavier ou au toucher.
- Réglages : une carte *Alertes* plus claire, avec l'état des notifications et les exports en boutons.
- Réglages : chaque carte garde sa hauteur, au lieu de s'étirer. La carte *Dernières actions* a disparu.
- Réglages : l'icône d'une option de *Scan et isolement* est verte quand l'option est active.
- Réglages : la ligne *Jamais isolés* a disparu. Votre routeur, Home Assistant et vos téléphones restent protégés.
- Les lignes des listes vont jusqu'au bord, sous la barre de défilement.

## 0.10.0

- **Alertes et appareils réunis** dans un seul onglet, à lire *par appareil* ou *par date*. Les exports CSV et JSON sont
  dans les réglages.
- **Adresses MAC** : le panneau lit aussi celles que donnent votre routeur et les autres intégrations de Home
  Assistant. S'il en manque, les réglages proposent un moyen de les trouver, quelle que soit votre box.
- **Fiche d'un appareil** en trois rubriques : résumé, historique complet et services, avec un bouton pour accepter le
  risque de chacun. Les actions restent visibles en bas.
- **Appareils** : une roue plus lisible, qui réagit au survol et mène aux appareils à traiter.
- **Notifications** : une cloche, en haut à droite, ouvre la liste de tout ce qui a été envoyé, jour par jour.
- **Isoler automatiquement** : une option des réglages, désactivée au départ, avec le niveau d'alerte de votre choix.
- **Isoler un appareil** depuis le filtre *Isolés*, en le choisissant par son nom.
- La recherche des appareils trouve aussi les identifiants essayés et les leurres touchés.
- **Bannières plus basses**. Quand il y en a deux, la plus urgente est ouverte et l'autre repliée à côté : un clic ou un
  glissement l'ouvre.
- Un filtre sans résultat propose de tout afficher.
- Le menu du bas ne bouge plus d'une page à l'autre sur téléphone, et les barres de défilement ne décalent plus rien.
- Quand le honeypot ne répond pas, les boutons qui agissent sont grisés jusqu'à son retour.
- **Confirmer** redevient **Supprimer** dès que vous cliquez ailleurs.
- Un bouton **Isoler** grisé dit pourquoi au survol ou au toucher.
- Les deux cartes de l'accueil finissent à la même hauteur.

## 0.9.0

- **Scan du réseau** : l'app cherche les appareils de la maison et leurs services ouverts, puis dit quoi
  corriger. À la demande, ou chaque nuit si vous le choisissez. Elle signale aussi les nouveaux appareils.
- **Une seule fiche par appareil** : alertes, services ouverts, conseils après une attaque et actions, avec des
  filtres pour voir ceux à traiter, isolés ou ignorés.
- **Isoler un appareil**, pour 1 h, 24 h ou jusqu'à nouvel ordre. Miellat demande, votre maison agit : routeur,
  prise ou script, à choisir dans l'automatisation. Réimportez le blueprint pour en profiter.
- **Menu** en haut de la page sur ordinateur, en bas sur téléphone, avec le nombre d'éléments à traiter. Les pages
  tiennent dans la hauteur de l'écran sur ordinateur, et s'animent, sauf si votre appareil demande de réduire les animations.
- **Notifications facultatives** : un réglage, non recommandé, pour ne plus se les voir proposer.
- Le panneau transmet désormais à l'app le nom, l'adresse IP et l'adresse MAC des appareils connus de Home
  Assistant. Ils restent chez vous, et un bouton les efface.

## 0.8.0

- **Mot de passe piège** : de fausses pages (`/passwords.txt`, `/.env`, `/config.json`) laissent traîner un
  mot de passe propre à votre installation. S'il est réutilisé sur un leurre, l'alerte est critique.
- **Intrus ralentis** : plus un appareil insiste, plus les leurres tardent à répondre (réglage `slow_down`).
- **Niveau de menace** : `sensor.miellat_threat` vaut `calm`, `suspicious` ou `attack`, et redescend seul.
- **Que faire ?** : chaque alerte donne un conseil simple, dans le panneau et sur le téléphone.
- **Réactions** : lampes en rouge, sirène, annonce vocale et image de caméra, à choisir dans
  l'automatisation. Réimportez le blueprint pour en profiter.
- **Attaques reconnues** : outils (Nmap, Hydra, Mirai...), failles web connues, exploration lente sur une
  journée, même identifiant essayé depuis plusieurs appareils. Un appareil déjà signalé pour un fait grave
  est jugé plus sévèrement à sa visite suivante.
- **Identifiants lus** sur RDP, MySQL, MQTT, Redis, PostgreSQL et SMTP.
- **Neuf nouveaux leurres**, fermés d'origine : PostgreSQL, MongoDB, Elasticsearch, Docker, SMTP, SIP,
  Modbus, et deux à écrire vous-même.
- **Pièges à semer** : le panneau crée des liens et des mots de passe à laisser où vous voulez.
- **Labyrinthe** : les robots qui ignorent `robots.txt` se perdent dans des pages sans fin.
- **Historique** : recherche, filtre par gravité, export CSV et JSON, envoi à un serveur syslog.
- **Auto-test** : l'app vérifie toutes les heures que ses leurres répondent, et vous prévient sinon.
- Technique MITRE ATT&CK indiquée pour chaque alerte.
- **Fiche par appareil** : risque sur 100, leurres touchés, identifiants essayés, et ce qu'il a tapé, sans les
  mots de passe.
- **Intrus « à l'intérieur »** : après trois essais, FTP et Telnet font semblant de s'ouvrir sur de faux
  fichiers et un faux terminal. Aucune commande n'est exécutée. Réglage `open_decoys`.
- **Une notification par incident** : les alertes d'un même appareil se remplacent au lieu de s'empiler.
- **Nuit et absence** : chaque alerte monte d'un cran, au choix dans l'automatisation.
- **Pièges prêts à l'emploi** : fichiers texte, raccourci et page web, et QR code à imprimer.
- **Profils** routeur et box domotique, et leurres UDP : SNMP, TFTP, NTP.
- **Partage Windows** : le leurre SMB relève le nom d'utilisateur et le nom de l'ordinateur.
- **Historique scellé** : chaque alerte porte une empreinte qui dépend des précédentes. Le panneau indique si
  quelqu'un a modifié l'historique.
- **Nouveau panneau à onglets** : l'accueil dit d'un coup d'œil si tout est calme ou ce qui se passe, et quoi
  faire. Les alertes d'une même attaque sont racontées comme une seule histoire. Appareils et pièges
  s'affichent en liste avec leur détail, et chaque leurre a son interrupteur dans les réglages.
- Dates avec le mois en lettres (« 30 déc. »), sans ambiguïté.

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
