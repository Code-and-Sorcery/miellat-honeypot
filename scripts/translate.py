"""Writes the English blueprints and dashboard from the French ones, so that they never differ.

Usage: python3 scripts/translate.py [--check]
"""
import pathlib, sys

ROOT = pathlib.Path(__file__).parent.parent
BLUEPRINTS = "blueprints/automation/miellat/"
FILES = {
    BLUEPRINTS + "miellat.yaml": BLUEPRINTS + "miellat_en.yaml",
    BLUEPRINTS + "alerte.yaml": BLUEPRINTS + "alert_en.yaml",
    BLUEPRINTS + "silence.yaml": BLUEPRINTS + "silence_en.yaml",
    BLUEPRINTS + "resume.yaml": BLUEPRINTS + "summary_en.yaml",
    BLUEPRINTS + "isolement_tplink.yaml": BLUEPRINTS + "isolation_tplink.yaml",
    BLUEPRINTS + "isolement_unifi.yaml": BLUEPRINTS + "isolation_unifi.yaml",
    BLUEPRINTS + "isolement_netgear.yaml": BLUEPRINTS + "isolation_netgear.yaml",
    BLUEPRINTS + "isolement_prise.yaml": BLUEPRINTS + "isolation_plug.yaml",
    BLUEPRINTS + "isolement_wifi.yaml": BLUEPRINTS + "isolation_wifi.yaml",
    "dashboard/miellat.yaml": "dashboard/miellat_en.yaml",
}
# Already in both languages: must not be translated.
KEEP = [
    "'Miellat : arrêté' if french", "\"L'app Miellat ne répond plus. Vérifiez qu'elle est démarrée.\" if french",
    "'Ignorer 1 h' if french", "'Toujours ignorer' if french",
]
WORDS = {
    # Names and descriptions. A line break in the source is part of the key.
    "Prévient sur votre téléphone quand quelqu'un touche au honeypot, ou quand le honeypot\n    s'arrête. Choisissez un ou plusieurs téléphones, enregistrez : c'est tout. Nécessite MQTT.":
        "Tells your phone when someone touches the honeypot, or when the honeypot stops.\n    Choose one or more phones, save: that is all. Needs MQTT.",
    "Prévient quand quelqu'un touche au honeypot, sans MQTT. Copiez l'ID de webhook\n    affiché par le panneau de l'app. Avec MQTT, préférez le blueprint « Miellat ».":
        "Tells you when someone touches the honeypot, without MQTT. Copy the webhook ID\n    shown by the panel of the app. With MQTT, prefer the “Miellat” blueprint.",
    "Prévient quand le honeypot ne donne plus signe de vie : un honeypot en panne\n    ressemble à un réseau sain. L'app envoie un signal toutes les 5 minutes.":
        "Tells you when the honeypot gives no sign of life: a broken honeypot looks like\n    a healthy network. The app sends a signal every 5 minutes.",
    "Envoie le nombre d'alertes de la semaine. Nécessite les entités MQTT.":
        "Sends the number of alerts of the week. Needs the MQTT entities.",
    "Miellat - Résumé hebdomadaire": "Miellat - Weekly summary",
    "Miellat - Alerte": "Miellat - Alert",
    "Téléphones à prévenir": "Phones to notify",
    "Un ou plusieurs appareils sur lesquels l'app mobile Home Assistant est installée.":
        "One or more devices with the Home Assistant mobile app.",
    "Réactions": "Reactions",
    "Facultatif. Choisissez ce qui doit réagir chez vous : tout s'arrête ensuite, et les lampes\n        reprennent leur état.":
        "Optional. Choose what must react in your home: everything stops afterwards, and the lights\n        go back to their state.",
    "Gravité minimale pour réagir": "Minimum severity to react",
    "Vaut aussi pour les actions en plus.": "Also applies to the extra actions.",
    "Lampes à passer en rouge": "Lights to turn red",
    "Une lampe sans couleur s'allume simplement.": "A light without colors is just turned on.",
    "Sirènes ou prises à allumer": "Sirens or plugs to turn on",
    "Durée des lampes et des sirènes": "Duration of the lights and sirens",
    "Enceintes qui annoncent l'alerte": "Speakers that announce the alert",
    "Voix des enceintes": "Voice of the speakers",
    "Un service de synthèse vocale, nécessaire pour les annonces.": "A text-to-speech service, needed for announcements.",
    "Caméra à joindre à la notification": "Camera to attach to the notification",
    # Isolation.
    "Miellat - Isoler par un routeur TP-Link": "Miellat - Isolate with a TP-Link router",
    "Miellat - Isoler par un routeur UniFi": "Miellat - Isolate with a UniFi router",
    "Miellat - Isoler par un routeur Netgear": "Miellat - Isolate with a Netgear router",
    "Miellat - Isoler par une prise connectée": "Miellat - Isolate with a smart plug",
    "Miellat - Isoler par un Wi-Fi ou un script": "Miellat - Isolate with a Wi-Fi or a script",
    "Coupe un appareil du réseau quand Miellat le demande, avec l'intégration TP-Link Router (HACS).\n    Sur le routeur, le contrôle d'accès doit être activé, en mode liste noire. Nécessite MQTT.":
        "Cuts a device off the network when Miellat asks, with the TP-Link Router integration (HACS).\n    On the router, access control must be on, in blacklist mode. Needs MQTT.",
    "Coupe un appareil du réseau quand Miellat le demande, avec l'intégration UniFi Network.\n    Dans les options de l'intégration, ajoutez les appareils à isoler aux clients dont l'accès au\n    réseau est contrôlé. Nécessite MQTT.":
        "Cuts a device off the network when Miellat asks, with the UniFi Network integration. In the\n    options of the integration, add the devices to isolate to the network access controlled\n    clients. Needs MQTT.",
    "Coupe un appareil du réseau quand Miellat le demande, avec l'intégration NETGEAR.\n    Sur le routeur, activez le contrôle d'accès. Dans Home Assistant, activez l'interrupteur de\n    chaque appareil à isoler. Nécessite MQTT.":
        "Cuts a device off the network when Miellat asks, with the NETGEAR integration. On the\n    router, turn access control on. In Home Assistant, enable the switch of each device to\n    isolate. Needs MQTT.",
    "Éteint la prise d'un appareil quand Miellat demande de l'isoler. Créez une automatisation par\n    appareil. Ne choisissez ni la prise de votre box, ni celle de Home Assistant. Nécessite MQTT.":
        "Turns off the plug of a device when Miellat asks to isolate it. Create one automation for\n    each device. Choose neither the plug of your router nor that of Home Assistant. Needs MQTT.",
    "Éteint un Wi-Fi ou lance votre script quand Miellat demande d'isoler un appareil. Remplissez\n    l'interrupteur du Wi-Fi, ou les deux scripts. Nécessite MQTT.":
        "Turns a Wi-Fi off or runs your script when Miellat asks to isolate a device. Fill in the\n    switch of the Wi-Fi, or both scripts. Needs MQTT.",
    "Votre routeur": "Your router",
    "Adresse MAC de l'appareil": "MAC address of the device",
    "Elle se trouve sur la fiche de l'appareil, dans Miellat.": "It is on the page of the device, in Miellat.",
    "Prise de cet appareil": "Plug of this device",
    "Wi-Fi à éteindre": "Wi-Fi to turn off",
    "L'interrupteur de ce Wi-Fi, par exemple celui des invités. Tous ses appareils sont coupés\n        ensemble.":
        "The switch of this Wi-Fi, for example the guest one. All its devices are cut off together.",
    "Ou script pour isoler": "Or script to isolate",
    "Il reçoit les variables ip, mac, name et minutes. Une demande peut arriver deux fois : la\n        refaire ne doit rien changer.":
        "It gets the variables ip, mac, name and minutes. A request may arrive twice: doing it\n        again must change nothing.",
    "Et script pour rétablir": "And script to restore",
    "Il reçoit les mêmes variables.": "It gets the same variables.",
    "Aucun interrupteur pour cet appareil.": "No switch for this device.",
    "Gravité minimale": "Minimum severity",
    "Toute connexion": "Any connection",
    "Tentatives d'identification et attaques": "Login attempts and attacks",
    "Attaques seulement": "Attacks only",
    "Actions en plus": "Extra actions",
    "Lampe rouge, sirène, etc. Les variables severity, ip, message et device": "Red light, siren, etc. The variables severity, ip, message and device",
    "sont utilisables dans les modèles.\n": "can be used in templates.\n",
    "Pour tout le reste. Les variables severity, ip, message, device et advice sont\n            utilisables dans les modèles.":
        "For everything else. The variables severity, ip, message, device and advice can be\n            used in templates.",
    "Bouton à vous": "Your own button",
    "Texte d'un troisième bouton dans les notifications, par exemple « Bloquer ». Vide : pas\n            de bouton.":
        "Text of a third button in notifications, for example “Block”. Empty: no button.",
    "Actions de votre bouton": "Actions of your button",
    "Les variables ip et device sont utilisables dans les modèles.": "The variables ip and device can be used in templates.",
    "Personnes de la maison": "People of the house",
    "Quand tout le monde est absent, chaque alerte monte d'un cran de gravité.":
        "When everyone is away, every alert is one level more severe.",
    "Début de la nuit": "Start of the night", "Fin de la nuit": "End of the night",
    "La nuit aussi, chaque alerte monte d'un cran. Deux heures identiques : jamais.":
        "At night too, every alert is one level more severe. Twice the same time: never.",
    "Capteur d'état du honeypot": "State sensor of the honeypot",
    "Durée d'arrêt avant d'être prévenu": "Time stopped before you are told",
    "ID du webhook de signal de vie": "Life signal webhook ID",
    "Second ID affiché par le panneau de l'app, différent de celui d'alerte.": "Second ID shown by the panel of the app, not the alert one.",
    "ID du webhook": "Webhook ID",
    "ID d'alerte affiché par le panneau de l'app. À garder secret.": "Alert ID shown by the panel of the app. Keep it secret.",
    "Action de notification": "Notification action",
    "Pour un téléphone : notify.mobile_app_ suivi du nom de l'appareil\n        (visible dans Outils de développement > Actions).":
        "For a phone: notify.mobile_app_ followed by the name of the device\n        (shown in Developer tools > Actions).",
    "Boutons dans la notification": "Buttons in the notification",
    "Ignorer l'appareil 1 h ou pour toujours. Nécessite MQTT et l'app mobile.": "Ignore the device for 1 h or for good. Needs MQTT and the mobile app.",
    "Durée de silence avant alerte": "Silence before the alert",
    "Capteur d'alertes sur 7 jours": "Sensor of alerts over 7 days",
    "Capteur de dernière adresse": "Sensor of the last address",
    "name: Jour\n": "name: Day\n", "name: Heure\n": "name: Time\n",
    "Lundi": "Monday", "Mardi": "Tuesday", "Mercredi": "Wednesday", "Jeudi": "Thursday",
    "Vendredi": "Friday", "Samedi": "Saturday", "Dimanche": "Sunday",
    # Notifications.
    "'Ignorer 1 h'": "'Ignore for 1 h'", "'Toujours ignorer'": "'Always ignore'",
    "Miellat : plus de signal": "Miellat: no more signal",
    "message: L'app Miellat ne répond plus. Vérifiez qu'elle est démarrée.": "message: The Miellat app no longer answers. Check that it is started.",
    "Miellat : résumé de la semaine": "Miellat: summary of the week",
    "Miellat indisponible : aucun chiffre cette semaine.": "Miellat unavailable: no figures this week.",
    "Aucune alerte en 7 jours.": "No alert in 7 days.",
    "alerte(s) en 7 jours. Dernière adresse : ": "alert(s) in 7 days. Last address: ",
    "Bouton traité": "Button handled",
    "| default('fr', true)": "| default('en', true)",
    # Dashboard.
    "name: État": "name: State", "Niveau de menace": "Threat level", "Dernière gravité": "Last severity", "Alertes 24 h": "Alerts 24 h",
    "Alertes 7 jours": "Alerts 7 days", "Alertes sur 24 h": "Alerts over 24 h",
    "Dernière alerte": "Last alert", "Dernière adresse": "Last address", "Détails": "Details",
    "Aucune alerte pour le moment.": "No alert yet.", "Envoyer un test": "Send a test",
    "Appareils ignorés": "Ignored devices",
}


def translate(source, target):
    text = (ROOT / source).read_text()
    # Comments explain the French source.
    text = "".join(line for line in text.splitlines(True) if not line.strip().startswith("#"))
    for n, kept in enumerate(KEEP):
        text = text.replace(kept, f"\0{n}\0")
    text = text.replace(source, target)
    used = set()
    for french in sorted(WORDS, key=len, reverse=True):
        if french in text:
            used.add(french)
            text = text.replace(french, WORDS[french])
    left = [line for line in text.splitlines() if any(c in line for c in "éèêàùçôîÉÈÀ«»") or " : " in line]
    if left:
        sys.exit(f"{source}: not translated:\n" + "\n".join(left))
    for n, kept in enumerate(KEEP):
        text = text.replace(f"\0{n}\0", kept)
    return f"# Written by scripts/translate.py from {source.rsplit('/')[-1]}: do not edit.\n" + text, used


used = set()
for source, target in FILES.items():
    text, words = translate(source, target)
    used |= words
    if "--check" not in sys.argv:
        (ROOT / target).write_text(text)
    elif not (ROOT / target).exists() or (ROOT / target).read_text() != text:
        sys.exit(f"{target} is out of date: run python3 scripts/translate.py")
if WORDS.keys() - used:
    sys.exit(f"unused translations: {sorted(WORDS.keys() - used)}")
