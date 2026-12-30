"""Writes the English blueprints and dashboard from the French ones, so that they never differ.

Usage: python3 scripts/translate.py [--check]
"""
import pathlib, sys

ROOT = pathlib.Path(__file__).parent.parent
BLUEPRINTS = "blueprints/automation/honeypot/"
FILES = {
    BLUEPRINTS + "honeypot.yaml": BLUEPRINTS + "honeypot_en.yaml",
    BLUEPRINTS + "alerte.yaml": BLUEPRINTS + "alert_en.yaml",
    BLUEPRINTS + "silence.yaml": BLUEPRINTS + "silence_en.yaml",
    BLUEPRINTS + "resume.yaml": BLUEPRINTS + "summary_en.yaml",
    "dashboard/honeypot.yaml": "dashboard/honeypot_en.yaml",
}
# Already in both languages: must not be translated.
KEEP = [
    "'Honeypot : arrêté' if french", "\"L'app Honeypot ne répond plus. Vérifiez qu'elle est démarrée.\" if french",
    "'Ignorer 1 h' if french", "'Toujours ignorer' if french",
]
WORDS = {
    # Names and descriptions. A line break in the source is part of the key.
    "Prévient sur votre téléphone quand quelqu'un touche au honeypot, ou quand le honeypot\n    s'arrête. Choisissez un ou plusieurs téléphones, enregistrez : c'est tout. Nécessite MQTT.":
        "Tells your phone when someone touches the honeypot, or when the honeypot stops.\n    Choose one or more phones, save: that is all. Needs MQTT.",
    "Prévient quand quelqu'un touche au honeypot, sans MQTT. Copiez l'ID de webhook\n    affiché par le panneau de l'app. Avec MQTT, préférez le blueprint « Honeypot ».":
        "Tells you when someone touches the honeypot, without MQTT. Copy the webhook ID\n    shown by the panel of the app. With MQTT, prefer the “Honeypot” blueprint.",
    "Prévient quand le honeypot ne donne plus signe de vie : un honeypot en panne\n    ressemble à un réseau sain. L'app envoie un signal toutes les 5 minutes.":
        "Tells you when the honeypot gives no sign of life: a broken honeypot looks like\n    a healthy network. The app sends a signal every 5 minutes.",
    "Envoie le nombre d'alertes de la semaine. Nécessite les entités MQTT.":
        "Sends the number of alerts of the week. Needs the MQTT entities.",
    "Honeypot - Résumé hebdomadaire": "Honeypot - Weekly summary",
    "Honeypot - Alerte": "Honeypot - Alert",
    "Téléphones à prévenir": "Phones to notify",
    "Un ou plusieurs appareils sur lesquels l'app mobile Home Assistant est installée.":
        "One or more devices with the Home Assistant mobile app.",
    "Gravité minimale pour les actions en plus": "Minimum severity for the extra actions",
    "Gravité minimale": "Minimum severity",
    "Toute connexion": "Any connection",
    "Tentatives d'identification et attaques": "Login attempts and attacks",
    "Attaques seulement": "Attacks only",
    "Actions en plus": "Extra actions",
    "Lampe rouge, sirène, etc. Les variables severity, ip, message et device": "Red light, siren, etc. The variables severity, ip, message and device",
    "sont utilisables dans les modèles.\n": "can be used in templates.\n",
    "Bouton à vous": "Your own button",
    "Texte d'un troisième bouton dans les notifications, par exemple « Bloquer ». Vide : pas\n            de bouton.":
        "Text of a third button in notifications, for example “Block”. Empty: no button.",
    "Actions de votre bouton": "Actions of your button",
    "Les variables ip et device sont utilisables dans les modèles.": "The variables ip and device can be used in templates.",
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
    "Honeypot : plus de signal": "Honeypot: no more signal",
    "message: L'app Honeypot ne répond plus. Vérifiez qu'elle est démarrée.": "message: The Honeypot app no longer answers. Check that it is started.",
    "Honeypot : résumé de la semaine": "Honeypot: summary of the week",
    "Honeypot indisponible : aucun chiffre cette semaine.": "Honeypot unavailable: no figures this week.",
    "Aucune alerte en 7 jours.": "No alert in 7 days.",
    "alerte(s) en 7 jours. Dernière adresse : ": "alert(s) in 7 days. Last address: ",
    "Bouton traité": "Button handled",
    "| default('fr', true)": "| default('en', true)",
    # Dashboard.
    "name: État": "name: State", "Dernière gravité": "Last severity", "Alertes 24 h": "Alerts 24 h",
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
