"""Drives a real Home Assistant through its public API. Runs on the test network."""
import ftplib, json, os, sys, time, urllib.error, urllib.parse, urllib.request

HA = "http://homeassistant:8123"
token = None


def call(method, path, data=None, form=False):
    body = None if data is None else (urllib.parse.urlencode(data) if form else json.dumps(data)).encode()
    request = urllib.request.Request(HA + path, body, method=method)
    request.add_header("Content-Type", "application/x-www-form-urlencoded" if form else "application/json")
    if token:
        request.add_header("Authorization", "Bearer " + token)
    with urllib.request.urlopen(request, timeout=20) as answer:
        text = answer.read().decode()
    return json.loads(text) if text[:1] in ("{", "[") else text


def wait(what, check, seconds=30):
    end = time.time() + seconds
    while time.time() < end:
        try:
            value = check()
            if value:
                print("ok:", what, flush=True)
                return value
        except (urllib.error.URLError, OSError, LookupError):
            pass
        time.sleep(0.3)
    sys.exit(f"FAILED: {what}")


def state(entity):
    return call("GET", "/api/states/" + entity)


def sink():
    lines = open("/log/sink").read().splitlines()
    return [json.loads(line[5:]) for line in lines if line.startswith("SINK ")]


def sent(text):
    return lambda: next((m for m in sink() if text in json.dumps(m, ensure_ascii=False)), None)


wait("Home Assistant starts", lambda: call("GET", "/api/onboarding"), 90)
code = call("POST", "/api/onboarding/users", {
    "client_id": HA + "/", "name": "t", "username": "t", "password": "test-only", "language": "en"})["auth_code"]
token = call("POST", "/auth/token", {
    "grant_type": "authorization_code", "code": code, "client_id": HA + "/"}, form=True)["access_token"]
wait("Home Assistant is ready", lambda: call("GET", "/api/config")["state"] == "RUNNING", 90)
for name in ("alert", "silence", "weekly"):
    wait(f"blueprint {name} is loaded", lambda: state("automation." + name)["state"] == "on")


def fill(fields):
    """Answers a configuration form with its defaults, or the first choice."""
    answers = {}
    for field in fields:
        if field.get("type") == "expandable":
            answers[field["name"]] = fill(field["schema"])
        elif "default" in field:
            answers[field["name"]] = field["default"]
        elif field.get("required"):
            select = field.get("selector", {}).get("select")
            answers[field["name"]] = select["options"][0] if select else False
    return answers


flow = call("POST", "/api/config/config_entries/flow", {"handler": "mqtt"})
for _ in range(5):
    if flow["type"] not in ("form", "menu"):
        break
    step = "/api/config/config_entries/flow/" + flow["flow_id"]
    if flow["type"] == "menu":
        flow = call("POST", step, {"next_step_id": "broker"})
    else:
        answers = fill(flow["data_schema"])
        try:
            flow = call("POST", step, answers | {"broker": "mqtt", "port": 1883})
        except urllib.error.HTTPError as error:
            sys.exit(f"MQTT form refused: {error.read().decode()} {json.dumps(flow)}")
assert flow["type"] == "create_entry", flow

wait("entities appear", lambda: state("binary_sensor.miellat_running")["state"] == "on")
known = {s["entity_id"] for s in call("GET", "/api/states") if "miellat" in s["entity_id"]}
print("entities:", *sorted(known))
expected = {"event.miellat_alert", "button.miellat_test", "button.miellat_forget", "switch.miellat_pause",
            "switch.miellat_decoy_http", "switch.miellat_decoy_ftp", "switch.miellat_decoy_telnet"} | {
    "sensor.miellat_" + n for n in ("to_check", "threat", "last_alert", "last_ip", "last_severity", "alerts_24h", "alerts_7d",
                                     "known_devices", "alerts_http", "alerts_ftp", "alerts_telnet")}
assert expected <= known, expected - known

def panel(path, body=None, headers={}):
    request = urllib.request.Request("http://miellat:8099" + path, body, headers)
    with urllib.request.urlopen(request, timeout=10) as answer:
        return answer.read().decode()


def language(code):
    """What the panel does when it is opened in Home Assistant."""
    panel("/command", json.dumps({"action": "language", "language": code}).encode(), {"X-Miellat": "1"})


def name(entity):
    return state(entity)["attributes"]["friendly_name"]


assert name("button.miellat_test") == "Miellat Send test alert", "English comes first"
language("fr")
wait("entities follow the language", lambda: name("button.miellat_test") == "Miellat Envoyer une alerte de test")
call("POST", "/api/services/button/press", {"entity_id": "button.miellat_test"})
wait("the test button reaches the phone", sent("Alerte de test"))


def login(user, password="secret-word"):
    ftp = ftplib.FTP()
    try:
        ftp.connect("miellat", 2121, timeout=10)
        ftp.login(user, password)
    except (ftplib.error_perm, EOFError, ConnectionResetError):  # Refused, or decoy turned off.
        pass


login("intruder")
alert = wait("a login attempt reaches the phone", sent("« intruder »"))
assert alert["title"] == "Miellat : tentative d'identification", alert
buttons = alert["data"]["actions"]
assert len(buttons) == 2, alert
wait("extra actions run", sent('"extra": "high'))
assert not sent('"extra": "low')(), "extra action for a simple connection"
wait("counters follow", lambda: int(state("sensor.miellat_alerts_24h")["state"]) >= 2)
assert state("sensor.miellat_last_severity")["state"] == "high"
assert "intruder" in state("sensor.miellat_last_alert")["attributes"]["message"]
assert state("event.miellat_alert")["attributes"]["event_type"] == "login_attempt"

# Buttons of other notifications, or a malformed address, must do nothing.
for other in ("OTHER_APP_BUTTON", "MIELLAT_KNOWN_", 'MIELLAT_KNOWN_1.2.3.4","x":"'):
    call("POST", "/api/events/mobile_app_notification_action", {"action": other})
time.sleep(1)
assert state("sensor.miellat_known_devices")["state"] == "0"
call("POST", "/api/events/mobile_app_notification_action", {"action": buttons[1]["action"]})
wait("'always ignore' button works", lambda: state("sensor.miellat_known_devices")["state"] == "1")


def total():
    return int(state("sensor.miellat_alerts_24h")["state"])


def silent(user):
    """True when a login raises no alert, once the 1 second grouping delay is over."""
    time.sleep(1.5)
    before = total()
    login(user)
    time.sleep(1.5)
    return total() == before


assert silent("known"), "an ignored device still raises alerts"
call("POST", "/api/services/button/press", {"entity_id": "button.miellat_forget"})
wait("'forget' button works", lambda: state("sensor.miellat_known_devices")["state"] == "0")
assert not silent("forgotten"), "alerts do not come back"
call("POST", "/api/events/mobile_app_notification_action", {"action": buttons[0]["action"]})
assert silent("muted"), "'ignore' button does not work"
print("ok: 'ignore' button works")

assert "</html>" in panel("/")
shown = json.loads(panel("/data"))
assert shown["mqtt"] and shown["webhook"] and shown["heartbeat"] and [d["minutes"] for d in shown["ignored"]] == [60], shown
assert shown["summary"]["alerts_24h"] == total() == len(shown["details"]["recent"]), shown
try:
    panel("/reset", b"")
    sys.exit("FAILED: the panel accepts orders from other pages")
except urllib.error.HTTPError as error:
    assert error.code == 403
print("ok: the panel shows the same data")

# A noisy attacker must not hide what comes next: every alert goes through.
for n in range(1, 41):
    call("POST", "/api/webhook/test-alert", {
        "event_type": "login_attempt", "severity": "high", "ip": f"10.9.8.{n}",
        "title": "flood", "message": f"flood number {n}."})
wait("40 alerts in a row all reach the phone",
     lambda: sum(m.get("title") == "flood" for m in sink()) == 40, 15)

# The single automation, created like in the interface, with a real mobile app device.
def register(name, token):
    call("POST", "/api/mobile_app/registrations", {
        "app_id": "test", "app_name": "test", "app_version": "1", "device_name": name, "device_id": token,
        "manufacturer": "t", "model": "t", "os_name": "t", "os_version": "1", "supports_encryption": False,
        "app_data": {"push_token": token, "push_url": "http://sink:8000/push"}})
    return wait(f"{name} is registered", lambda: call(
        "POST", "/api/template", {"template": "{{ device_id('" + name + "') or '' }}"}))


def single(phone, **more):
    call("POST", "/api/config/automation/config/single", {"alias": "single", "use_blueprint": {
        "path": "miellat/miellat.yaml", "input": {"phone": phone, "offline_minutes": 0.1, **more, "extra_actions": [
            {"action": "rest_command.sink", "data": {"payload": {"single": "{{ severity }} {{ ip }}"}}}]}}})


phones = [register("Test phone", "push-test"), register("Téléphone de Léa", "push-second")]
assert not json.loads(panel("/data"))["linked"]
single(phones[0])  # A single phone, as saved by the first version.
wait("the single blueprint is loaded", lambda: state("automation.single")["state"] == "on")


def pushed(text, token="push-test"):
    return lambda: next((m for m in sink() if m.get("push_token") == token
                         and text in json.dumps(m, ensure_ascii=False)), None)


panel("/command", b'{"action":"test"}', {"X-Miellat": "1"})
wait("the test reaches the chosen phone", pushed("Alerte de test"))
wait("the panel knows that the automation works", lambda: json.loads(panel("/data"))["linked"])
assert not pushed("Alerte de test", "push-second")(), "a phone that was not chosen"
single(phones, button_title="Bloquer", button_actions=[
    {"action": "rest_command.sink", "data": {"payload": {"custom": "{{ ip }}"}}}])
time.sleep(2)
panel("/command", b'{"action":"forget"}', {"X-Miellat": "1"})
login("single")
alert = wait("a login attempt reaches the chosen phone", pushed("« single »"))
assert alert["data"]["tag"].startswith("miellat-") and "alertes en" in alert["message"], alert
second = wait("and the second one", pushed("« single »", "push-second"))
assert second["data"] == alert["data"], second
buttons = alert["data"]["actions"]
assert len(buttons) == 3 and alert["data"]["push"]["interruption-level"] == "active", alert
wait("extra actions of the single automation run", sent('"single": "high'))
call("POST", "/api/events/mobile_app_notification_action", {"action": buttons[2]["action"]})
address = buttons[2]["action"].split("_")[2]
wait("the user's own button runs their actions", sent('"custom": "' + address))
call("POST", "/api/events/mobile_app_notification_action", {"action": buttons[1]["action"]})
ignored = wait("'always ignore' button works there too", lambda: json.loads(panel("/data"))["ignored"])
assert ignored[0]["minutes"] is None, ignored
panel("/command", json.dumps({"action": "watch", "ip": ignored[0]["ip"]}).encode(), {"X-Miellat": "1"})

# What reacts at home, then goes back to normal. Two alerts in a row must not keep the light red.
lamp, siren, camera = "light.bed_light", "siren.siren", "camera.demo_camera"
reactions = {"extra_minimum": "critical", "lights": [lamp], "sirens": [siren], "reaction_seconds": 5, "camera": camera,
             "speakers": ["media_player.living_room"], "voice": "tts.demo_tts_en"}
call("POST", "/api/services/light/turn_on", {"entity_id": lamp, "rgb_color": [0, 0, 255]})
call("POST", "/api/services/siren/turn_off", {"entity_id": siren})
single(phones, **reactions)
time.sleep(2)
panel("/command", b'{"action":"clear"}', {"X-Miellat": "1"})
login("before-bait")
plain = wait("an alert below the chosen severity", pushed("« before-bait »"))
assert "image" not in plain["data"] and "\n" in plain["message"], plain
wait("the threat goes up", lambda: state("sensor.miellat_threat")["state"] == "suspicious")
time.sleep(1)
assert state(siren)["state"] == "off" and state(lamp)["attributes"]["rgb_color"] == [0, 0, 255], "reacted too early"
probe = urllib.request.Request("http://miellat:8080/shell?id", headers={"User-Agent": "Nikto"})
try:
    urllib.request.urlopen(probe, timeout=10)
except urllib.error.HTTPError as error:
    assert error.code == 404
wait("an attack tool is recognized", pushed("outil d'attaque"))
wait("a web attack is recognized", pushed("faille d'enregistreur"))
wait("the reaction ends", lambda: state(siren)["state"] == "on", 10)
wait("the siren stops", lambda: state(siren)["state"] == "off")
wait("the light goes back", lambda: state(lamp)["attributes"]["rgb_color"] == [0, 0, 255])
time.sleep(1)
with urllib.request.urlopen("http://miellat:8080/passwords.txt", timeout=10) as answer:
    bait = answer.read().decode().split("password: ")[1].strip()
login("backup", bait)
alert = wait("the fake password is recognized", pushed("mot de passe piège"))
assert alert["data"]["image"] == "/api/camera_proxy/" + camera, alert
wait("the light turns red", lambda: state(lamp)["attributes"]["rgb_color"] == [255, 0, 0])
wait("the siren is on", lambda: state(siren)["state"] == "on")
wait("the speaker talks", lambda: state("media_player.living_room")["state"] == "playing")
wait("the threat is an attack", lambda: state("sensor.miellat_threat")["state"] == "attack")
login("backup", bait)
wait("the light goes back", lambda: state(lamp)["attributes"]["rgb_color"] == [0, 0, 255])
wait("the siren stops", lambda: state(siren)["state"] == "off")
time.sleep(1.5)
assert state(lamp)["attributes"]["rgb_color"] == [0, 0, 255] and not [
    s for s in call("GET", "/api/states") if s["entity_id"].endswith("_before")], "leftovers"
assert bait not in open("/log/sink").read(), "fake password leaked"
single(phones)
time.sleep(2)

# Network scan and isolation. The automation acts, the app only asks.
import socket


def order(**command):
    return json.loads(panel("/command", json.dumps(command).encode(), {"X-Miellat": "1"}))


own, broker = (socket.gethostbyname(host) for host in ("miellat", "mqtt"))
order(action="place", address=own + "/28", gateway=None, offset=0)
order(action="hosts", hosts=[{"ip": broker, "name": "Broker", "mac": "02-00-5e-10-00-83"}])
before = total()
order(action="scan")
wait("the scan ends", lambda: json.loads(panel("/data"))["network"]["scanned"], 60)
found = {d["ip"]: d for d in json.loads(panel("/network"))}
assert [p["service"] for p in found[broker]["open"]] == ["mqtt"] and own not in found, found
assert total() == before, "the scan raised an alert"
wait("Home Assistant counts them", lambda: state("sensor.miellat_to_check")["state"] == "0")


def phase():
    return json.loads(panel("/data"))["defense"]["isolated"].get(broker, {}).get("phase")


def ways():
    return json.loads(panel("/data"))["defense"]["ways"]


def add(kind, file, **inputs):
    """Creates an automation like in the interface, and waits for the app to know it."""
    way = "automation.cut_" + kind
    call("POST", "/api/config/automation/config/cut_" + kind, {"alias": "cut_" + kind, "use_blueprint": {
        "path": f"miellat/{file}.yaml", "input": inputs}})
    wait(f"{file} is valid", lambda: state(way)["state"] == "on")
    return way


def remove(kind):
    call("DELETE", "/api/config/automation/config/cut_" + kind)


def asked(check):
    """What the open panel does: asks, then looks at the answers."""
    def look():
        order(action="check")
        time.sleep(0.5)
        return check()
    return look


for router in ("unifi", "netgear", "tplink_router"):
    assert call("POST", "/api/config/config_entries/flow", {"handler": router})["type"] == "create_entry", router
wait("the fake routers are there", lambda: state("switch.unifi_client") and state("switch.netgear_client"))
isolate = {"action": "isolate", "ip": broker, "mac": "02:00:5E:10:00:83", "minutes": 60}
mac, lower = [isolate["mac"]], isolate["mac"].lower()
plug = "switch.decorative_lights"
told = f"{isolate['mac']} Broker {broker} 60"


def turned(entity, value):
    return lambda: state(entity)["state"] == value


# For each means: what it can isolate, what shows that the device is cut off, then back.
router = call("POST", "/api/template", {"template": "{{ device_id('tplink_router client') }}"})
means = {
    "tplink": ("isolement_tplink", {"router": router}, None, turned("sensor.blocked", isolate["mac"]), turned("sensor.blocked", "none")),
    "unifi": ("isolement_unifi", {}, mac, turned("switch.unifi_client", "on"), turned("switch.unifi_client", "off")),
    "netgear": ("isolement_netgear", {}, mac, turned("switch.netgear_client", "off"), turned("switch.netgear_client", "on")),
    "plug": ("isolement_prise", {"device_mac": "02-00-5e-10-00-83", "plug": plug}, mac, turned(plug, "off"), turned(plug, "on")),
    "wifi": ("isolement_wifi", {"wifi": plug}, None, turned(plug, "off"), turned(plug, "on")),
    "script": ("isolement_wifi", {"isolate_script": "script.cut_off", "restore_script": "script.cut_on"}, None,
               sent(f'"cut_off": "{told}"'), sent(f'"cut_on": "{told}"')),
}
assert not ways() and not order(**isolate)["defense"]["ready"] and phase() is None, "nothing can isolate yet"
add("half", "isolement_wifi", isolate_script="script.cut_off")
for kind, (file, inputs, macs, off, on) in means.items():
    way = add(kind, file, **inputs)
    known = wait(f"the app knows {kind}", asked(lambda: ways().get(way)))
    assert (known["kind"], known["macs"], known["shared"]) == (kind, macs, kind == "wifi"), known
    order(**isolate, way=way)
    wait(f"{kind} isolates", off)
    wait("and the app knows it", lambda: phase() == "isolated")
    order(action="restore", ip=broker)
    wait(f"{kind} restores", on)
    wait("and the app knows it too", lambda: phase() is None)
assert set(ways()) == {"automation.cut_" + kind for kind in means}, "a script without the other"
order(**isolate)
wait("the closest means is chosen", turned(plug, "off"))
assert json.loads(panel("/data"))["defense"]["isolated"][broker]["way"] == "automation.cut_plug"
wait("and the app knows it", lambda: phase() == "isolated")
order(action="restore", ip=broker)
wait("the device is back", lambda: phase() is None)
for kind in ("half", *means):
    remove(kind)
wait("deleted automations are forgotten", asked(lambda: not ways()))
way = add("broken", "isolement_wifi", isolate_script="script.cut_broken", restore_script="script.cut_on")
wait("the app knows it", asked(lambda: ways().get(way)))
order(**isolate)
time.sleep(3)
assert phase() == "asked", "a failed action was taken for a success"
order(action="restore", ip=broker)
wait("a device can be restored after a failure", lambda: phase() is None)
remove("broken")
single(phones)
time.sleep(2)

# An alert raised while Home Assistant restarts must not be lost.
time.sleep(1.5)
open("/log/restart", "w").close()
wait("Home Assistant is stopped", lambda: os.path.exists("/log/stopped"), 60)
login("while-down")
assert not pushed("« while-down »")()
wait("an alert raised during a restart arrives afterwards", pushed("« while-down »"), 150)
time.sleep(1)
assert sum("« while-down »" in m.get("message", "") and "tentative" in m["title"] and m.get("push_token") == "push-test"
           for m in sink()) == 1, "sent twice"
assert not json.loads(panel("/data"))["late"]
wait("sensors are back", lambda: int(state("sensor.miellat_alerts_7d")["state"]) > 0, 60)

# Everything can be driven from Home Assistant, and whatever lowers the protection is told.
call("POST", "/api/services/button/press", {"entity_id": "button.miellat_forget"})
for entity, off, message in (("switch.miellat_pause", "turn_on", "en pause pendant 60 min"),
                             ("switch.miellat_decoy_ftp", "turn_off", "Leurre FTP coupé")):
    before = state(entity)["state"]
    call("POST", "/api/services/switch/" + off, {"entity_id": entity})
    wait(f"{entity} answers", lambda: state(entity)["state"] != before)
    wait("the phone is told", sent(message))
    assert silent("off"), entity
    call("POST", "/api/services/switch/toggle", {"entity_id": entity})
    wait(f"{entity} goes back", lambda: state(entity)["state"] == before)
    assert not silent("back"), entity
call("POST", "/api/services/mqtt/publish", {"topic": "miellat/command", "payload": json.dumps(
    {"action": "ignore", "ip": buttons[0]["action"].split("_")[2], "minutes": 60})})
wait("the ignored list has its end", lambda: state(
    "sensor.miellat_known_devices")["attributes"]["ignored"][0]["until"])

call("POST", "/api/services/automation/trigger", {"entity_id": "automation.weekly"})
wait("weekly summary is sent", sent("alerte(s) en 7 jours"))
# The same automation speaks the other language, and the English blueprints are valid.
time.sleep(1.5)
language("en")
wait("the language reaches Home Assistant",
     lambda: state("binary_sensor.miellat_running")["attributes"]["language"] == "en")
panel("/command", b'{"action":"forget"}', {"X-Miellat": "1"})
login("english")
alert = wait("alerts are in English", pushed('username \\"english\\"'))
assert [b["title"] for b in alert["data"]["actions"]][:2] == ["Ignore for 1 h", "Always ignore"], alert
for file, inputs in {"miellat_en": {"phone": phones}, "alert_en": {"webhook_id": "en-alert"},
                     "silence_en": {"webhook_id": "en-beat"}, "summary_en": {"notify_action": "script.sink"},
                     "isolation_tplink": {"router": router}, "isolation_unifi": {}, "isolation_netgear": {},
                     "isolation_plug": {"device_mac": isolate["mac"], "plug": plug}, "isolation_wifi": {"wifi": plug}}.items():
    call("POST", "/api/config/automation/config/" + file, {"alias": file, "use_blueprint": {
        "path": f"miellat/{file}.yaml", "input": inputs}})
    wait(f"{file} is valid", lambda: state("automation." + file)["state"] == "on")
call("POST", "/api/services/automation/trigger", {"entity_id": "automation.summary_en"})
wait("the English summary is sent", sent("alert(s) in 7 days"))
wait("the English means of isolation answer", asked(lambda: len(ways()) == 5))
for file in ("miellat_en", "alert_en", "silence_en", "summary_en", *(f"isolation_{kind}" for kind in (
        "tplink", "unifi", "netgear", "plug", "wifi"))):
    call("DELETE", "/api/config/automation/config/" + file)
language("fr")
wait("back to French", lambda: state("binary_sensor.miellat_running")["attributes"]["language"] == "fr")

panel("/reset", b"", {"X-Miellat": "1"})
wait("the panel clears the counters", lambda: total() == 0)
assert not sent("secret-word")(), "password leaked"
open("/log/stop", "w").close()
wait("stopping is noticed over MQTT", lambda: state("binary_sensor.miellat_running")["state"] == "off")
wait("silence is reported", sent("ne répond plus"))
for token in ("push-test", "push-second"):
    wait(f"the single automation reports it to {token}", pushed("ne répond plus", token))
print("ALL OK")
