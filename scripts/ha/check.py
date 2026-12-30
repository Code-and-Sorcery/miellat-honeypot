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
        except (urllib.error.URLError, OSError, KeyError):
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

wait("entities appear", lambda: state("binary_sensor.honeypot_running")["state"] == "on")
known = {s["entity_id"] for s in call("GET", "/api/states") if "honeypot" in s["entity_id"]}
print("entities:", *sorted(known))
expected = {"event.honeypot_alert", "button.honeypot_test", "button.honeypot_forget"} | {
    "sensor.honeypot_" + n for n in ("last_alert", "last_ip", "last_severity", "alerts_24h", "alerts_7d",
                                     "known_devices", "alerts_http", "alerts_ftp", "alerts_telnet")}
assert expected <= known, expected - known

call("POST", "/api/services/button/press", {"entity_id": "button.honeypot_test"})
wait("the test button reaches the phone", sent("Alerte de test"))


def panel(path, body=None, headers={}):
    request = urllib.request.Request("http://honeypot:8099" + path, body, headers)
    with urllib.request.urlopen(request, timeout=10) as answer:
        return answer.read().decode()


def login(user):
    ftp = ftplib.FTP()
    ftp.connect("honeypot", 2121, timeout=10)
    try:
        ftp.login(user, "secret-word")
    except ftplib.error_perm:
        pass


login("intruder")
alert = wait("a login attempt reaches the phone", sent("« intruder »"))
assert alert["title"] == "Honeypot : tentative d'identification", alert
buttons = alert["data"]["actions"]
assert len(buttons) == 2, alert
wait("extra actions run", sent('"extra": "high'))
assert not sent('"extra": "low')(), "extra action for a simple connection"
wait("counters follow", lambda: int(state("sensor.honeypot_alerts_24h")["state"]) >= 2)
assert state("sensor.honeypot_last_severity")["state"] == "high"
assert "intruder" in state("sensor.honeypot_last_alert")["attributes"]["message"]
assert state("event.honeypot_alert")["attributes"]["event_type"] == "login_attempt"

# Buttons of other notifications, or a malformed address, must do nothing.
for other in ("OTHER_APP_BUTTON", "HONEYPOT_KNOWN_", 'HONEYPOT_KNOWN_1.2.3.4","x":"'):
    call("POST", "/api/events/mobile_app_notification_action", {"action": other})
time.sleep(1)
assert state("sensor.honeypot_known_devices")["state"] == "0"
call("POST", "/api/events/mobile_app_notification_action", {"action": buttons[1]["action"]})
wait("'always ignore' button works", lambda: state("sensor.honeypot_known_devices")["state"] == "1")


def total():
    return int(state("sensor.honeypot_alerts_24h")["state"])


def silent(user):
    """True when a login raises no alert, once the 1 second grouping delay is over."""
    time.sleep(1.5)
    before = total()
    login(user)
    time.sleep(1.5)
    return total() == before


assert silent("known"), "an ignored device still raises alerts"
call("POST", "/api/services/button/press", {"entity_id": "button.honeypot_forget"})
wait("'forget' button works", lambda: state("sensor.honeypot_known_devices")["state"] == "0")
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


def single(phone):
    call("POST", "/api/config/automation/config/single", {"alias": "single", "use_blueprint": {
        "path": "honeypot/honeypot.yaml", "input": {"phone": phone, "offline_minutes": 0.1, "extra_actions": [
            {"action": "rest_command.sink", "data": {"payload": {"single": "{{ severity }} {{ ip }}"}}}]}}})


phones = [register("Test phone", "push-test"), register("Téléphone de Léa", "push-second")]
assert not json.loads(panel("/data"))["linked"]
single(phones[0])  # A single phone, as saved by the first version.
wait("the single blueprint is loaded", lambda: state("automation.single")["state"] == "on")


def pushed(text, token="push-test"):
    return lambda: next((m for m in sink() if m.get("push_token") == token
                         and text in json.dumps(m, ensure_ascii=False)), None)


panel("/command", b'{"action":"test"}', {"X-Honeypot": "1"})
wait("the test reaches the chosen phone", pushed("Alerte de test"))
wait("the panel knows that the automation works", lambda: json.loads(panel("/data"))["linked"])
assert not pushed("Alerte de test", "push-second")(), "a phone that was not chosen"
single(phones)
time.sleep(2)
panel("/command", b'{"action":"forget"}', {"X-Honeypot": "1"})
login("single")
alert = wait("a login attempt reaches the chosen phone", pushed("« single »"))
second = wait("and the second one", pushed("« single »", "push-second"))
assert second["data"] == alert["data"], second
buttons = alert["data"]["actions"]
assert len(buttons) == 2 and alert["data"]["push"]["interruption-level"] == "active", alert
wait("extra actions of the single automation run", sent('"single": "high'))
call("POST", "/api/events/mobile_app_notification_action", {"action": buttons[1]["action"]})
ignored = wait("'always ignore' button works there too", lambda: json.loads(panel("/data"))["ignored"])
assert ignored[0]["minutes"] is None, ignored
panel("/command", json.dumps({"action": "watch", "ip": ignored[0]["ip"]}).encode(), {"X-Honeypot": "1"})

# An alert raised while Home Assistant restarts must not be lost.
time.sleep(1.5)
open("/log/restart", "w").close()
wait("Home Assistant is stopped", lambda: os.path.exists("/log/stopped"), 60)
login("while-down")
assert not pushed("« while-down »")()
wait("an alert raised during a restart arrives afterwards", pushed("« while-down »"), 150)
time.sleep(1)
assert sum("« while-down »" in json.dumps(m, ensure_ascii=False) and m.get("push_token") == "push-test"
           for m in sink()) == 1, "sent twice"
assert not json.loads(panel("/data"))["late"]
wait("sensors are back", lambda: int(state("sensor.honeypot_alerts_7d")["state"]) > 0, 60)

call("POST", "/api/services/automation/trigger", {"entity_id": "automation.weekly"})
wait("weekly summary is sent", sent("alerte(s) en 7 jours"))
panel("/reset", b"", {"X-Honeypot": "1"})
wait("the panel clears the counters", lambda: total() == 0)
assert not sent("secret-word")(), "password leaked"
open("/log/stop", "w").close()
wait("stopping is noticed over MQTT", lambda: state("binary_sensor.honeypot_running")["state"] == "off")
wait("silence is reported", sent("ne répond plus"))
for token in ("push-test", "push-second"):
    wait(f"the single automation reports it to {token}", pushed("ne répond plus", token))
print("ALL OK")
