"""Drives a real Home Assistant through its public API. Runs on the test network."""
import ftplib, json, sys, time, urllib.error, urllib.parse, urllib.request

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
wait("'known device' button works", lambda: state("sensor.honeypot_known_devices")["state"] == "1")


def total():
    return int(state("sensor.honeypot_alerts_24h")["state"])


def silent(user):
    """True when a login raises no alert, once the 1 second grouping delay is over."""
    time.sleep(1.5)
    before = total()
    login(user)
    time.sleep(1.5)
    return total() == before


assert silent("known"), "a known device still raises alerts"
call("POST", "/api/services/button/press", {"entity_id": "button.honeypot_forget"})
wait("'forget' button works", lambda: state("sensor.honeypot_known_devices")["state"] == "0")
assert not silent("forgotten"), "alerts do not come back"
call("POST", "/api/events/mobile_app_notification_action", {"action": buttons[0]["action"]})
assert silent("muted"), "'ignore' button does not work"
print("ok: 'ignore' button works")

# A noisy attacker must not hide what comes next: every alert goes through.
for n in range(1, 41):
    call("POST", "/api/webhook/test-alert", {
        "event_type": "login_attempt", "severity": "high", "ip": f"10.9.8.{n}",
        "title": "flood", "message": f"flood number {n}."})
wait("40 alerts in a row all reach the phone",
     lambda: sum(m.get("title") == "flood" for m in sink()) == 40, 15)

call("POST", "/api/services/automation/trigger", {"entity_id": "automation.weekly"})
wait("weekly summary is sent", sent("alerte(s) en 7 jours"))
assert not sent("secret-word")(), "password leaked"
open("/log/stop", "w").close()
wait("stopping is noticed over MQTT", lambda: state("binary_sensor.honeypot_running")["state"] == "off")
wait("silence is reported", sent("ne répond plus"))
print("ALL OK")
