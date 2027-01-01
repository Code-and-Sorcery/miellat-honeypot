use super::*;
use crate::hub::TOPIC_ISOLATE;
use crate::hub::TOPIC_RESULT;

#[test]
fn discovery_fits_in_one_packet() {
    let text = discovery(Lang::En).to_string();
    assert!(text.len() < 30 * 1024, "{}", text.len());
    assert_eq!(
        discovery(Lang::En)["components"].as_object().unwrap().len(),
        62
    );
}

use crate::config::Options;
use crate::hub::TOPIC_NOTIFY;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

#[test]
fn discovery_content() {
    let d = discovery(Lang::En);
    let c = &d["components"];
    assert!(c["running"].get("availability_topic").is_none());
    assert!(c["running"].get("icon").is_none());
    assert_eq!(c["alert"]["availability_topic"], TOPIC_STATUS);
    assert_eq!(c["alert"]["icon"], "mdi:shield-alert");
    assert_eq!(
        c["alerts_7d"]["value_template"],
        "{{ value_json.alerts_7d }}"
    );
    assert_eq!(c["alerts_ftp"]["enabled_by_default"], true);
    assert_eq!(c["alerts_rdp"]["enabled_by_default"], false);
    assert_eq!(c["decoy_ftp"]["enabled_by_default"], true);
    assert_eq!(c["decoy_rdp"]["enabled_by_default"], false);
    // The commands behind the entities must be understood.
    let orders =
        c.as_object().unwrap().values().flat_map(|c| {
            ["payload_on", "payload_off", "payload_press"].map(|key| c[key].as_str())
        });
    let orders: Vec<_> = orders.flatten().filter(|o| o.starts_with('{')).collect();
    assert_eq!(orders.len(), 2 * 25 + 3);
    let hub = Hub::new(&Options::default(), "/nonexistent/s.json".into()).unwrap();
    assert!(orders.iter().all(|o| hub.understands(o)));
    assert_eq!(c["last_severity"]["options"][2], "critical");
    assert_eq!(c["known_devices"]["entity_category"], "diagnostic");
}

/// Answers one HTTP request, like the Supervisor would.
async fn supervisor(answers: Vec<String>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        for answer in answers {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut data = [0; 2048];
            let n = stream.read(&mut data).await.unwrap();
            let text = String::from_utf8_lossy(&data[..n]).into_owned();
            assert!(text.starts_with("GET /services/mqtt "));
            assert!(text.contains("Authorization: Bearer secret"));
            stream.write_all(answer.as_bytes()).await.unwrap();
        }
    });
    base
}

fn found(port: u16, extra: &str) -> String {
    format!(
        "HTTP/1.0 200 OK\r\n\r\n{{\"result\":\"ok\",\"data\":{{\"host\":\"127.0.0.1\",\"port\":{port}{extra}}}}}"
    )
}

#[tokio::test]
async fn broker_errors() {
    let error = async |answer: String| {
        let base = supervisor(vec![answer]).await;
        broker(&base, "secret").await.err().unwrap()
    };
    assert!(
        error("HTTP/1.0 400 Bad\r\n\r\n".into())
            .await
            .contains("400")
    );
    assert!(
        error("HTTP/1.0 200 OK\r\n\r\nnope".into())
            .await
            .contains("expected")
    );
    assert!(error(found(1, r#","ssl":true"#)).await.contains("TLS"));
    assert!(broker("https://x", "secret").await.is_err());
}

/// Reads one MQTT packet: type byte and body.
async fn packet(stream: &mut TcpStream) -> (u8, Vec<u8>) {
    let kind = stream.read_u8().await.unwrap();
    let (mut length, mut shift) = (0usize, 0);
    loop {
        let byte = stream.read_u8().await.unwrap();
        length |= usize::from(byte & 127) << shift;
        shift += 7;
        if byte < 128 {
            break;
        }
    }
    let mut body = vec![0; length];
    stream.read_exact(&mut body).await.unwrap();
    (kind, body)
}

/// Waits for a message on a topic, acknowledging everything on the way.
async fn message(stream: &mut TcpStream, wanted: &str) -> (bool, String) {
    loop {
        let (kind, body) = packet(stream).await;
        if kind >> 4 == 8 {
            assert!(String::from_utf8_lossy(&body).contains(TOPIC_COMMAND));
            stream
                .write_all(&[0x90, 3, body[0], body[1], 1])
                .await
                .unwrap();
        }
        if kind >> 4 == 3 {
            let n = usize::from(body[1]);
            let topic = String::from_utf8_lossy(&body[2..2 + n]).into_owned();
            stream
                .write_all(&[0x40, 2, body[2 + n], body[3 + n]])
                .await
                .unwrap();
            if topic == wanted {
                let text = String::from_utf8_lossy(&body[4 + n..]).into_owned();
                return (kind & 1 == 1, text);
            }
        }
    }
}

async fn publish(stream: &mut TcpStream, topic: &str, text: &str, retain: bool) {
    let mut data = vec![
        0x30 | u8::from(retain),
        (2 + topic.len() + text.len()) as u8,
    ];
    data.extend([0, topic.len() as u8]);
    data.extend(topic.bytes().chain(text.bytes()));
    stream.write_all(&data).await.unwrap();
}

async fn accept(listener: &TcpListener) -> (TcpStream, String) {
    let (mut stream, _) = listener.accept().await.unwrap();
    let (kind, connect) = packet(&mut stream).await;
    assert_eq!(kind, 0x10);
    stream.write_all(&[0x20, 2, 0, 0]).await.unwrap();
    (stream, String::from_utf8_lossy(&connect).into_owned())
}

#[tokio::test]
async fn full_session() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let refused = || "HTTP/1.0 400 Bad\r\n\r\n".to_string();
    // Refused twice, as when the broker is not installed yet.
    let credentials = found(port, r#","username":"addons","password":"pw""#);
    let base = supervisor(vec![refused(), refused(), credentials]).await;
    let hub = Arc::new(Hub::new(&Options::default(), "/nonexistent/s.json".into()).unwrap());
    say_goodbye(&hub).await; // Not connected yet: nothing happens.
    let task = tokio::spawn(run(hub.clone(), base, "secret".into()));

    let (mut stream, connect) = accept(&listener).await;
    for part in ["addons", "pw", TOPIC_STATUS, "offline"] {
        assert!(connect.contains(part));
    }
    let (retained, config) = message(&mut stream, TOPIC_DISCOVERY).await;
    assert!(retained && config.contains("miellat_alerts_24h"));
    assert_eq!(
        message(&mut stream, TOPIC_STATUS).await,
        (true, "online".into())
    );
    assert!(message(&mut stream, TOPIC_STATE).await.0);

    // Retained commands and other topics are ignored, a normal command is run.
    let known = |n: u8| format!(r#"{{"action":"known","ip":"10.0.0.{n}"}}"#);
    publish(&mut stream, TOPIC_COMMAND, &known(1), true).await;
    publish(&mut stream, "miellat/other", &known(2), false).await;
    publish(&mut stream, TOPIC_COMMAND, &known(3), false).await;
    let (_, state) = message(&mut stream, TOPIC_STATE).await;
    assert!(state.contains(r#""known":["10.0.0.3"]"#), "{state}");
    let (_, answer) = message(&mut stream, TOPIC_RESULT).await;
    assert!(answer.contains(r#""ok":true"#), "{answer}");

    // Mistakes are answered too, with what helps to find the sender.
    let wrong = r#"{"action":"nope","request":"mine"}"#;
    publish(&mut stream, TOPIC_COMMAND, wrong, false).await;
    let (retained, answer) = message(&mut stream, TOPIC_RESULT).await;
    assert!(!retained && answer.contains(r#""ok":false"#) && answer.contains("mine"));

    // The end of an ignored device is told without waiting for the next alert.
    let short = r#"{"action":"ignore","ip":"10.0.0.9","minutes":1}"#;
    publish(&mut stream, TOPIC_COMMAND, short, false).await;
    assert!(
        message(&mut stream, TOPIC_STATE)
            .await
            .1
            .contains("10.0.0.9")
    );
    hub.end_ignored();
    let state = timeout(RESEND * 3, message(&mut stream, TOPIC_STATE)).await;
    assert!(!state.unwrap().1.contains("10.0.0.9"));

    hub.test();
    let (retained, event) = message(&mut stream, TOPIC_EVENT).await;
    assert!(!retained && event.contains(r#""event_type":"test""#));

    // Once the automation has answered, an alert without an answer is sent again.
    let (retained, first) = message(&mut stream, TOPIC_NOTIFY).await;
    assert!(!retained && first.contains(r#""id":1"#), "{first}");
    let received = |id: u8| format!(r#"{{"action":"received","id":{id}}}"#);
    publish(&mut stream, TOPIC_COMMAND, &received(1), false).await;
    let linked = async || {
        while hub.panel()["linked"] != true {
            sleep(SECOND / 100).await;
        }
    };
    timeout(SECOND * 5, linked()).await.unwrap();
    hub.test();
    assert!(
        message(&mut stream, TOPIC_NOTIFY)
            .await
            .1
            .contains(r#""id":2"#)
    );
    let again = timeout(RESEND * 3, message(&mut stream, TOPIC_NOTIFY)).await;
    assert!(again.unwrap().1.contains(r#""id":2"#));
    publish(&mut stream, TOPIC_COMMAND, &received(2), false).await;

    // Automations that isolate are asked again from time to time.
    let asked = timeout(RESEND * ASK * 3, message(&mut stream, TOPIC_ISOLATE)).await;
    assert!(asked.unwrap().1.contains("check"));

    // Reconnects by itself, and announces itself again.
    drop(stream);
    let (mut stream, _) = accept(&listener).await;
    assert_eq!(message(&mut stream, TOPIC_STATUS).await.1, "online");
    let bye = tokio::spawn(async move { say_goodbye(&hub).await });
    let status = timeout(Duration::from_secs(5), message(&mut stream, TOPIC_STATUS));
    assert_eq!(status.await.unwrap(), (true, "offline".into()));
    bye.await.unwrap();
    task.abort();
}

#[tokio::test]
async fn broker_without_password() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = supervisor(vec![found(listener.local_addr().unwrap().port(), "")]).await;
    let hub = Arc::new(Hub::new(&Options::default(), "/nonexistent/s.json".into()).unwrap());
    let task = tokio::spawn(run(hub, base, "secret".into()));
    let (_, connect) = accept(&listener).await;
    assert!(connect.ends_with("offline"), "{connect}");
    task.abort();
}

#[test]
fn merging_objects() {
    let merged = merge(json!({"a": 1, "b": 1}), json!({"b": 2, "c": 3}));
    assert_eq!(merged, json!({"a": 1, "b": 2, "c": 3}));
}

#[test]
fn entities_have_french_names() {
    let (en, fr) = (discovery(Lang::En), discovery(Lang::Fr));
    for (id, entity) in en["components"].as_object().unwrap() {
        let other = &fr["components"][id];
        assert_ne!(entity["name"], other["name"], "{id} is not translated");
        assert_eq!(entity["unique_id"], other["unique_id"]);
    }
}
