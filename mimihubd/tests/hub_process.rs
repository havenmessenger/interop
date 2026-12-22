//! The hub run as the built binary: what a clean stop leaves on disk, and which certificates it starts with.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use mimihubd::Provider;
use rcgen::ExtendedKeyUsagePurpose::{self, ClientAuth, ServerAuth};

const DOMAIN: &str = "hub.example";
const ROOM: &str = "mimi://hub.example/r/stopping";
/// How long the hub may take to start, to stop, or to refuse.
const PATIENCE: Duration = Duration::from_secs(60);

fn fresh_dir(test: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "mimihubd_hub_process_{test}_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Write `<name>.pem` and `<name>.key` for the hub's domain with these extended key usages, and the CA as `ca.pem`.
fn certificate(dir: &Path, name: &str, usages: Vec<ExtendedKeyUsagePurpose>) {
    let mut ca = rcgen::CertificateParams::new(vec![]).unwrap();
    ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_key = rcgen::KeyPair::generate().unwrap();
    std::fs::write(dir.join("ca.pem"), ca.self_signed(&ca_key).unwrap().pem()).unwrap();
    let ca = rcgen::Issuer::new(ca, ca_key);
    let mut leaf = rcgen::CertificateParams::new(vec![DOMAIN.to_owned()]).unwrap();
    leaf.extended_key_usages = usages;
    let key = rcgen::KeyPair::generate().unwrap();
    std::fs::write(
        dir.join(format!("{name}.pem")),
        leaf.signed_by(&key, &ca).unwrap().pem(),
    )
    .unwrap();
    std::fs::write(dir.join(format!("{name}.key")), key.serialize_pem()).unwrap();
}

fn free_address() -> SocketAddr {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
}

/// A hub in `dir` with `server.pem`, its operator's listener on `operator`, and `more` settings.
fn start(dir: &Path, operator: SocketAddr, more: &[(&str, PathBuf)]) -> Child {
    let mut hub = Command::new(env!("CARGO_BIN_EXE_mimihubd"));
    hub.env_clear()
        .env("MIMI_PROVIDER_DOMAIN", DOMAIN)
        .env("MIMI_BIND_ADDR", "127.0.0.1:0")
        .env("MIMI_ADMIN_BIND_ADDR", operator.to_string())
        .env("MIMI_DB_PATH", dir.join("hub.db"))
        .env("MIMI_SERVER_CERT", dir.join("server.pem"))
        .env("MIMI_SERVER_KEY", dir.join("server.key"))
        .env("MIMI_CLIENT_CA", dir.join("ca.pem"))
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    for (name, value) in more {
        hub.env(name, value);
    }
    hub.spawn().unwrap()
}

/// Wait until the operator's listener answers, which it does only once the store is open.
fn wait_until_serving(hub: &mut Child, operator: SocketAddr) {
    let deadline = Instant::now() + PATIENCE;
    while TcpStream::connect(operator).is_err() {
        assert!(
            hub.try_wait().unwrap().is_none(),
            "the hub ended instead of serving"
        );
        assert!(Instant::now() < deadline, "the hub did not start in time");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Wait for the process to end by itself and take what it said. One that does not end is killed, and fails the test.
fn ended(mut hub: Child) -> Output {
    let deadline = Instant::now() + PATIENCE;
    while hub.try_wait().unwrap().is_none() {
        if Instant::now() > deadline {
            hub.kill().unwrap();
            let said = hub.wait_with_output().unwrap().stderr;
            panic!(
                "the hub did not end: {}",
                String::from_utf8_lossy(&said).into_owned()
            );
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    hub.wait_with_output().unwrap()
}

/// What `systemctl stop` sends.
fn terminate(hub: &Child) {
    let sent = Command::new("sh")
        .args(["-c", &format!("kill -TERM {}", hub.id())])
        .status()
        .unwrap();
    assert!(sent.success());
}

fn user(number: usize) -> String {
    format!("mimi://{DOMAIN}/u/user{number}")
}

/// Add one participant through the operator's listener; `true` only when the hub said it is done.
fn add_participant(operator: SocketAddr, user: &str) -> bool {
    let quoted = |uri: &str| uri.replace(':', "%3A").replace('/', "%2F");
    let request = format!(
        "POST /mimi/v1/addParticipant?room={}&member={} HTTP/1.1\r\nHost: {operator}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        quoted(ROOM),
        quoted(user)
    );
    let mut answer = String::new();
    TcpStream::connect(operator)
        .and_then(|mut stream| {
            stream.set_read_timeout(Some(PATIENCE))?;
            stream.write_all(request.as_bytes())?;
            stream.read_to_string(&mut answer)
        })
        .is_ok()
        && answer.starts_with("HTTP/1.1 2")
}

/// The room's participants as the database file at `db` has them by itself, copied away from its log.
fn participants_in_the_file_alone(db: &Path, dir: &Path) -> Vec<String> {
    let lone = dir.join("lone");
    std::fs::create_dir_all(&lone).unwrap();
    std::fs::copy(db, lone.join("hub.db")).unwrap();
    Provider::open(DOMAIN, lone.join("hub.db").to_str().unwrap())
        .unwrap()
        .list_participants(ROOM)
        .unwrap()
        .into_iter()
        .map(|(member, _)| member)
        .collect()
}

#[test]
fn after_a_clean_stop_the_database_file_alone_has_every_change_the_hub_confirmed() {
    let dir = fresh_dir("clean_stop");
    certificate(&dir, "server", vec![]);
    let operator = free_address();
    let mut hub = start(&dir, operator, &[]);
    wait_until_serving(&mut hub, operator);

    // Writers that go on through the stop: the operator's listener is not drained, so the last of these changes are
    // made while the hub is ending.
    let next = Arc::new(AtomicUsize::new(0));
    let writers: Vec<_> = (0..4)
        .map(|_| {
            let next = next.clone();
            std::thread::spawn(move || {
                let mut confirmed = Vec::new();
                loop {
                    let user = user(next.fetch_add(1, Ordering::Relaxed));
                    if !add_participant(operator, &user) {
                        return confirmed;
                    }
                    confirmed.push(user);
                }
            })
        })
        .collect();
    let deadline = Instant::now() + PATIENCE;
    while next.load(Ordering::Relaxed) < 40 {
        assert!(Instant::now() < deadline, "the hub takes no changes");
        std::thread::sleep(Duration::from_millis(10));
    }
    let log = dir.join("hub.db-wal");
    assert!(
        std::fs::metadata(&log).unwrap().len() > 0,
        "changes are in the log while the hub runs, or this test shows nothing"
    );

    terminate(&hub);
    let ran = ended(hub);
    let confirmed: Vec<String> = writers
        .into_iter()
        .flat_map(|writer| writer.join().unwrap())
        .collect();

    let said = String::from_utf8_lossy(&ran.stderr);
    assert!(ran.status.success(), "a clean stop is a success: {said}");
    let kept = participants_in_the_file_alone(&dir.join("hub.db"), &dir);
    let lost: Vec<_> = confirmed
        .iter()
        .filter(|user| !kept.contains(user))
        .collect();
    assert!(
        lost.is_empty(),
        "CLEAN-STOP-SETTLES: {} of {} confirmed changes are not in the file alone: {lost:?}",
        lost.len(),
        confirmed.len()
    );
    assert!(confirmed.len() >= 30, "the hub confirmed changes: {said}");
    assert!(said.contains("alone is the whole store"), "{said}");
    std::fs::remove_dir_all(dir).unwrap();
}

/// The hub in `dir` must end by itself with an error that names `setting`, and make no store.
fn refuses_to_start(dir: &Path, more: &[(&str, PathBuf)], setting: &str) {
    let ran = ended(start(dir, free_address(), more));
    let said = String::from_utf8_lossy(&ran.stderr);
    assert!(!ran.status.success(), "{said}");
    assert!(
        said.contains(&format!("{setting} cannot be the client certificate")),
        "START-REFUSED: the refusal names {setting}: {said}"
    );
    assert!(
        !dir.join("hub.db").exists(),
        "a hub that does not start leaves no store behind"
    );
}

/// The hub in `dir` must serve; it is then stopped.
fn starts(dir: &Path, more: &[(&str, PathBuf)]) {
    let operator = free_address();
    let mut hub = start(dir, operator, more);
    wait_until_serving(&mut hub, operator);
    terminate(&hub);
    assert!(ended(hub).status.success());
}

#[test]
fn a_hub_whose_own_certificate_every_peer_refuses_does_not_start() {
    let dir = fresh_dir("server_only");
    certificate(&dir, "server", vec![ServerAuth]);
    refuses_to_start(&dir, &[], "MIMI_SERVER_CERT");
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_named_client_certificate_is_the_one_that_is_checked() {
    let dir = fresh_dir("client_cert");
    certificate(&dir, "client", vec![ClientAuth]);
    certificate(&dir, "server-only", vec![ServerAuth]);
    let named = |name: &str| {
        [
            ("MIMI_CLIENT_CERT", dir.join(format!("{name}.pem"))),
            ("MIMI_CLIENT_KEY", dir.join(format!("{name}.key"))),
        ]
    };

    certificate(&dir, "server", vec![ServerAuth, ClientAuth]);
    refuses_to_start(&dir, &named("server-only"), "MIMI_CLIENT_CERT");

    certificate(&dir, "server", vec![ServerAuth]);
    starts(&dir, &named("client"));
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_hub_that_signs_its_requests_needs_no_client_certificate() {
    let dir = fresh_dir("signing");
    certificate(&dir, "server", vec![ServerAuth]);
    let seed = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, [7u8; 32]);
    std::fs::write(dir.join("signing.key"), seed).unwrap();
    starts(
        &dir,
        &[
            ("MIMI_SIGNING_KEY", dir.join("signing.key")),
            ("MIMI_SIGNING_SELECTOR", PathBuf::from("test")),
        ],
    );
    std::fs::remove_dir_all(dir).unwrap();
}
