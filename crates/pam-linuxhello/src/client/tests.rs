//! Tests of the flow: with a scripted Agent for every path, and end to end over a fake bus for the
//! deadline and the check of the signals' sender.

use std::collections::VecDeque;
use std::os::unix::net::UnixListener;
use std::thread;
use std::time::{Duration, Instant};

use super::bus::tests::{listen, signal, unreadable_signal, Peer};
use super::wire::Value;
use super::*;

/// A scripted Agent: records the calls, refuses the members in `refuse`, and gives the signals in
/// order (`None` is "nothing before the deadline").
#[derive(Default)]
struct Script {
    calls: Vec<String>,
    refuse: Vec<&'static str>,
    signals: VecDeque<Option<Signal>>,
    /// The answers to `GetPromptStatus`, one per call; `None` is a failed call. Calls are counted
    /// in `asked_status`, not in `calls`.
    status: VecDeque<Option<Vec<(String, String, String)>>>,
    asked_status: Vec<String>,
    /// When the signals are used up the connection fails, instead of "nothing before the deadline".
    then_fail: bool,
    /// What the Agent sent while each question was open, up to and including the `None` that ends it.
    meanwhile: VecDeque<Option<Signal>>,
}

impl Agent for Script {
    fn call(&mut self, member: &str, args: &[Arg<'_>]) -> Result<(), Fault> {
        let shown: Vec<String> = args
            .iter()
            .map(|a| match a {
                Arg::Str(s) => (*s).to_string(),
                Arg::I64(v) => v.to_string(),
            })
            .collect();
        self.calls.push(format!("{member}({})", shown.join(",")));
        if self.refuse.contains(&member) {
            Err(Fault)
        } else {
            Ok(())
        }
    }

    fn signal(&mut self, _prompt: &str, _deadline: Instant) -> Result<Option<Signal>, Fault> {
        match self.signals.pop_front() {
            None if self.then_fail => Err(Fault),
            next => Ok(next.flatten()),
        }
    }

    fn waiting(&mut self, _prompt: &str) -> Result<Option<Signal>, Fault> {
        Ok(self.meanwhile.pop_front().flatten())
    }

    fn conditions(
        &mut self,
        prompt: &str,
        context: &str,
    ) -> Result<Vec<(String, String, String)>, Fault> {
        self.asked_status.push(format!("{prompt},{context}"));
        self.status.pop_front().flatten().ok_or(Fault)
    }
}

/// The PINs sent on the socket.
#[derive(Default)]
struct Socket {
    sent: Vec<Vec<u8>>,
    accept: bool,
}

impl PinPost for Socket {
    fn send(&mut self, pin: &[u8]) -> Result<bool, Fault> {
        self.sent.push(pin.to_vec());
        Ok(self.accept)
    }
}

/// A person who answers each question with the next text, and what they were shown.
#[derive(Default)]
struct Person {
    answers: VecDeque<Option<&'static str>>,
    asked: Vec<String>,
    shown: Vec<String>,
}

impl Conversation for Person {
    fn secret(&mut self, question: &str) -> Option<Zeroizing<String>> {
        self.asked.push(question.to_string());
        self.answers
            .pop_front()
            .flatten()
            .map(|a| Zeroizing::new(a.to_string()))
    }
    fn info(&mut self, text: &str) {
        self.shown.push(format!("info: {text}"));
    }
    fn error(&mut self, text: &str) {
        self.shown.push(format!("error: {text}"));
    }
}

fn active(methods: &[&str]) -> Option<Signal> {
    Some(Signal::Active(
        methods.iter().map(|m| (*m).to_string()).collect(),
    ))
}

fn result(result: &str, reason: &str, seconds: u32) -> Option<Signal> {
    Some(Signal::Result(result.into(), reason.into(), seconds))
}

const FAST: Limits = Limits {
    connect: Duration::from_millis(200),
    call: Duration::from_millis(200),
    wait: Duration::from_millis(300),
    sensor: Duration::from_millis(100),
    settle: Duration::from_millis(50),
    reaction: Duration::ZERO,
    total: Duration::from_secs(2),
};

fn go(agent: &mut Script, socket: &mut Socket, person: &mut Person) -> Code {
    run(
        agent,
        socket,
        person,
        "p1",
        1000,
        "sudo",
        &FAST,
        Instant::now(),
    )
}

#[test]
fn a_right_pin_is_announced_then_sent_on_the_socket_and_succeeds() {
    let mut agent = Script {
        signals: [active(&["pin"]), result("success", "", 0)].into(),
        ..Script::default()
    };
    let mut socket = Socket {
        accept: true,
        ..Socket::default()
    };
    let mut person = Person {
        answers: [Some("2468")].into(),
        ..Person::default()
    };
    assert_eq!(go(&mut agent, &mut socket, &mut person), Code::Success);
    assert_eq!(
        agent.calls,
        [
            "OpenPrompt(p1,1000)",
            "Subscribe(p1)",
            "Authenticate(p1,sudo)",
            "ExpectPin(p1)",
            "ClosePrompt(p1)"
        ]
    );
    assert_eq!(socket.sent, [b"2468".to_vec()]);
    assert_eq!(person.asked, ["PIN: "]);
    // The PIN is in no bus call.
    assert!(agent.calls.iter().all(|c| !c.contains("2468")));
}

#[test]
fn an_empty_answer_sends_no_pin_and_waits_for_the_result() {
    let mut agent = Script {
        signals: [active(&["fingerprint", "pin"]), result("success", "", 0)].into(),
        ..Script::default()
    };
    let mut socket = Socket::default();
    let mut person = Person {
        answers: [Some("")].into(),
        ..Person::default()
    };
    assert_eq!(go(&mut agent, &mut socket, &mut person), Code::Success);
    assert!(socket.sent.is_empty());
    assert!(!agent.calls.iter().any(|c| c.starts_with("ExpectPin")));
    assert_eq!(
        person.asked,
        ["PIN (or touch the fingerprint sensor and press Enter): "]
    );
    // With nothing but the PIN, an empty answer means the password: no waiting.
    let mut agent = Script {
        signals: [active(&["pin"]), result("success", "", 0)].into(),
        ..Script::default()
    };
    let mut person = Person {
        answers: [Some("")].into(),
        ..Person::default()
    };
    assert_eq!(
        go(&mut agent, &mut Socket::default(), &mut person),
        Code::Unavailable
    );
}

#[test]
fn a_sensor_alone_is_announced_and_not_asked() {
    let mut agent = Script {
        signals: [active(&["fingerprint"]), result("success", "", 0)].into(),
        ..Script::default()
    };
    let mut person = Person::default();
    assert_eq!(
        go(&mut agent, &mut Socket::default(), &mut person),
        Code::Success
    );
    assert!(person.asked.is_empty());
    assert_eq!(person.shown, ["info: Touch the fingerprint sensor."]);
}

#[test]
fn every_result_maps_to_its_pam_code() {
    type Case = (
        Option<Signal>,
        Option<&'static str>,
        Code,
        &'static [&'static str],
    );
    let cases: [Case; 7] = [
        (result("success", "", 0), Some("1"), Code::Success, &[]),
        (
            result("failure", "not-recognised", 0),
            Some("1"),
            Code::Denied,
            &["error: Wrong PIN."],
        ),
        (
            result("failure", "not-recognised", 0),
            Some(""),
            Code::Denied,
            &["error: Not recognised."],
        ),
        (
            result("locked-out", "", 61),
            Some("1"),
            Code::Denied,
            &["error: Too many wrong PINs. Linux Hello is locked for 2 more minutes."],
        ),
        (
            result("failure", "timeout", 0),
            Some(""),
            Code::Unavailable,
            &[],
        ),
        (
            result("cancelled", "", 0),
            Some("1"),
            Code::Unavailable,
            &[],
        ),
        (
            result("something-new", "", 0),
            Some("1"),
            Code::Unavailable,
            &[],
        ),
    ];
    for (outcome, answer, code, shown) in cases {
        let mut agent = Script {
            signals: [active(&["face", "pin"]), outcome.clone()].into(),
            ..Script::default()
        };
        let mut socket = Socket {
            accept: true,
            ..Socket::default()
        };
        let mut person = Person {
            answers: [answer].into(),
            ..Person::default()
        };
        assert_eq!(
            go(&mut agent, &mut socket, &mut person),
            code,
            "{outcome:?}"
        );
        assert_eq!(person.shown, shown, "{outcome:?}");
    }
}

#[test]
fn no_method_that_can_run_is_unavailable_not_denied() {
    // The Agent ends at once when nothing can run (no PIN set, no finger enrolled): the password
    // must still be asked, so this is never a refusal.
    for methods in [None, active(&[])] {
        let mut signals: VecDeque<Option<Signal>> = VecDeque::new();
        if let Some(m) = methods {
            signals.push_back(Some(m));
        }
        signals.push_back(result("failure", "", 0));
        let mut agent = Script {
            signals,
            ..Script::default()
        };
        assert_eq!(
            go(&mut agent, &mut Socket::default(), &mut Person::default()),
            Code::Unavailable
        );
    }
}

#[test]
fn the_prompt_is_always_closed() {
    // Whichever step fails after the prompt was opened, ClosePrompt is the last call.
    for refused in ["Subscribe", "Authenticate", "ExpectPin"] {
        let mut agent = Script {
            refuse: vec![refused],
            signals: [active(&["pin"])].into(),
            ..Script::default()
        };
        let mut person = Person {
            answers: [Some("1234")].into(),
            ..Person::default()
        };
        assert_eq!(
            go(&mut agent, &mut Socket::default(), &mut person),
            Code::Unavailable
        );
        assert_eq!(
            agent.calls.last().map(String::as_str),
            Some("ClosePrompt(p1)")
        );
    }
    // No answer in time, a cancelled conversation, a PIN the socket refused, a closed prompt.
    let endings: [(VecDeque<Option<Signal>>, Option<&'static str>); 4] = [
        ([None].into(), None),
        ([active(&["pin"])].into(), None),
        ([active(&["pin"])].into(), Some("1")),
        ([Some(Signal::Closed)].into(), None),
    ];
    for (signals, answer) in endings {
        let mut agent = Script {
            signals,
            ..Script::default()
        };
        let mut person = Person {
            answers: [answer].into(),
            ..Person::default()
        };
        assert_eq!(
            go(&mut agent, &mut Socket::default(), &mut person),
            Code::Unavailable
        );
        assert_eq!(
            agent.calls.last().map(String::as_str),
            Some("ClosePrompt(p1)")
        );
    }
    // A prompt that could not be opened is not closed.
    let mut agent = Script {
        refuse: vec!["OpenPrompt"],
        ..Script::default()
    };
    assert_eq!(
        go(&mut agent, &mut Socket::default(), &mut Person::default()),
        Code::Unavailable
    );
    assert_eq!(agent.calls, ["OpenPrompt(p1,1000)"]);
}

#[test]
fn a_remote_session_never_reaches_the_agent() {
    // sudo inside an SSH session: the person is not at the sensor or the camera of this machine.
    // The module answers "unavailable" (so the password follows) without a word to the bus (R-04, #347).
    for host in ["203.0.113.7", "laptop.example", "::2", "localhost.example"] {
        let (dir, path, listener) = listen();
        listener.set_nonblocking(true).unwrap();
        let request = Request {
            context: Some("sudo"),
            service: "sudo",
            terminal: "/dev/pts/1",
            remote_host: host,
            uid: Some(1000),
        };
        let code = authenticate_at(
            &path,
            &dir.path().join("pin"),
            &FAST,
            &request,
            &mut Person::default(),
        );
        assert_eq!(code, Code::Unavailable, "{host}");
        assert!(listener.accept().is_err(), "{host}: the bus was contacted");
    }
}

/// A session file of logind as `sessions` holds it, and the file of this process's session id.
fn logind(id: &str, session: &str) -> (tempfile::TempDir, std::path::PathBuf, std::path::PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let sessions = dir.path().join("sessions");
    std::fs::create_dir(&sessions).unwrap();
    std::fs::write(sessions.join("2"), session).unwrap();
    let own = dir.path().join("sessionid");
    std::fs::write(&own, format!("{id}\n")).unwrap();
    (dir, own, sessions)
}

#[test]
fn a_session_is_at_this_machine_only_when_logind_says_so() {
    let local = "UID=1000\nACTIVE=1\nREMOTE=0\nSEAT=seat0\nVTNR=2\nTYPE=tty\n";
    let (_d, own, dir) = logind("2", local);
    assert!(session_at_this_machine(&own, &dir));
    // Each way a session is not at this machine, or cannot be shown to be.
    for (what, id, text) in [
        ("an SSH session", "2", "ACTIVE=1\nREMOTE=1\nTYPE=tty\n"),
        (
            "a remote session that names a seat",
            "2",
            "ACTIVE=1\nREMOTE=1\nSEAT=seat0\n",
        ),
        (
            "a session without a seat",
            "2",
            "ACTIVE=1\nREMOTE=0\nTYPE=tty\n",
        ),
        (
            "a session behind another one",
            "2",
            "ACTIVE=0\nREMOTE=0\nSEAT=seat0\n",
        ),
        (
            "a session with no remote flag",
            "2",
            "ACTIVE=1\nSEAT=seat0\n",
        ),
        ("a process outside any session", "4294967295", local),
        ("a session logind does not know", "7", local),
        ("an id that is not a number", "../2", local),
        ("an empty id", "", local),
    ] {
        let (_d, own, dir) = logind(id, text);
        assert!(!session_at_this_machine(&own, &dir), "{what}");
    }
    // No logind at all.
    let (dir, _, _) = logind("2", local);
    assert!(!session_at_this_machine(
        &dir.path().join("no-sessionid"),
        &dir.path().join("sessions")
    ));
}

#[test]
fn a_program_of_the_service_manager_counts_only_beside_a_local_session() {
    const TERMINAL: &str =
        "0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-konsole.service\n";
    const LOCAL: &str = "ACTIVE=1\nREMOTE=0\nSEAT=seat0\nTYPE=wayland\n";
    let asked = |cgroup: &str, user: &str, session: &str| {
        let (dir, _own, sessions) = logind("2", session);
        let users = dir.path().join("users");
        std::fs::create_dir(&users).unwrap();
        std::fs::write(users.join("1000"), user).unwrap();
        let file = dir.path().join("cgroup");
        std::fs::write(&file, cgroup).unwrap();
        managed_beside_a_local_session(&file, &users, &sessions)
    };
    assert!(asked(TERMINAL, "NAME=u\nDISPLAY=2\n", LOCAL));
    for (what, cgroup) in [
        (
            "an SSH session",
            "0::/user.slice/user-1000.slice/session-7.scope\n",
        ),
        ("a system service", "0::/system.slice/cron.service\n"),
        (
            "another user's manager",
            "0::/user.slice/user-1000.slice/user@1001.service/app.slice/a.service\n",
        ),
        (
            "a manager's name further down",
            "0::/system.slice/x.service/user.slice/user-1000.slice/user@1000.service/a\n",
        ),
        (
            "an id that is no number",
            "0::/user.slice/user-../x.slice/user@../x.service/a\n",
        ),
        ("nothing", ""),
    ] {
        assert!(!asked(cgroup, "DISPLAY=2\n", LOCAL), "{what}");
    }
    for (what, user, session) in [
        (
            "only an SSH session",
            "DISPLAY=2\n",
            "ACTIVE=1\nREMOTE=1\nTYPE=tty\n",
        ),
        (
            "a graphical session behind another one",
            "DISPLAY=2\n",
            "ACTIVE=0\nREMOTE=0\nSEAT=seat0\n",
        ),
        ("no graphical session", "NAME=u\n", LOCAL),
        ("an empty name of a session", "DISPLAY=\n", LOCAL),
        ("a session logind does not know", "DISPLAY=9\n", LOCAL),
        ("a name that is a path", "DISPLAY=../sessions/2\n", LOCAL),
    ] {
        assert!(!asked(TERMINAL, user, session), "{what}");
    }
}

#[test]
fn a_session_at_this_machine_is_not_remote() {
    for host in ["", "localhost", "127.0.0.1", "::1"] {
        assert!(is_local_host(host), "{host}");
    }
    for host in ["203.0.113.7", "10.0.0.1", "example.org", " ", "localhost "] {
        assert!(!is_local_host(host), "{host}");
    }
}

#[test]
fn a_missing_or_unknown_context_is_unavailable() {
    let dir = tempfile::tempdir().unwrap();
    // No bus at all: the context is refused before anything is reached, and a valid one then
    // fails on the missing bus; both are unavailable.
    for context in [None, Some(""), Some("ssh"), Some("SUDO"), Some("sudo ")] {
        let request = Request {
            context,
            service: "sudo",
            terminal: "/dev/pts/1",
            remote_host: "",
            uid: Some(1000),
        };
        assert_eq!(
            authenticate_at(
                &dir.path().join("bus"),
                &dir.path().join("pin"),
                &FAST,
                &request,
                &mut Person::default()
            ),
            Code::Unavailable,
            "{context:?}"
        );
    }
    let request = Request {
        context: Some("sudo"),
        service: "sudo",
        terminal: "",
        remote_host: "",
        uid: None,
    };
    assert_eq!(
        authenticate_at(
            &dir.path().join("bus"),
            &dir.path().join("pin"),
            &FAST,
            &request,
            &mut Person::default()
        ),
        // Not "unknown": that would end the stack with no password prompt for a name that is no
        // user, which tells an observer at the console which names exist (#359).
        Code::Unavailable
    );
}

/// Serves the bus side up to the Agent's name owner, then runs `then` on the connection.
fn fake_agent(
    listener: UnixListener,
    then: impl FnOnce(&mut Peer) + Send + 'static,
) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut peer = Peer::new(stream);
        peer.accept_auth();
        peer.hello();
        let watch = peer.read();
        assert_eq!(watch.member.as_deref(), Some("AddMatch"));
        peer.reply(&watch, vec![]);
        let owner = peer.read();
        assert_eq!(owner.member.as_deref(), Some("GetNameOwner"));
        peer.reply(&owner, vec![Value::Str(":1.5".into())]);
        then(&mut peer);
    })
}

#[test]
fn pam_returns_within_its_deadline_when_the_agent_hangs() {
    let (dir, path, listener) = listen();
    // The Agent's name is owned, but OpenPrompt is never answered.
    let server = fake_agent(listener, |peer| {
        let _open = peer.read();
        thread::sleep(Duration::from_millis(800));
    });
    let request = Request {
        context: Some("sudo"),
        service: "sudo",
        terminal: "/dev/pts/1",
        remote_host: "",
        uid: Some(1000),
    };
    let started = Instant::now();
    let code = authenticate_at(
        &path,
        &dir.path().join("pin"),
        &FAST,
        &request,
        &mut Person::default(),
    );
    let took = started.elapsed();
    assert_eq!(code, Code::Unavailable);
    // One call limit for OpenPrompt and one for the ClosePrompt that follows, nothing more.
    assert!(took < FAST.call * 3, "{took:?}");
    server.join().unwrap();
}

#[test]
fn a_signal_from_another_sender_is_ignored() {
    let (dir, path, listener) = listen();
    let server = fake_agent(listener, |peer| {
        // OpenPrompt, GetPromptStatus (nothing to tell), Subscribe, Authenticate.
        for _ in 0..4 {
            let call = peer.read();
            let body = if call.member.as_deref() == Some("GetPromptStatus") {
                vec![Value::Triples(vec![])]
            } else {
                vec![]
            };
            peer.reply(&call, body);
        }
        let prompt = |id: &str| Value::Str(id.to_string());
        // A forged success from a connection that is not the Agent, then the real refusal.
        peer.send(&signal(
            "ActiveMethods",
            ":1.5",
            vec![prompt("PROMPT"), Value::Strs(vec!["fingerprint".into()])],
        ));
        peer.send(&signal(
            "Result",
            ":1.99",
            vec![
                prompt("PROMPT"),
                prompt("success"),
                prompt(""),
                Value::U32(0),
            ],
        ));
        peer.send(&signal(
            "Result",
            ":1.5",
            vec![
                prompt("PROMPT"),
                prompt("failure"),
                prompt("not-recognised"),
                Value::U32(0),
            ],
        ));
        let close = peer.read();
        assert_eq!(close.member.as_deref(), Some("ClosePrompt"));
        peer.reply(&close, vec![]);
    });
    // `authenticate_at` derives a fresh prompt id; the fake answers for "PROMPT", so the flow runs
    // through `run` with the real bus Agent and that id.
    let mut agent = BusAgent::connect(&path, &FAST).unwrap();
    let mut person = Person::default();
    let code = run(
        &mut agent,
        &mut SocketPin(&dir.path().join("pin")),
        &mut person,
        "PROMPT",
        1000,
        "sudo",
        &FAST,
        Instant::now(),
    );
    assert_eq!(code, Code::Denied);
    assert_eq!(
        person.shown,
        [
            "info: Touch the fingerprint sensor.",
            "error: Not recognised."
        ]
    );
    server.join().unwrap();
}

/// P-21: the module reports success only for the user being authenticated. It opens the prompt for
/// that user's uid and for no other, and a success the Agent reports for another prompt (another
/// user's sign-in going on at the same time) is not taken for its own.
#[test]
fn pam_success_for_another_user_is_not_success() {
    let (dir, path, listener) = listen();
    let server = fake_agent(listener, |peer| {
        let open = peer.read();
        assert_eq!(open.member.as_deref(), Some("OpenPrompt"));
        assert_eq!(
            open.body.get(1),
            Some(&Value::I64(1000)),
            "the prompt is opened for the user being authenticated"
        );
        peer.reply(&open, vec![]);
        // GetPromptStatus (nothing to tell), Subscribe, Authenticate.
        for _ in 0..3 {
            let call = peer.read();
            let body = if call.member.as_deref() == Some("GetPromptStatus") {
                vec![Value::Triples(vec![])]
            } else {
                vec![]
            };
            peer.reply(&call, body);
        }
        let text = |t: &str| Value::Str(t.to_string());
        peer.send(&signal(
            "ActiveMethods",
            ":1.5",
            vec![text("PROMPT"), Value::Strs(vec!["fingerprint".into()])],
        ));
        // The Agent itself reports a success, but for another prompt; then this prompt's refusal.
        peer.send(&signal(
            "Result",
            ":1.5",
            vec![text("OTHER"), text("success"), text(""), Value::U32(0)],
        ));
        peer.send(&signal(
            "Result",
            ":1.5",
            vec![
                text("PROMPT"),
                text("failure"),
                text("not-recognised"),
                Value::U32(0),
            ],
        ));
        let close = peer.read();
        assert_eq!(close.member.as_deref(), Some("ClosePrompt"));
        peer.reply(&close, vec![]);
    });
    let mut agent = BusAgent::connect(&path, &FAST).unwrap();
    let code = run(
        &mut agent,
        &mut SocketPin(&dir.path().join("pin")),
        &mut Person::default(),
        "PROMPT",
        1000,
        "sudo",
        &FAST,
        Instant::now(),
    );
    assert_eq!(code, Code::Denied);
    server.join().unwrap();
}

fn condition(code: &str, severity: &str, sentence: &str) -> (String, String, String) {
    (code.into(), severity.into(), sentence.into())
}

#[test]
fn the_conditions_are_shown_as_pam_messages() {
    let mut agent = Script {
        signals: [active(&["pin"]), result("success", "", 0)].into(),
        status: [
            Some(vec![
                condition("tpm-cleared", "severe", "The TPM lost the key."),
                condition(
                    "context-unsatisfiable: sudo",
                    "warning",
                    "sudo cannot be unlocked.",
                ),
            ]),
            // After the success: the expiry, and one already shown, which is not repeated.
            Some(vec![
                condition("tpm-cleared", "severe", "The TPM lost the key."),
                condition("pin-expired", "warning", "Your PIN has expired."),
            ]),
        ]
        .into(),
        ..Script::default()
    };
    let mut socket = Socket {
        accept: true,
        ..Socket::default()
    };
    let mut person = Person {
        answers: [Some("2468")].into(),
        ..Person::default()
    };
    assert_eq!(go(&mut agent, &mut socket, &mut person), Code::Success);
    assert_eq!(
        person.shown,
        [
            "error: The TPM lost the key.",
            "info: sudo cannot be unlocked.",
            "info: Your PIN has expired."
        ]
    );
    assert_eq!(agent.asked_status, ["p1,sudo", "p1,sudo"]);
}

#[test]
fn the_conditions_after_sign_in_are_asked_only_after_a_success() {
    let mut agent = Script {
        signals: [active(&["pin"]), result("failure", "", 0)].into(),
        status: [
            Some(vec![]),
            Some(vec![condition("pin-expired", "warning", "x")]),
        ]
        .into(),
        ..Script::default()
    };
    let mut socket = Socket {
        accept: true,
        ..Socket::default()
    };
    let mut person = Person {
        answers: [Some("1111")].into(),
        ..Person::default()
    };
    assert_eq!(go(&mut agent, &mut socket, &mut person), Code::Denied);
    assert_eq!(agent.asked_status.len(), 1);
    assert_eq!(person.shown, ["error: Wrong PIN."]);
}

#[test]
fn a_failed_status_call_changes_nothing() {
    // The same sign-in, with the status call failing both times and with it answering nothing.
    for status in [[None, None], [Some(vec![]), Some(vec![])]] {
        let mut agent = Script {
            signals: [active(&["pin"]), result("success", "", 0)].into(),
            status: status.into(),
            ..Script::default()
        };
        let mut socket = Socket {
            accept: true,
            ..Socket::default()
        };
        let mut person = Person {
            answers: [Some("2468")].into(),
            ..Person::default()
        };
        assert_eq!(go(&mut agent, &mut socket, &mut person), Code::Success);
        assert!(person.shown.is_empty());
        assert_eq!(person.asked, ["PIN: "]);
        assert_eq!(
            agent.calls,
            [
                "OpenPrompt(p1,1000)",
                "Subscribe(p1)",
                "Authenticate(p1,sudo)",
                "ExpectPin(p1)",
                "ClosePrompt(p1)"
            ]
        );
    }
}

#[test]
fn no_more_than_eight_conditions_are_shown() {
    let many: Vec<_> = (0..20)
        .map(|i| condition(&format!("c{i}"), "info", &format!("s{i}")))
        .collect();
    let mut agent = Script {
        signals: [active(&["pin"]), result("success", "", 0)].into(),
        status: [Some(many.clone()), Some(many)].into(),
        ..Script::default()
    };
    let mut socket = Socket {
        accept: true,
        ..Socket::default()
    };
    let mut person = Person {
        answers: [Some("2468")].into(),
        ..Person::default()
    };
    assert_eq!(go(&mut agent, &mut socket, &mut person), Code::Success);
    assert_eq!(person.shown.len(), 8);
}

/// A sign-in where the PIN `1111` is typed while the fingerprint reader also runs, the Agent then
/// drops the PIN (it was wrong) and `end` is what follows.
fn wrong_pin_with_the_reader_running(end: Option<Signal>) -> (Code, Person) {
    let mut agent = Script {
        signals: [
            active(&["fingerprint", "pin"]),
            active(&["fingerprint"]),
            end,
        ]
        .into(),
        ..Script::default()
    };
    let mut socket = Socket {
        accept: true,
        ..Socket::default()
    };
    let mut person = Person {
        answers: [Some("1111")].into(),
        ..Person::default()
    };
    let code = go(&mut agent, &mut socket, &mut person);
    (code, person)
}

#[test]
fn a_wrong_pin_then_a_silent_reader_never_falls_through_to_the_password() {
    // Nothing more from the Agent before the deadline, the Agent's own timeout, or a closed prompt.
    for end in [None, result("failure", "timeout", 0), Some(Signal::Closed)] {
        let (code, person) = wrong_pin_with_the_reader_running(end.clone());
        assert_eq!(code, Code::Denied, "{end:?}");
        assert_eq!(
            person.shown.last().map(String::as_str),
            Some("error: Wrong PIN.")
        );
    }
}

#[test]
fn a_connection_fault_after_a_wrong_pin_stays_denied() {
    // The PIN was refused; whatever goes wrong with the bus afterwards must not turn that into
    // "unavailable", which goes on to the password prompt (P-32, R-03, #346).
    let mut agent = Script {
        signals: [active(&["fingerprint", "pin"]), active(&["fingerprint"])].into(),
        then_fail: true,
        ..Script::default()
    };
    let mut socket = Socket {
        accept: true,
        ..Socket::default()
    };
    let mut person = Person {
        answers: [Some("1111")].into(),
        ..Person::default()
    };
    assert_eq!(go(&mut agent, &mut socket, &mut person), Code::Denied);
    assert_eq!(
        person.shown.last().map(String::as_str),
        Some("error: Wrong PIN.")
    );
    // Before any PIN, the same fault is still "unavailable".
    let mut agent = Script {
        signals: [active(&["fingerprint", "pin"])].into(),
        then_fail: true,
        ..Script::default()
    };
    let mut person = Person {
        answers: [Some("")].into(),
        ..Person::default()
    };
    assert_eq!(
        go(&mut agent, &mut Socket::default(), &mut person),
        Code::Unavailable
    );
}

#[test]
fn a_hostile_signal_cannot_switch_linux_hello_off() {
    // R-03 (#346) end to end on a fake bus: a connection that is not the Agent sends a signal the
    // codec cannot read, and the Agent itself sends one with a type it does not know, in the middle
    // of a sign-in. The sign-in still ends as the Agent says.
    let (dir, path, listener) = listen();
    let server = fake_agent(listener, |peer| {
        for _ in 0..4 {
            let call = peer.read();
            let body = if call.member.as_deref() == Some("GetPromptStatus") {
                vec![Value::Triples(vec![])]
            } else {
                vec![]
            };
            peer.reply(&call, body);
        }
        let prompt = |id: &str| Value::Str(id.to_string());
        peer.send_raw(&unreadable_signal("Result", ":1.99"));
        peer.send(&signal(
            "ActiveMethods",
            ":1.5",
            vec![prompt("PROMPT"), Value::Strs(vec!["fingerprint".into()])],
        ));
        peer.send_raw(&unreadable_signal("Result", ":1.99"));
        peer.send_raw(&unreadable_signal("MethodEnded", ":1.5"));
        peer.send(&signal(
            "Result",
            ":1.5",
            vec![
                prompt("PROMPT"),
                prompt("failure"),
                prompt("not-recognised"),
                Value::U32(0),
            ],
        ));
        let close = peer.read();
        assert_eq!(close.member.as_deref(), Some("ClosePrompt"));
        peer.reply(&close, vec![]);
    });
    let mut agent = BusAgent::connect(&path, &FAST).unwrap();
    let mut person = Person::default();
    let code = run(
        &mut agent,
        &mut SocketPin(&dir.path().join("pin")),
        &mut person,
        "PROMPT",
        1000,
        "sudo",
        &FAST,
        Instant::now(),
    );
    assert_eq!(code, Code::Denied, "{:?}", person.shown);
    server.join().unwrap();
}

/// The Agent's `MethodEnded` for the PIN.
fn pin_ended(outcome: &str, seconds: u32) -> Option<Signal> {
    Some(Signal::PinEnded(outcome.into(), seconds))
}

/// Runs an attempt with the reader and the PIN where the person gives `answers` and the Agent, after
/// it named the methods, sends `signals`. Returns the script too: what is left in it was never read.
fn at_the_lock_screen(
    answers: &[&'static str],
    signals: Vec<Option<Signal>>,
) -> (Code, Person, Socket, Script) {
    let mut agent = Script {
        signals: std::iter::once(active(&["fingerprint", "pin"]))
            .chain(signals)
            .collect(),
        ..Script::default()
    };
    let mut socket = Socket {
        accept: true,
        ..Socket::default()
    };
    let mut person = Person {
        answers: answers.iter().map(|a| Some(*a)).collect(),
        ..Person::default()
    };
    let code = go(&mut agent, &mut socket, &mut person);
    (code, person, socket, agent)
}

#[test]
fn an_empty_answer_asks_again_when_the_sensor_stays_silent() {
    // #755: the module waited 30 seconds and what the person typed meanwhile was lost.
    let (code, person, socket, _) =
        at_the_lock_screen(&["", "2468"], vec![None, result("success", "", 0)]);
    assert_eq!(code, Code::Success);
    assert_eq!(person.asked.len(), 2);
    assert_eq!(person.asked[0], person.asked[1]);
    assert_eq!(socket.sent, [b"2468".to_vec()]);
}

#[test]
fn a_second_empty_answer_gives_the_password() {
    let (code, person, socket, _) = at_the_lock_screen(&["", ""], vec![None, None]);
    assert_eq!(code, Code::Unavailable);
    assert_eq!(person.asked.len(), 2);
    assert!(socket.sent.is_empty() && person.shown.is_empty());
}

#[test]
fn a_finger_that_matched_before_the_second_empty_enter_signs_in() {
    let (code, person, _, _) = at_the_lock_screen(&["", ""], vec![None, result("success", "", 0)]);
    assert_eq!(code, Code::Success);
    assert_eq!(person.asked.len(), 2);
}

#[test]
fn an_enter_pressed_before_the_second_question_does_not_answer_it() {
    // KDE hands an Enter pressed during the wait to the next question at once, as this person does.
    // With no time to react in, the first empty answer to the second question is passed over, and
    // only that one: the third question takes any answer.
    let limits = Limits {
        reaction: Duration::from_secs(5),
        ..FAST
    };
    for (last, code) in [("2468", Code::Success), ("", Code::Unavailable)] {
        let mut agent = Script {
            signals: [active(&["fingerprint", "pin"]), None]
                .into_iter()
                .chain((!last.is_empty()).then(|| result("success", "", 0)))
                .collect(),
            ..Script::default()
        };
        let mut socket = Socket {
            accept: true,
            ..Socket::default()
        };
        let mut person = Person {
            answers: [Some(""), Some(""), Some(last)].into(),
            ..Person::default()
        };
        let now = Instant::now();
        let got = run(
            &mut agent,
            &mut socket,
            &mut person,
            "p1",
            1000,
            "unlock",
            &limits,
            now,
        );
        assert_eq!(got, code, "{last:?}");
        assert_eq!(person.asked.len(), 3, "{last:?}");
    }
}

/// Runs attempts with the reader and the PIN where the person gives `answers`, the Agent sent
/// `meanwhile` while the questions were open, and `signals` when the module listened.
fn at_a_screen_that_woke_long_ago(
    answers: &[&'static str],
    meanwhile: Vec<Option<Signal>>,
    signals: Vec<Option<Signal>>,
) -> (Code, Person, Socket, Script) {
    let mut agent = Script {
        signals: signals.into(),
        meanwhile: meanwhile.into(),
        ..Script::default()
    };
    let mut socket = Socket {
        accept: true,
        ..Socket::default()
    };
    let mut person = Person {
        answers: answers.iter().map(|a| Some(*a)).collect(),
        ..Person::default()
    };
    let code = go(&mut agent, &mut socket, &mut person);
    (code, person, socket, agent)
}

/// The prompts that `agent` was told to `member`, in order.
fn prompts_of(agent: &Script, member: &str) -> Vec<String> {
    agent
        .calls
        .iter()
        .filter_map(|call| call.strip_prefix(member)?.strip_prefix('('))
        .map(|rest| rest.trim_end_matches(')').split(',').next().unwrap().into())
        .collect()
}

const BOTH: &[&str] = &["fingerprint", "pin"];

#[test]
fn a_pin_typed_after_the_attempt_ended_is_used_in_a_new_one() {
    // #758: KDE starts the sign-in when the screen wakes, and the Agent gives up after a minute.
    for ended in [result("failure", "timeout", 0), Some(Signal::Closed)] {
        let (code, person, socket, agent) = at_a_screen_that_woke_long_ago(
            &["2468"],
            vec![ended.clone()],
            vec![active(BOTH), active(BOTH), result("success", "", 0)],
        );
        assert_eq!(code, Code::Success, "{ended:?}");
        assert_eq!(person.asked.len(), 1, "the person types it once");
        assert_eq!(socket.sent, [b"2468".to_vec()]);
        let opened = prompts_of(&agent, "OpenPrompt");
        assert_eq!(opened.len(), 2);
        assert_ne!(opened[0], opened[1]);
        assert_eq!(prompts_of(&agent, "ExpectPin"), [opened[1].clone()]);
        assert_eq!(prompts_of(&agent, "ClosePrompt"), opened, "both are closed");
    }
}

#[test]
fn an_empty_answer_after_the_attempt_ended_starts_the_sensor_again() {
    let (code, person, socket, agent) = at_a_screen_that_woke_long_ago(
        &[""],
        vec![result("failure", "timeout", 0)],
        vec![active(BOTH), active(BOTH), result("success", "", 0)],
    );
    assert_eq!(code, Code::Success);
    assert_eq!(person.asked.len(), 1);
    assert!(socket.sent.is_empty());
    assert_eq!(prompts_of(&agent, "OpenPrompt").len(), 2);
    // Without a match it asks again, and a PIN works there.
    let (code, person, socket, _) = at_a_screen_that_woke_long_ago(
        &["", "2468"],
        vec![result("failure", "timeout", 0)],
        vec![active(BOTH), active(BOTH), None, result("success", "", 0)],
    );
    assert_eq!(code, Code::Success);
    assert_eq!(person.asked.len(), 2);
    assert_eq!(socket.sent, [b"2468".to_vec()]);
}

#[test]
fn two_empty_answers_give_the_password_across_attempts() {
    // The second one comes in time, or after the new attempt has ended too: never a third attempt.
    for second in [None, result("failure", "timeout", 0)] {
        let (code, person, socket, agent) = at_a_screen_that_woke_long_ago(
            &["", "", "2468"],
            vec![result("failure", "timeout", 0), second],
            vec![active(BOTH), active(BOTH), None, None],
        );
        assert_eq!(code, Code::Unavailable);
        assert_eq!(person.asked.len(), 2);
        assert!(socket.sent.is_empty());
        assert_eq!(prompts_of(&agent, "OpenPrompt").len(), 2);
    }
}

#[test]
fn a_pin_is_never_sent_to_two_attempts() {
    // The attempt times out after the PIN was sent: nobody can tell what became of it.
    let (code, _, socket, agent) = at_a_screen_that_woke_long_ago(
        &["2468"],
        vec![None],
        vec![active(BOTH), result("failure", "timeout", 0), active(BOTH)],
    );
    assert_eq!(code, Code::Unavailable);
    assert_eq!(socket.sent.len(), 1);
    assert_eq!(prompts_of(&agent, "OpenPrompt").len(), 1);
}

#[test]
fn a_result_other_than_a_timeout_opens_no_new_attempt() {
    for (said, code) in [
        (result("success", "", 0), Code::Success),
        (result("locked-out", "", 61), Code::Denied),
        (result("cancelled", "", 0), Code::Unavailable),
        (Some(Signal::AgentLeft), Code::Unavailable),
    ] {
        for answer in ["2468", ""] {
            // The reader stopped first: what it left running asks nothing again.
            let (got, person, socket, agent) = at_a_screen_that_woke_long_ago(
                &[answer],
                vec![active(&["pin"]), said.clone()],
                vec![active(BOTH), active(BOTH)],
            );
            assert_eq!(got, code, "{said:?} {answer:?}");
            assert_eq!(person.asked.len(), 1, "{said:?} {answer:?}");
            assert!(socket.sent.is_empty(), "{said:?}: the PIN is not sent");
            assert_eq!(prompts_of(&agent, "OpenPrompt").len(), 1);
        }
    }
}

#[test]
fn a_wrong_pin_in_the_new_attempt_never_gives_the_password() {
    for end in [pin_ended("failed", 0), active(&["fingerprint"])] {
        let (code, person, _, _) = at_a_screen_that_woke_long_ago(
            &["1111"],
            vec![result("failure", "timeout", 0)],
            vec![active(BOTH), active(BOTH), end.clone(), None],
        );
        assert_eq!(code, Code::Denied, "{end:?}");
        assert_eq!(
            person.shown.last().map(String::as_str),
            Some("error: Wrong PIN.")
        );
    }
}

#[test]
fn a_pin_that_the_new_attempt_does_not_offer_is_not_sent() {
    let (code, person, socket, _) = at_a_screen_that_woke_long_ago(
        &["2468"],
        vec![result("failure", "timeout", 0)],
        vec![
            active(BOTH),
            active(&["fingerprint"]),
            result("success", "", 0),
        ],
    );
    assert_eq!(code, Code::Success);
    assert_eq!(person.shown, ["info: Touch the fingerprint sensor."]);
    assert!(socket.sent.is_empty());
}

#[test]
fn a_new_attempt_that_cannot_open_gives_the_password() {
    // The Agent ends the new attempt at once, as it does when no method can run.
    let (code, _, socket, agent) = at_a_screen_that_woke_long_ago(
        &["2468"],
        vec![result("failure", "timeout", 0)],
        vec![active(BOTH), result("failure", "", 0)],
    );
    assert_eq!(code, Code::Unavailable);
    assert!(socket.sent.is_empty());
    assert_eq!(prompts_of(&agent, "ClosePrompt").len(), 2);
}

#[test]
fn signals_of_the_old_prompt_do_not_reach_the_new_attempt() {
    // End to end on a fake bus: the first attempt times out while the question is open, and its
    // signals come once more, late, in the middle of the new attempt.
    let (dir, path, listener) = listen();
    let server = fake_agent(listener, |peer| {
        let word = |s: &str| Value::Str(s.to_string());
        let ended = |id: &str, how: &str, why: &str| {
            let body = vec![word(id), word(how), word(why), Value::U32(0)];
            signal("Result", ":1.5", body)
        };
        let open = |peer: &mut Peer| {
            let mut id = String::new();
            for _ in 0..4 {
                let call = peer.read();
                if let Some(Value::Str(prompt)) = call.body.first() {
                    id.clone_from(prompt);
                }
                let status = call.member.as_deref() == Some("GetPromptStatus");
                let body = if status {
                    vec![Value::Triples(vec![])]
                } else {
                    vec![]
                };
                peer.reply(&call, body);
            }
            id
        };
        let methods = |id: &str| {
            let list = Value::Strs(vec!["fingerprint".into(), "pin".into()]);
            signal("ActiveMethods", ":1.5", vec![word(id), list])
        };
        let first = open(peer);
        assert_eq!(first, "PROMPT");
        peer.send(&methods(&first));
        peer.send(&ended(&first, "failure", "timeout"));
        let close = peer.read();
        assert_eq!(close.member.as_deref(), Some("ClosePrompt"));
        peer.reply(&close, vec![]);
        let second = open(peer);
        assert_ne!(second, first);
        peer.send(&ended(&first, "success", ""));
        peer.send(&methods(&second));
        peer.send(&signal("Closed", ":1.5", vec![word(&first)]));
        peer.send(&ended(&second, "failure", "not-recognised"));
        let close = peer.read();
        assert_eq!(close.body, vec![word(&second)]);
        peer.reply(&close, vec![]);
    });
    let mut agent = BusAgent::connect(&path, &FAST).unwrap();
    // An answer that takes longer than the Agent needs to send its two signals.
    struct Slow(Person);
    impl Conversation for Slow {
        fn secret(&mut self, question: &str) -> Option<Zeroizing<String>> {
            thread::sleep(Duration::from_millis(100));
            self.0.secret(question)
        }
        fn info(&mut self, text: &str) {
            self.0.info(text);
        }
        fn error(&mut self, text: &str) {
            self.0.error(text);
        }
    }
    let mut person = Slow(Person {
        answers: [Some("")].into(),
        ..Person::default()
    });
    let code = run(
        &mut agent,
        &mut SocketPin(&dir.path().join("pin")),
        &mut person,
        "PROMPT",
        1000,
        "unlock",
        &FAST,
        Instant::now(),
    );
    assert_eq!(code, Code::Denied, "{:?}", person.0.shown);
    server.join().unwrap();
}

#[test]
fn another_signal_does_not_lengthen_the_wait_for_the_sensor() {
    // How the PIN ended is of no use when none was sent; the sensor's time still runs out.
    let (code, person, _, _) =
        at_the_lock_screen(&["", ""], vec![pin_ended("failed", 0), None, None]);
    assert_eq!(code, Code::Unavailable);
    assert_eq!(person.asked.len(), 2);
}

#[test]
fn a_wrong_pin_ends_the_attempt_at_once() {
    // An outcome this module does not know is no match either.
    for outcome in ["failed", "unavailable", "something-new"] {
        let (code, person, _, agent) = at_the_lock_screen(
            &["1111"],
            vec![
                pin_ended(outcome, 0),
                active(&["fingerprint"]),
                result("success", "", 0),
            ],
        );
        assert_eq!(code, Code::Denied, "{outcome}");
        assert_eq!(person.shown, ["error: Wrong PIN."]);
        assert_eq!(agent.signals.len(), 2, "no further signal is read");
    }
    let (code, person, _, _) = at_the_lock_screen(&["1111"], vec![pin_ended("locked-out", 61)]);
    assert_eq!(code, Code::Denied);
    assert_eq!(
        person.shown,
        ["error: Too many wrong PINs. Linux Hello is locked for 2 more minutes."]
    );
}

#[test]
fn a_right_pin_with_a_second_factor_left_is_not_a_wrong_pin() {
    let (code, person, _, _) = at_the_lock_screen(
        &["2468"],
        vec![
            pin_ended("matched", 0),
            active(&["fingerprint"]),
            result("success", "", 0),
        ],
    );
    assert_eq!(code, Code::Success);
    assert_eq!(person.shown, ["info: Touch the fingerprint sensor."]);
    // Only `Result` signs in: a match that is followed by nothing does not.
    let (code, _, _, _) = at_the_lock_screen(&["2468"], vec![pin_ended("matched", 0), None]);
    assert_eq!(code, Code::Unavailable);
}

#[test]
fn how_the_pin_ended_is_read_only_for_this_prompt_and_in_its_shape() {
    let word = |s: &str| Value::Str(s.into());
    let body = |prompt: &str, method: &str| {
        vec![
            word(prompt),
            word(method),
            word("failed"),
            word("not-recognised"),
            Value::U32(0),
        ]
    };
    let read = |body: &[Value]| read_signal(Some("MethodEnded"), body, "p1");
    assert_eq!(read(&body("p1", "pin")), pin_ended("failed", 0));
    assert_eq!(read(&body("p2", "pin")), None, "another prompt");
    assert_eq!(read(&body("p1", "fingerprint")), None, "another method");
    assert_eq!(read(&body("p1", "pin")[..4]), None, "another shape");
}

#[test]
fn a_silent_reader_without_a_pin_typed_is_still_unavailable() {
    // An empty answer: no PIN was sent, so a reader that never answers gives the password.
    let mut agent = Script {
        signals: [active(&["fingerprint", "pin"]), None].into(),
        ..Script::default()
    };
    let mut person = Person {
        answers: [Some("")].into(),
        ..Person::default()
    };
    assert_eq!(
        go(&mut agent, &mut Socket::default(), &mut person),
        Code::Unavailable
    );
}

#[test]
fn both_sensor_and_camera_are_named() {
    let mut agent = Script {
        signals: [active(&["fingerprint", "face"]), result("success", "", 0)].into(),
        ..Script::default()
    };
    let mut person = Person::default();
    assert_eq!(
        go(&mut agent, &mut Socket::default(), &mut person),
        Code::Success
    );
    assert_eq!(
        person.shown,
        ["info: Touch the fingerprint sensor or look at the camera."]
    );
}

#[test]
fn an_unreachable_agent_is_announced() {
    // The Agent refuses to open the prompt.
    let mut agent = Script {
        refuse: vec!["OpenPrompt"],
        ..Script::default()
    };
    let mut person = Person::default();
    assert_eq!(
        go(&mut agent, &mut Socket::default(), &mut person),
        Code::Unavailable
    );
    assert_eq!(person.shown, [format!("info: {UNAVAILABLE_LINE}")]);

    // A call fails half way.
    let mut agent = Script {
        refuse: vec!["Authenticate"],
        ..Script::default()
    };
    let mut person = Person::default();
    assert_eq!(
        go(&mut agent, &mut Socket::default(), &mut person),
        Code::Unavailable
    );
    assert_eq!(person.shown, [format!("info: {UNAVAILABLE_LINE}")]);

    // No bus at all.
    let dir = tempfile::tempdir().unwrap();
    let request = Request {
        context: Some("sudo"),
        service: "sudo",
        terminal: "/dev/pts/1",
        remote_host: "",
        uid: Some(1000),
    };
    let mut person = Person::default();
    let code = authenticate_at(
        &dir.path().join("none"),
        &dir.path().join("pin"),
        &FAST,
        &request,
        &mut person,
    );
    assert_eq!(code, Code::Unavailable);
    assert_eq!(person.shown, [format!("info: {UNAVAILABLE_LINE}")]);
}

#[test]
fn an_unavailable_answer_the_person_chose_is_not_announced() {
    let mut agent = Script {
        signals: [active(&["pin"])].into(),
        ..Script::default()
    };
    let mut person = Person {
        answers: [Some("")].into(),
        ..Person::default()
    };
    assert_eq!(
        go(&mut agent, &mut Socket::default(), &mut person),
        Code::Unavailable
    );
    assert!(person.shown.is_empty());
}

#[test]
fn a_method_that_ends_while_the_pin_is_checked_does_not_ask_again() {
    // The face and the PIN run; the person types the right PIN; while the Agent checks it the face
    // ends without a match, so only the PIN is left; then the Agent accepts the PIN (#441).
    let mut agent = Script {
        signals: [
            active(&["face", "pin"]),
            active(&["pin"]),
            result("success", "", 0),
        ]
        .into(),
        ..Script::default()
    };
    let mut socket = Socket {
        accept: true,
        ..Socket::default()
    };
    let mut person = Person {
        answers: [Some("2468")].into(),
        ..Person::default()
    };
    assert_eq!(go(&mut agent, &mut socket, &mut person), Code::Success);
    assert_eq!(person.asked.len(), 1, "{:?}", person.asked);
    assert_eq!(socket.sent, [b"2468".to_vec()]);
}

#[test]
fn a_pin_left_alone_after_an_empty_answer_is_asked_again() {
    // The person pressed Enter to use the camera; the face ends without a match; the PIN is the
    // only method left and was never typed, so it is asked for.
    let mut agent = Script {
        signals: [
            active(&["face", "pin"]),
            active(&["pin"]),
            result("success", "", 0),
        ]
        .into(),
        ..Script::default()
    };
    let mut socket = Socket {
        accept: true,
        ..Socket::default()
    };
    let mut person = Person {
        answers: [Some(""), Some("2468")].into(),
        ..Person::default()
    };
    assert_eq!(go(&mut agent, &mut socket, &mut person), Code::Success);
    assert_eq!(person.asked.len(), 2, "{:?}", person.asked);
    assert_eq!(socket.sent, [b"2468".to_vec()]);
}

#[test]
fn a_pin_typed_too_late_to_read_the_answer_is_not_sent() {
    // R-16, #358: a PIN sent when the total has no room left for the answer is used up and counted
    // by the Agent, and the module then answers "unavailable" and the password prompt follows. The
    // PIN is not sent when less than the wait for an answer remains.
    let mut agent = Script {
        signals: [active(&["pin"]), result("success", "", 0)].into(),
        ..Script::default()
    };
    let mut socket = Socket {
        accept: true,
        ..Socket::default()
    };
    let mut person = Person {
        answers: [Some("1234")].into(),
        ..Person::default()
    };
    let late = Instant::now() - (FAST.total - Duration::from_millis(100));
    let code = run(
        &mut agent,
        &mut socket,
        &mut person,
        "p1",
        1000,
        "sudo",
        &FAST,
        late,
    );
    assert_eq!(code, Code::Unavailable);
    assert!(socket.sent.is_empty(), "the PIN must not be sent");
}

/// Limits whose waits are long, so that only an early end can make a test fast.
const PATIENT: Limits = Limits {
    connect: Duration::from_millis(200),
    call: Duration::from_millis(200),
    wait: Duration::from_secs(10),
    sensor: Duration::from_secs(3),
    settle: Duration::from_secs(1),
    reaction: Duration::from_millis(200),
    total: Duration::from_secs(20),
};

/// Answers the four calls that start an attempt (OpenPrompt, GetPromptStatus, Subscribe,
/// Authenticate) and reports the fingerprint reader running.
fn start_attempt(peer: &mut Peer) {
    for _ in 0..4 {
        let call = peer.read();
        let body = if call.member.as_deref() == Some("GetPromptStatus") {
            vec![Value::Triples(vec![])]
        } else {
            vec![]
        };
        peer.reply(&call, body);
    }
    peer.send(&signal(
        "ActiveMethods",
        ":1.5",
        vec![
            Value::Str("PROMPT".into()),
            Value::Strs(vec!["fingerprint".into()]),
        ],
    ));
}

/// The bus's `NameOwnerChanged` for the Agent's name.
fn owner_changed(old: &str, new: &str) -> super::wire::Message {
    let mut message = signal(
        "NameOwnerChanged",
        "org.freedesktop.DBus",
        vec![
            Value::Str(AGENT_BUS_NAME.into()),
            Value::Str(old.into()),
            Value::Str(new.into()),
        ],
    );
    message.interface = Some("org.freedesktop.DBus".into());
    message
}

/// Runs the flow for "PROMPT" against the fake on `path` and returns the code, what the person was
/// shown and how long it took.
fn run_patiently(dir: &tempfile::TempDir, path: &Path) -> (Code, Person, Duration) {
    let mut agent = BusAgent::connect(path, &PATIENT).unwrap();
    let mut person = Person::default();
    let started = Instant::now();
    let code = run(
        &mut agent,
        &mut SocketPin(&dir.path().join("pin")),
        &mut person,
        "PROMPT",
        1000,
        "sudo",
        &PATIENT,
        Instant::now(),
    );
    (code, person, started.elapsed())
}

#[test]
fn the_agent_leaving_mid_attempt_is_unavailable() {
    let (dir, path, listener) = listen();
    let server = fake_agent(listener, |peer| {
        start_attempt(peer);
        // The Agent restarts: its connection gives the name up, and nothing more comes from it.
        peer.send(&owner_changed(":1.5", ""));
        let close = peer.read();
        assert_eq!(close.member.as_deref(), Some("ClosePrompt"));
        peer.reply(&close, vec![]);
    });
    let (code, person, took) = run_patiently(&dir, &path);
    assert_eq!(code, Code::Unavailable);
    assert!(took < Duration::from_secs(2), "{took:?}");
    assert_eq!(
        person.shown.last().map(String::as_str),
        Some(format!("info: {UNAVAILABLE_LINE}").as_str())
    );
    server.join().unwrap();
}

#[test]
fn the_agent_leaving_ends_the_wait_at_once() {
    let (dir, path, listener) = listen();
    let server = fake_agent(listener, |peer| {
        start_attempt(peer);
        // A new Agent that takes the name over at once is not the one that knows the prompt.
        peer.send(&owner_changed(":1.5", ":1.9"));
        let close = peer.read();
        peer.reply(&close, vec![]);
    });
    let (code, _person, took) = run_patiently(&dir, &path);
    assert_eq!(code, Code::Unavailable);
    assert!(took < Duration::from_secs(2), "{took:?}");
    server.join().unwrap();
}

#[test]
fn another_owner_change_does_not_end_the_attempt() {
    let (dir, path, listener) = listen();
    let server = fake_agent(listener, |peer| {
        start_attempt(peer);
        // A change that is not the Agent of this prompt leaving: it is read and passed over.
        peer.send(&owner_changed(":1.7", ":1.8"));
        peer.send(&signal(
            "Result",
            ":1.5",
            vec![
                Value::Str("PROMPT".into()),
                Value::Str("failure".into()),
                Value::Str("not-recognised".into()),
                Value::U32(0),
            ],
        ));
        let close = peer.read();
        peer.reply(&close, vec![]);
    });
    let (code, _person, _took) = run_patiently(&dir, &path);
    assert_eq!(code, Code::Denied);
    server.join().unwrap();
}
