//! The Agent's side of the bridge's socket: what it accepts as an answer, and how long it waits
//! (ADR-0035, #700). The bridge is a stand-in that says what a test tells it to.

use std::io::Read;
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use linuxhello_kpxc_bridge::client::{ask, socket_of, ClientError};
use linuxhello_kpxc_bridge::wire::{
    decode_request, encode_answer, read_frame, write_frame, Answer, Operation, Refusal, Request,
    MAX_REQUEST,
};
use zeroize::Zeroizing;

const LIMIT: Duration = Duration::from_millis(300);

fn request(operation: Operation) -> Request {
    Request {
        password: Zeroizing::new("a password".to_owned()),
        operation,
    }
}

/// Asks a stand-in that appears after `late` and answers with the frame body `says`, or never.
fn asked(
    operation: Operation,
    late: Duration,
    says: Option<Vec<u8>>,
) -> Result<Answer, ClientError> {
    let directory = tempfile::tempdir().unwrap();
    let socket = socket_of(directory.path(), 1000);
    assert_eq!(socket, directory.path().join("1000.sock"));
    let sent = operation.clone();
    let path: PathBuf = socket.clone();
    std::thread::scope(|scope| {
        scope.spawn(move || {
            std::thread::sleep(late);
            let (mut stream, _) = UnixListener::bind(path).unwrap().accept().unwrap();
            let body = read_frame(&mut stream, MAX_REQUEST).unwrap().unwrap();
            let got = decode_request(&body).unwrap();
            assert!(got.password.as_str() == "a password" && got.operation == sent);
            match says {
                Some(body) => write_frame(&mut stream, &body).unwrap(),
                // Silent until the client hangs up.
                None => drop(stream.read(&mut [0])),
            }
        });
        ask(&socket, &request(operation), LIMIT)
    })
}

fn body(answer: &Answer) -> Option<Vec<u8>> {
    Some(encode_answer(answer).unwrap())
}

#[test]
fn a_bridge_that_systemd_is_still_starting_is_waited_for() {
    let answer = asked(
        Operation::SetUp,
        Duration::from_millis(200),
        body(&Answer::Ready),
    );
    assert_eq!(answer, Ok(Answer::Ready));
}

#[test]
fn a_bridge_that_does_not_answer_fails_the_request_in_time() {
    let started = Instant::now();
    let answer = asked(Operation::SetUp, Duration::ZERO, None);
    assert_eq!(answer, Err(ClientError::Failed));
    assert!(started.elapsed() >= LIMIT && started.elapsed() < LIMIT * 10);
}

#[test]
fn an_answer_to_another_question_is_refused() {
    for wrong in [
        body(&Answer::Deleted),
        body(&Answer::Listed(vec![])),
        Some(vec![0, 99]),
        Some(vec![77]),
    ] {
        let answer = asked(Operation::SetUp, Duration::ZERO, wrong);
        assert_eq!(answer, Err(ClientError::Failed));
    }
}

#[test]
fn a_refusal_reaches_the_agent_as_the_bridge_gave_it() {
    let refused = Answer::Refused(Refusal::WrongPassword);
    let answer = asked(Operation::SetUp, Duration::ZERO, body(&refused));
    assert_eq!(answer, Err(ClientError::Refused(Refusal::WrongPassword)));
}
