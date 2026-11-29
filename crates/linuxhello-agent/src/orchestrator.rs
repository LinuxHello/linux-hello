//! The Method Orchestrator: runs the sign-in methods of a prompt side by side, lets the first
//! success win, cancels the rest and tells a [`Reporter`] what happens (ADR-0023, decision 1).
//!
//! In plain words: when someone signs in, the Agent may offer face, fingerprint and PIN at the
//! same time. This module starts every method that the policy allows and that works on this
//! machine, each on a thread of its own, and waits. The first method that succeeds ends the
//! attempt; the others are told to stop. If all of them fail, or the time runs out, the attempt
//! fails and says why.
//!
//! The orchestrator knows no real method and no bus: a [`Method`] is anything that can run and
//! be cancelled, and a [`Reporter`] is anything that wants the state in the shapes of the bus
//! (`Update`). The real methods are in [`crate::methods`] and the call that starts it is `Authenticate`.
//!
//! The reporter is used only by the thread that calls [`Orchestrator::run`]; method threads only
//! send their end over a channel, so a method that is slow to stop can never report anything
//! later (`a_method_that_ignores_cancel_does_not_hold_the_orchestrator`).
//!
//! It also writes a line for the journal at each step through [`Reporter::note`]: the methods an
//! attempt offers, how and after how long each method ended, a method that did not stop when it
//! was told to, and the outcome. A failed sign-in can then be diagnosed from the journal. No line
//! carries a PIN, a template or anything else a person typed
//! (`the_journal_says_how_each_method_ended`).
//!
//! C4 component: `methodOrch` ([workspace.dsl](https://github.com/LinuxHello/linux-hello-architecture/blob/main/workspace.dsl))

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use linuxhello_dbus::{AuthMethod, MethodOutcome, PromptReason, PromptResult, PromptState};

use crate::policy::MethodRule;
use crate::state::{Outcome, Update};

/// How often the orchestrator looks at the caller's stop flag.
const STOP_POLL: Duration = Duration::from_millis(50);

/// How long the orchestrator waits for cancelled methods to stop before it returns anyway.
const STOP_GRACE: Duration = Duration::from_secs(1);

/// What one method reports when it ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MethodEnd {
    /// The user was recognised.
    Success,
    /// The method ran and did not recognise the user, with the reason it can give.
    Failure(PromptReason),
    /// The method could not run (the reader went away, Howdy failed to start).
    Unavailable,
    /// The method stopped because it was told to.
    Cancelled,
    /// The user is locked out of this method for this many seconds (too many wrong PINs).
    LockedOut(u32),
}

/// A flag that a method reads and the orchestrator sets.
#[derive(Clone, Debug, Default)]
pub struct Cancel(Arc<AtomicBool>);

impl Cancel {
    /// Whether the method must stop now.
    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }

    /// Tells every holder of this flag to stop. The orchestrator does this to its methods; the
    /// Agent does it to an authentication whose prompt was closed.
    pub fn cancel(&self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

/// A way of signing in: face, fingerprint or PIN. It runs on a thread of its own, so it may block.
pub trait Method: Send {
    /// Which method it is.
    fn kind(&self) -> AuthMethod;

    /// Whether the method can run now: the reader is there, Howdy is installed, a PIN is set.
    fn available(&self) -> bool;

    /// Runs until it succeeds, fails or `cancel` is set. It must look at `cancel` at least every
    /// 100 milliseconds.
    fn run(&mut self, cancel: &Cancel) -> MethodEnd;
}

/// Where the orchestrator tells the world what is happening.
pub trait Reporter: Send {
    /// One change of the prompt's state, in the terms of the bus signals.
    fn report(&mut self, update: Update);

    /// One line for the journal about how the attempt goes, never with a secret in it. By default
    /// it goes to standard error, which systemd writes to the Agent's journal.
    fn note(&mut self, line: &str) {
        eprintln!("linuxhello-agent: {line}");
    }
}

/// The orchestrator; it has no state of its own.
pub struct Orchestrator;

impl Orchestrator {
    /// Runs the methods that `rule` allows and that are available until `rule.factors` different
    /// methods have succeeded, one method fails every method that is left, or `deadline` passes.
    ///
    /// With one factor (the default) all methods run side by side and the first success ends the
    /// attempt. With more, the attempt goes in **stages** (ADR-0023 amendment, D3): in each stage
    /// every method that has not yet succeeded runs side by side and the first success of the stage
    /// counts as one factor and cancels the rest of that stage; the next stage runs what is left.
    /// A method counts once: the same kind is never needed twice. A stage in which nothing
    /// succeeds ends the attempt.
    ///
    /// `stop` is a flag of the caller: when it is set the attempt ends at once with the result
    /// `cancelled` (the prompt was closed). It is looked at every 50 milliseconds, and `deadline`
    /// is for the whole attempt, not for a stage.
    ///
    /// Reports `Methods` once (the methods that can run, none for an unsatisfiable rule); then, for
    /// every stage, `Active` and the state; then `Active` empty, `State(Idle)` and `Result`. An
    /// attempt that cannot start (an unsatisfiable rule, no method, fewer methods than factors)
    /// reports `Methods` and `Result` only.
    pub fn run(
        rule: &MethodRule,
        methods: Vec<Box<dyn Method>>,
        reporter: &mut dyn Reporter,
        deadline: Duration,
        stop: &Cancel,
    ) -> Outcome {
        let mut chosen: Vec<Box<dyn Method>> = methods
            .into_iter()
            .filter(|m| allowed(rule, m.kind()) && m.available())
            .collect();
        chosen.sort_by_key(|m| order(m.kind()));
        let kinds: Vec<AuthMethod> = chosen.iter().map(|m| m.kind()).collect();
        let needed = usize::try_from(rule.factors.max(1)).unwrap_or(usize::MAX);

        reporter.note(&format!(
            "attempt: methods {kinds:?} can run, {needed} needed{}",
            if rule.unsatisfiable {
                "; the policy rule cannot be met"
            } else {
                ""
            }
        ));
        if rule.unsatisfiable || chosen.len() < needed {
            reporter.report(Update::Methods(if rule.unsatisfiable {
                Vec::new()
            } else {
                kinds
            }));
            return finish(reporter, Outcome::new(PromptResult::Failure));
        }

        reporter.report(Update::Methods(kinds));
        let shared: Vec<Shared> = chosen
            .into_iter()
            .map(|m| (m.kind(), Arc::new(Mutex::new(m))))
            .collect();
        let started = Instant::now();
        let mut remaining: Vec<usize> = (0..shared.len()).collect();
        let mut won = 0;
        let outcome = loop {
            let stage = Stage {
                methods: &shared,
                running: &remaining,
                started,
                deadline,
                stop,
            };
            match stage.run(reporter) {
                StageEnd::Won(index) => {
                    won += 1;
                    remaining.retain(|i| *i != index);
                    if won >= needed {
                        break Outcome::new(PromptResult::Success);
                    }
                    if remaining.len() < needed - won {
                        break failed(None, None);
                    }
                }
                StageEnd::Ended(outcome) => break outcome,
            }
        };
        reporter.report(Update::Active(Vec::new()));
        reporter.report(Update::State(PromptState::Idle));
        finish(reporter, outcome)
    }
}

/// A method and its kind, shared so that a later stage can run it again.
type Shared = (AuthMethod, Arc<Mutex<Box<dyn Method>>>);

/// One stage of an attempt: the methods in `running` (indexes into `methods`) side by side.
struct Stage<'a> {
    /// Every method of the attempt.
    methods: &'a [Shared],
    /// The ones that have not succeeded yet, which run in this stage.
    running: &'a [usize],
    /// When the attempt started, for the deadline.
    started: Instant,
    /// How long the whole attempt may take.
    deadline: Duration,
    /// The caller's stop flag.
    stop: &'a Cancel,
}

/// How a stage ended.
enum StageEnd {
    /// The method with this index succeeded; the others of the stage were cancelled.
    Won(usize),
    /// The attempt is over, with this outcome (no method succeeded, a stop, or the deadline).
    Ended(Outcome),
}

impl Stage<'_> {
    /// Runs the stage and reports its `Active` list and state, and the shrinking of the list.
    fn run(&self, reporter: &mut dyn Reporter) -> StageEnd {
        let kinds: Vec<AuthMethod> = self.running.iter().map(|i| self.methods[*i].0).collect();
        reporter.report(Update::Active(kinds.clone()));
        reporter.report(Update::State(
            if kinds
                .iter()
                .any(|k| matches!(k, AuthMethod::Face | AuthMethod::Fingerprint))
            {
                PromptState::Scanning
            } else {
                PromptState::WaitingForInput
            },
        ));

        let cancel = Cancel::default();
        let (sender, receiver) = channel();
        let began = Instant::now();
        for index in self.running {
            let (method, cancel, sender, index) = (
                Arc::clone(&self.methods[*index].1),
                cancel.clone(),
                sender.clone(),
                *index,
            );
            std::thread::spawn(move || {
                // A method that panics is a method that could not run, not a crash of the Agent.
                let end = catch_unwind(AssertUnwindSafe(|| {
                    method
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .run(&cancel)
                }))
                .unwrap_or(MethodEnd::Unavailable);
                let _ = sender.send((index, end));
            });
        }
        drop(sender);

        let mut running: Vec<(usize, AuthMethod)> = self
            .running
            .iter()
            .map(|i| (*i, self.methods[*i].0))
            .collect();
        let mut last_failure: Option<PromptReason> = None;
        let mut locked_out: Option<u32> = None;
        loop {
            if self.stop.is_cancelled() {
                cancel.cancel();
                reporter.note("attempt cancelled by its caller");
                self.wait_for_stop(reporter, &receiver, &running, began);
                return StageEnd::Ended(Outcome {
                    reason: PromptReason::Cancelled,
                    ..Outcome::new(PromptResult::Cancelled)
                });
            }
            let Some(left) = self.deadline.checked_sub(self.started.elapsed()) else {
                reporter.note("attempt timed out");
                cancel.cancel();
                self.wait_for_stop(reporter, &receiver, &running, began);
                return StageEnd::Ended(Outcome {
                    reason: PromptReason::Timeout,
                    ..Outcome::new(PromptResult::Failure)
                });
            };
            match receiver.recv_timeout(left.min(STOP_POLL)) {
                Ok((index, MethodEnd::Success)) if running.iter().any(|(i, _)| *i == index) => {
                    note_end(reporter, self.methods[index].0, MethodEnd::Success, began);
                    reporter.report(Update::MethodEnded(
                        self.methods[index].0,
                        MethodOutcome::Matched,
                        PromptReason::None,
                        0,
                    ));
                    cancel.cancel();
                    running.retain(|(i, _)| *i != index);
                    self.wait_for_stop(reporter, &receiver, &running, began);
                    return StageEnd::Won(index);
                }
                Ok((index, end)) => {
                    note_end(reporter, self.methods[index].0, end, began);
                    if let Some(ended) = method_ended(self.methods[index].0, end) {
                        reporter.report(ended);
                    }
                    running.retain(|(i, _)| *i != index);
                    if let MethodEnd::LockedOut(seconds) = end {
                        locked_out = Some(seconds);
                    }
                    if let MethodEnd::Failure(reason) = end {
                        last_failure = Some(if reason == PromptReason::None {
                            PromptReason::NotRecognised
                        } else {
                            reason
                        });
                    }
                    if running.is_empty() {
                        return StageEnd::Ended(failed(last_failure, locked_out));
                    }
                    reporter.report(Update::Active(running.iter().map(|(_, k)| *k).collect()));
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => {
                    return StageEnd::Ended(failed(last_failure, locked_out));
                }
            }
        }
    }
}

impl Stage<'_> {
    /// Waits until every method in `running` has ended or [`STOP_GRACE`] has passed, whichever is
    /// first, and notes how each one ended. A method that does not stop in time is noted by name and
    /// left to end on its own; the orchestrator does not wait for it
    /// (`a_method_that_does_not_stop_is_named_in_the_journal`).
    fn wait_for_stop(
        &self,
        reporter: &mut dyn Reporter,
        receiver: &Receiver<(usize, MethodEnd)>,
        running: &[(usize, AuthMethod)],
        began: Instant,
    ) {
        let until = Instant::now() + STOP_GRACE;
        let mut left: Vec<(usize, AuthMethod)> = running.to_vec();
        while !left.is_empty() {
            let Some(wait) = until.checked_duration_since(Instant::now()) else {
                break;
            };
            match receiver.recv_timeout(wait) {
                Ok((index, end)) => {
                    note_end(reporter, self.methods[index].0, end, began);
                    left.retain(|(i, _)| *i != index);
                }
                Err(_) => break,
            }
        }
        for (_, kind) in left {
            reporter.note(&format!(
                "method {kind:?} did not stop within {} ms of being cancelled",
                STOP_GRACE.as_millis()
            ));
        }
    }
}

/// Notes for the journal how a method ended and how long after the start of its stage.
fn note_end(reporter: &mut dyn Reporter, kind: AuthMethod, end: MethodEnd, began: Instant) {
    reporter.note(&format!(
        "method {kind:?} ended {end:?} after {} ms",
        began.elapsed().as_millis()
    ));
}

/// The `MethodEnded` report of a method that ended on its own, `None` for one that was cancelled
/// (`each_method_that_ends_is_reported_with_its_outcome`,
/// `a_method_stopped_because_another_won_reports_nothing`).
fn method_ended(method: AuthMethod, end: MethodEnd) -> Option<Update> {
    let (outcome, reason, seconds) = match end {
        MethodEnd::Success => (MethodOutcome::Matched, PromptReason::None, 0),
        MethodEnd::Failure(PromptReason::None) => {
            (MethodOutcome::Failed, PromptReason::NotRecognised, 0)
        }
        MethodEnd::Failure(reason) => (MethodOutcome::Failed, reason, 0),
        MethodEnd::Unavailable => (MethodOutcome::Unavailable, PromptReason::None, 0),
        MethodEnd::LockedOut(seconds) => (MethodOutcome::LockedOut, PromptReason::None, seconds),
        MethodEnd::Cancelled => return None,
    };
    Some(Update::MethodEnded(method, outcome, reason, seconds))
}

/// The outcome when no method succeeded: locked out if a method said so, else a failure with the
/// reason of the last one.
fn failed(last_failure: Option<PromptReason>, locked_out: Option<u32>) -> Outcome {
    match locked_out {
        Some(seconds) => Outcome {
            retry_after: seconds,
            ..Outcome::new(PromptResult::LockedOut)
        },
        None => Outcome {
            reason: last_failure.unwrap_or(PromptReason::None),
            ..Outcome::new(PromptResult::Failure)
        },
    }
}

/// Reports the result, notes it for the journal and returns it.
fn finish(reporter: &mut dyn Reporter, outcome: Outcome) -> Outcome {
    reporter.note(&format!(
        "attempt ended {:?} (reason {:?}, retry after {} s)",
        outcome.result, outcome.reason, outcome.retry_after
    ));
    reporter.report(Update::Result(outcome));
    outcome
}

/// Whether the policy allows `kind`; the PIN is always allowed.
fn allowed(rule: &MethodRule, kind: AuthMethod) -> bool {
    kind == AuthMethod::Pin || rule.methods.iter().any(|name| name == kind.as_wire())
}

/// The order in which methods are listed and started: face, fingerprint, PIN.
fn order(kind: AuthMethod) -> u8 {
    match kind {
        AuthMethod::Face => 0,
        AuthMethod::Fingerprint => 1,
        AuthMethod::Pin => 2,
    }
}

#[cfg(test)]
mod tests;
