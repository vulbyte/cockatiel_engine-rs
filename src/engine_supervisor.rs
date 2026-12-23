//! Crash-restart supervisor for the engine binary.
//!
//! When launched normally the binary re-executes itself as a child and becomes
//! a tiny parent that restarts the child if it crashes (e.g. a turso/database
//! fault) instead of leaving the stream dead. The TUI tracks this parent
//! process (it owns the process group and redirects stdout/stderr to
//! `engine.log`), so the child inherits those fds and the group signal reaches
//! both processes. A clean exit (engine shutdown / TUI stop uses exit 0) or a
//! SIGTERM/SIGINT exits the supervisor too.
//!
//! Escape hatch: set `COCKATIEL_ENGINE_NO_SUPERVISOR=1` to run the engine
//! process directly with no supervising parent.

use std::time::{Duration, Instant};

use tokio::process::{Child, Command};

const CHILD_ENV: &str = "COCKATIEL_ENGINE_CHILD";
const DISABLE_ENV: &str = "COCKATIEL_ENGINE_NO_SUPERVISOR";

const LOG_PREFIX: &str = "[engine-supervisor]";
const MIN_BACKOFF_SECS: u64 = 1;
const MAX_BACKOFF_SECS: u64 = 30;
const STABLE_RUNTIME_SECS: u64 = 60;

/// True when this process should become the supervisor rather than the engine.
pub fn should_supervise() -> bool {
    let child = std::env::var_os(CHILD_ENV).is_some();
    let disabled = std::env::var_os(DISABLE_ENV).is_some();
    supervise_for(child, disabled)
}

fn supervise_for(child: bool, disabled: bool) -> bool {
    !child && !disabled
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RestartDecision {
    Stop,
    Restart { delay: Duration, next_backoff: u64 },
}

fn bumped_backoff(backoff: u64) -> u64 {
    backoff.saturating_mul(2).min(MAX_BACKOFF_SECS)
}

/// Decide what to do after the child exits.
///
/// * clean exit -> stop (shutdown path uses exit 0)
/// * killed by SIGTERM/SIGINT -> stop (TUI group signal; we may miss it)
/// * anything else -> crash, restart after `backoff`, doubling up to the cap,
///   resetting to 1s if the child had been alive for a stable stretch.
fn restart_after_exit(
    status: &std::process::ExitStatus,
    lived: Duration,
    backoff: u64,
) -> RestartDecision {
    if status.success() {
        return RestartDecision::Stop;
    }

    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;

        let sigterm = tokio::signal::unix::SignalKind::terminate().as_raw_value();
        let sigint = tokio::signal::unix::SignalKind::interrupt().as_raw_value();
        if matches!(status.signal(), Some(sig) if sig == sigterm || sig == sigint) {
            return RestartDecision::Stop;
        }
    }

    if lived >= Duration::from_secs(STABLE_RUNTIME_SECS) {
        RestartDecision::Restart {
            delay: Duration::from_secs(MIN_BACKOFF_SECS),
            next_backoff: bumped_backoff(MIN_BACKOFF_SECS),
        }
    } else {
        let current = backoff.clamp(MIN_BACKOFF_SECS, MAX_BACKOFF_SECS);
        RestartDecision::Restart {
            delay: Duration::from_secs(current),
            next_backoff: bumped_backoff(current),
        }
    }
}

enum Outcome {
    Exited(std::io::Result<std::process::ExitStatus>),
    Shutdown,
}

#[cfg(unix)]
struct ShutdownSignals {
    sigterm: tokio::signal::unix::Signal,
    sigint: tokio::signal::unix::Signal,
}

#[cfg(unix)]
impl ShutdownSignals {
    fn new() -> std::io::Result<Self> {
        Ok(Self {
            sigterm: tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?,
            sigint: tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?,
        })
    }

    async fn wait(&mut self) {
        tokio::select! {
            _ = self.sigterm.recv() => {}
            _ = self.sigint.recv() => {}
        }
    }

    /// Sleep for `delay`, returning true if a shutdown signal arrived first.
    async fn during(&mut self, delay: Duration) -> bool {
        tokio::select! {
            _ = tokio::time::sleep(delay) => false,
            _ = self.wait() => true,
        }
    }
}

#[cfg(not(unix))]
struct ShutdownSignals;

#[cfg(not(unix))]
impl ShutdownSignals {
    fn new() -> std::io::Result<Self> {
        Ok(Self)
    }

    /// Sleep for `delay`, returning true if a shutdown signal arrived first.
    async fn during(&mut self, delay: Duration) -> bool {
        tokio::select! {
            _ = tokio::time::sleep(delay) => false,
            _ = tokio::signal::ctrl_c() => true,
        }
    }
}

#[cfg(unix)]
async fn wait_for_outcome(child: &mut Child, signals: &mut ShutdownSignals) -> Outcome {
    tokio::select! {
        res = child.wait() => Outcome::Exited(res),
        _ = signals.wait() => Outcome::Shutdown,
    }
}

#[cfg(not(unix))]
async fn wait_for_outcome(child: &mut Child, signals: &mut ShutdownSignals) -> Outcome {
    let _ = signals;
    tokio::select! {
        res = child.wait() => Outcome::Exited(res),
        _ = tokio::signal::ctrl_c() => Outcome::Shutdown,
    }
}

pub async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let exe = std::env::current_exe()?;
    let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();

    eprintln!(
        "{LOG_PREFIX} supervisor started (pid {}), respawning {exe:?} on crashes",
        std::process::id()
    );

    let backtrace_present = std::env::var_os("RUST_BACKTRACE").is_some();

    let mut signals = ShutdownSignals::new()?;

    let mut backoff = MIN_BACKOFF_SECS;

    loop {
        let started = Instant::now();

        let mut cmd = Command::new(&exe);
        cmd.args(&args)
            .env(CHILD_ENV, "1")
            .stdin(std::process::Stdio::inherit())
            .stdout(std::process::Stdio::inherit())
            .stderr(std::process::Stdio::inherit());

        if !backtrace_present {
            cmd.env("RUST_BACKTRACE", "1");
        }

        let mut child = match cmd.spawn() {
            Ok(child) => child,
            Err(err) => {
                eprintln!("{LOG_PREFIX} failed to spawn engine child: {err}");
                return Err(Box::new(err));
            }
        };

        eprintln!("{LOG_PREFIX} spawned engine child pid {:?}", child.id());

        let outcome = wait_for_outcome(&mut child, &mut signals).await;

        let lived = started.elapsed();

        let status = match outcome {
            Outcome::Shutdown => {
                eprintln!("{LOG_PREFIX} shutdown signal received; asking engine child to stop");
                // Let the engine run its graceful shutdown (notify modules, TERM
                // their process groups, flush state before exit). A group TERM
                // already reaches the child too; a signal delivered only to this
                // supervisor is forwarded so the child still cleans up modules.
                #[cfg(unix)]
                {
                    if let Some(pid) = child.id() {
                        let _ = std::process::Command::new("kill")
                            .arg("-TERM")
                            .arg(pid.to_string())
                            .stdout(std::process::Stdio::null())
                            .stderr(std::process::Stdio::null())
                            .status();
                    }
                    if tokio::time::timeout(Duration::from_secs(10), child.wait())
                        .await
                        .is_err()
                    {
                        eprintln!("{LOG_PREFIX} engine child did not exit in time; killing it");
                        let _ = child.start_kill();
                        let _ = child.wait().await;
                    }
                }
                #[cfg(not(unix))]
                {
                    let _ = child.start_kill();
                    let _ = child.wait().await;
                }
                eprintln!("{LOG_PREFIX} child terminated; supervisor exiting");
                return Ok(());
            }
            Outcome::Exited(Ok(status)) => status,
            Outcome::Exited(Err(err)) => {
                eprintln!("{LOG_PREFIX} failed to wait on engine child: {err}; respawning");
                let delay = Duration::from_secs(backoff.clamp(MIN_BACKOFF_SECS, MAX_BACKOFF_SECS));
                eprintln!("{LOG_PREFIX} restarting in {}s", delay.as_secs());
                if signals.during(delay).await {
                    eprintln!("{LOG_PREFIX} shutdown signal during backoff; supervisor exiting");
                    return Ok(());
                }
                backoff = bumped_backoff(backoff);
                continue;
            }
        };

        eprintln!(
            "{LOG_PREFIX} engine child exited: {status} (lived {}s)",
            lived.as_secs()
        );

        match restart_after_exit(&status, lived, backoff) {
            RestartDecision::Stop => {
                eprintln!("{LOG_PREFIX} clean/shutdown exit; not restarting");
                return Ok(());
            }
            RestartDecision::Restart {
                delay,
                next_backoff,
            } => {
                eprintln!(
                    "{LOG_PREFIX} crash detected; a backtrace should be in engine.log (RUST_BACKTRACE enabled); restarting in {}s",
                    delay.as_secs()
                );
                if signals.during(delay).await {
                    eprintln!("{LOG_PREFIX} shutdown signal during backoff; supervisor exiting");
                    return Ok(());
                }
                backoff = next_backoff;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn supervise_truth_table() {
        assert!(supervise_for(false, false));
        assert!(!supervise_for(true, false));
        assert!(!supervise_for(false, true));
        assert!(!supervise_for(true, true));
    }

    #[cfg(unix)]
    mod unix {
        use super::*;
        use std::os::unix::process::ExitStatusExt;

        fn exit_code(code: i32) -> std::process::ExitStatus {
            std::process::ExitStatus::from_raw(code << 8)
        }

        fn signalled(sig: i32) -> std::process::ExitStatus {
            std::process::ExitStatus::from_raw(sig)
        }

        fn sigterm() -> i32 {
            tokio::signal::unix::SignalKind::terminate().as_raw_value()
        }

        fn sigint() -> i32 {
            tokio::signal::unix::SignalKind::interrupt().as_raw_value()
        }

        #[test]
        fn clean_exit_stops() {
            assert_eq!(
                restart_after_exit(&exit_code(0), Duration::from_secs(1), 8),
                RestartDecision::Stop
            );
        }

        #[test]
        fn sigterm_stops() {
            assert_eq!(
                restart_after_exit(&signalled(sigterm()), Duration::from_secs(1), 8),
                RestartDecision::Stop
            );
        }

        #[test]
        fn sigint_stops() {
            assert_eq!(
                restart_after_exit(&signalled(sigint()), Duration::from_secs(1), 8),
                RestartDecision::Stop
            );
        }

        #[test]
        fn crash_restarts_with_backoff() {
            assert_eq!(
                restart_after_exit(&exit_code(1), Duration::from_secs(5), 1),
                RestartDecision::Restart {
                    delay: Duration::from_secs(1),
                    next_backoff: 2,
                }
            );
            assert_eq!(
                restart_after_exit(&exit_code(1), Duration::from_secs(5), 4),
                RestartDecision::Restart {
                    delay: Duration::from_secs(4),
                    next_backoff: 8,
                }
            );
        }

        #[test]
        fn stable_runtime_resets_backoff() {
            assert_eq!(
                restart_after_exit(&exit_code(1), Duration::from_secs(60), 16),
                RestartDecision::Restart {
                    delay: Duration::from_secs(1),
                    next_backoff: 2,
                }
            );
        }

        #[test]
        fn backoff_caps_at_thirty() {
            assert_eq!(
                restart_after_exit(&exit_code(1), Duration::from_secs(5), 16),
                RestartDecision::Restart {
                    delay: Duration::from_secs(16),
                    next_backoff: 30,
                }
            );
            assert_eq!(
                restart_after_exit(&exit_code(1), Duration::from_secs(5), 30),
                RestartDecision::Restart {
                    delay: Duration::from_secs(30),
                    next_backoff: 30,
                }
            );
        }

        #[test]
        fn other_signal_is_a_crash() {
            // SIGSEGV = 11 on both Linux and macOS.
            assert_eq!(
                restart_after_exit(&signalled(11), Duration::from_secs(5), 1),
                RestartDecision::Restart {
                    delay: Duration::from_secs(1),
                    next_backoff: 2,
                }
            );
        }
    }
}
