// Copyright 2026 Advanced Micro Devices, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Runs common developer tools under the AXIS seccomp filter and names every
//! syscall that reaches its default deny.
//!
//! The filter is the one the native backend builds, except that a syscall
//! outside the allowlist goes to a user-notification listener first. The test
//! records the syscall there and refuses it with `EPERM`, so the tool sees
//! what it would see in a sandbox. A refusal the tool is known to survive is
//! listed with its reason in `Workload::tolerated`; any other fails the test.
//!
//! A control workload first checks that a refusal reaches the listener at
//! all, so a harness that sees nothing cannot pass.
//!
//! Gated by `AXIS_TEST_SECCOMP_CONFORMANCE=1`. A tool missing from `PATH` is
//! skipped and reported, unless `AXIS_REQUIRE_SECCOMP_CONFORMANCE_TOOLS` names
//! it (comma-separated), in which case the test fails; setting that variable
//! without the gate fails too.

use super::connect_attribution::{SeccompListenerPair, refuse_notification, send_listener_fd};
use super::seccomp::{SeccompOptions, prepare_seccomp_notifying_default_deny};
use axis_core::policy::ProcessPolicy;
use std::collections::BTreeMap;
use std::fs::File;
use std::io;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

const GATE: &str = "AXIS_TEST_SECCOMP_CONFORMANCE";
const REQUIRE: &str = "AXIS_REQUIRE_SECCOMP_CONFORMANCE_TOOLS";
const WORKLOAD_TIMEOUT: Duration = Duration::from_secs(180);

/// A refusal the tool handles; the reason says how.
type Tolerated = (libc::c_long, &'static str);

struct Workload {
    tool: &'static str,
    /// Builds the command for the tool at the given path, in a scratch directory.
    command: fn(&Path, &Path) -> Command,
    tolerated: &'static [Tolerated],
}

// The filter here has the default options, which native Landlock, native
// Bubblewrap and the netns helper use. Every Linux backend that applies the
// AXIS filter refuses `kill`; with the default options it also refuses
// `setpgid` and `tgkill`, which MXC allows. Each workload that meets them says
// what it loses.
const NATIVE_SETPGID: libc::c_long = libc::SYS_setpgid;
const NATIVE_TGKILL: libc::c_long = libc::SYS_tgkill;

fn workloads() -> Vec<Workload> {
    vec![
        Workload {
            tool: "sh",
            command: |sh, _| shell(sh, "x=$(echo ok) && [ \"$x\" = ok ] && sleep 0.1 & wait"),
            tolerated: &[],
        },
        Workload {
            tool: "timeout",
            // Expires, so its timer and its signal wait both run. Unable to
            // signal `sleep`, it waits the full second for it.
            command: |timeout, _| {
                let mut cmd = Command::new("/bin/sh");
                cmd.args([
                    "-c",
                    "\"$0\" 0.2 sleep 1; [ $? -eq 124 ]",
                    &timeout.to_string_lossy(),
                ]);
                cmd
            },
            tolerated: &[
                (
                    NATIVE_SETPGID,
                    "timeout puts itself in a new process group and runs on in the caller's",
                ),
                (
                    libc::SYS_kill,
                    "the AXIS filter refuses kill: timeout cannot signal its command, \
                     so it waits for the command to finish and then exits 124",
                ),
            ],
        },
        Workload {
            tool: "python3",
            command: |python, _| {
                let mut cmd = Command::new(python);
                cmd.args([
                    "-c",
                    "import os, subprocess, threading, time\n\
                     t = threading.Thread(target=time.sleep, args=(0.05,)); t.start(); t.join()\n\
                     subprocess.run(['true'], check=True)\n\
                     pid = os.fork()\n\
                     os._exit(0) if pid == 0 else os.waitid(os.P_PID, pid, os.WEXITED)\n\
                     os.getpgid(0); os.sched_getparam(0); os.readlink('/proc/self/exe')\n",
                ]);
                cmd
            },
            tolerated: &[],
        },
        Workload {
            tool: "node",
            command: |node, _| {
                let mut cmd = Command::new(node);
                cmd.args([
                    "-e",
                    "require('child_process').execFileSync('true');\
                     require('fs').readdirSync('.');\
                     setTimeout(() => {}, 10);",
                ]);
                cmd
            },
            tolerated: &[
                (
                    libc::SYS_io_uring_setup,
                    "libuv probes io_uring and falls back to its thread pool",
                ),
                (
                    libc::SYS_pkey_alloc,
                    "V8 probes memory protection keys and runs without them",
                ),
            ],
        },
        Workload {
            tool: "git",
            command: |git, dir| {
                let mut cmd = shell(
                    Path::new("/bin/sh"),
                    &format!(
                        "set -e; g='{}'; $g init -q repo; cd repo; echo x > f; $g add f; \
                         $g -c user.name=t -c user.email=t@example.invalid commit -qm t; \
                         $g log --oneline >/dev/null; $g status --short",
                        git.display()
                    ),
                );
                cmd.current_dir(dir)
                    .env("HOME", dir)
                    .env("GIT_CONFIG_NOSYSTEM", "1")
                    .env("GIT_CONFIG_GLOBAL", "/dev/null");
                cmd
            },
            tolerated: &[],
        },
        Workload {
            tool: "uv",
            command: |uv, dir| {
                let mut cmd = Command::new(uv);
                cmd.args(["run", "--no-project", "--offline", "python", "-c", "pass"])
                    .current_dir(dir)
                    .env("UV_CACHE_DIR", dir.join("cache"))
                    .env("UV_PYTHON_DOWNLOADS", "never");
                cmd
            },
            tolerated: &[(
                libc::SYS_pidfd_open,
                "tokio waits for children with SIGCHLD when it cannot open a pidfd",
            )],
        },
        Workload {
            tool: "cargo",
            command: |cargo, dir| {
                let mut cmd = shell(
                    Path::new("/bin/sh"),
                    &format!(
                        "set -e; c='{}'; $c init -q --vcs none --name probe crate; \
                         $c build -q --offline --manifest-path crate/Cargo.toml",
                        cargo.display()
                    ),
                );
                cmd.current_dir(dir)
                    .env("CARGO_TARGET_DIR", dir.join("target"));
                cmd
            },
            tolerated: &[
                (
                    NATIVE_SETPGID,
                    "a short-lived child asks for its own process group and runs on in the caller's",
                ),
                (
                    NATIVE_TGKILL,
                    "the jobserver wakes its helper thread with SIGUSR1; the build completes without it",
                ),
                (
                    libc::SYS_copy_file_range,
                    "Rust's std::fs::copy falls back to read and write",
                ),
            ],
        },
        Workload {
            tool: "go",
            command: |go, dir| {
                let mut cmd = shell(
                    Path::new("/bin/sh"),
                    &format!(
                        "set -e; mkdir m; cd m; printf 'module probe\\n' > go.mod; \
                         printf 'package main\\nfunc main() {{ println(\"ok\") }}\\n' > main.go; \
                         '{}' build -o probe . && ./probe",
                        go.display()
                    ),
                );
                cmd.current_dir(dir)
                    .env("GOCACHE", dir.join("gocache"))
                    .env("GOPATH", dir.join("gopath"))
                    .env("GOTOOLCHAIN", "local")
                    .env("GOPROXY", "off");
                cmd
            },
            tolerated: &[(
                NATIVE_TGKILL,
                "the Go runtime cannot preempt a running goroutine by signal and preempts at function calls",
            )],
        },
        Workload {
            tool: "mise",
            command: |mise, dir| {
                let mut cmd = Command::new(mise);
                cmd.args(["exec", "--", "true"])
                    .current_dir(dir)
                    .env("MISE_DATA_DIR", dir.join("data"))
                    .env("MISE_CACHE_DIR", dir.join("cache"))
                    .env("MISE_STATE_DIR", dir.join("state"));
                cmd
            },
            // Not observed yet: mise on the host this was written on is a snap.
            tolerated: &[],
        },
    ]
}

fn shell(sh: &Path, script: &str) -> Command {
    let mut cmd = Command::new(sh);
    cmd.args(["-c", script]);
    cmd
}

#[derive(Debug)]
struct Outcome {
    success: bool,
    detail: String,
    refused: BTreeMap<i32, usize>,
}

/// Runs the command once without the filter, so a tool that cannot run on
/// this host is reported as such and not as a filter failure.
fn baseline(workload: &Workload, tool: &Path) -> Result<(), String> {
    let scratch = tempfile::tempdir().map_err(|e| e.to_string())?;
    let outcome = run_command(
        (workload.command)(tool, scratch.path()),
        scratch.path(),
        false,
    )
    .map_err(|e| e.to_string())?;
    if outcome.success {
        Ok(())
    } else {
        Err(outcome.detail)
    }
}

fn run_filtered(workload: &Workload, tool: &Path) -> io::Result<Outcome> {
    let scratch = tempfile::tempdir()?;
    run_command_filtered((workload.command)(tool, scratch.path()), scratch.path())
}

fn run_command_filtered(cmd: Command, scratch: &Path) -> io::Result<Outcome> {
    run_command(cmd, scratch, true)
}

/// Kills the command's process group and stops the refusal collector when
/// dropped, so no return path leaves either running.
struct GroupGuard {
    group: libc::pid_t,
    done: Arc<AtomicBool>,
}

impl Drop for GroupGuard {
    fn drop(&mut self) {
        unsafe {
            libc::kill(-self.group, libc::SIGKILL);
        }
        self.done.store(true, Ordering::SeqCst);
    }
}

/// Runs `cmd` in a process group of its own, under the notifying filter when
/// `filtered` is set; the filter refuses `setpgid`, so its processes cannot
/// leave the group. The whole group is killed once the command exits or times
/// out, so a descendant left behind can neither hold the test open nor
/// outlive it.
fn run_command(mut cmd: Command, scratch: &Path, filtered: bool) -> io::Result<Outcome> {
    let stdout_path = scratch.join("conformance.stdout");
    let stderr_path = scratch.join("conformance.stderr");
    cmd.stdin(Stdio::null())
        .stdout(File::create(&stdout_path)?)
        .stderr(File::create(&stderr_path)?);

    let mut pair = None;
    if filtered {
        let filter = prepare_seccomp_notifying_default_deny(
            &ProcessPolicy::default(),
            SeccompOptions::default(),
        )
        .map_err(io::Error::other)?;
        let listener_pair = SeccompListenerPair::new()?;
        let child_socket_fd = listener_pair
            .child_fd()
            .expect("new listener pair has a child end");
        pair = Some(listener_pair);
        unsafe {
            cmd.pre_exec(move || {
                if libc::setpgid(0, 0) < 0 || libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0
                {
                    return Err(io::Error::last_os_error());
                }
                let listener_fd = filter
                    .apply_current_process_with_listener()
                    .map_err(io::Error::from_raw_os_error)?;
                let sent = send_listener_fd(child_socket_fd, listener_fd);
                libc::close(listener_fd);
                libc::close(child_socket_fd);
                sent.map_err(io::Error::from_raw_os_error)
            });
        }
    } else {
        cmd.process_group(0);
    }
    let mut child = cmd.spawn()?;
    let guard = GroupGuard {
        group: child.id() as libc::pid_t,
        done: Arc::new(AtomicBool::new(false)),
    };

    let collected = match pair.as_mut() {
        Some(pair) => {
            pair.close_child_in_parent();
            let listener_fd = pair.recv_listener_fd()?;
            let (sender, collected) = std::sync::mpsc::channel();
            let done = Arc::clone(&guard.done);
            std::thread::spawn(move || {
                let _ = sender.send(collect_refusals(listener_fd, &done));
            });
            Some(collected)
        }
        None => None,
    };

    let deadline = Instant::now() + WORKLOAD_TIMEOUT;
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break Some(status);
        }
        if Instant::now() > deadline {
            break None;
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    drop(guard);
    if status.is_none() {
        child.wait()?;
    }
    // A receive can wait on a task the group kill removed after the listener
    // reported it, so the collector is not joined without a bound.
    let refused = match collected {
        Some(collected) => match collected.recv_timeout(Duration::from_secs(30)) {
            Ok(result) => result?,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                return Err(io::Error::other(
                    "refusal collector did not finish within 30s",
                ));
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                return Err(io::Error::other("refusal collector panicked"));
            }
        },
        None => BTreeMap::new(),
    };

    let tail = |path: &Path| {
        use std::io::{Read, Seek, SeekFrom};
        let Ok(mut file) = File::open(path) else {
            return String::from("<unreadable>");
        };
        let length = file.metadata().map(|m| m.len()).unwrap_or(0);
        let _ = file.seek(SeekFrom::Start(length.saturating_sub(4096)));
        let mut bytes = Vec::new();
        let _ = file.read_to_end(&mut bytes);
        String::from_utf8_lossy(&bytes).trim().to_string()
    };
    let detail = format!(
        "{}\nstdout: {}\nstderr: {}",
        status.map_or_else(
            || format!("timed out after {}s", WORKLOAD_TIMEOUT.as_secs()),
            |s| s.to_string()
        ),
        tail(&stdout_path),
        tail(&stderr_path)
    );
    Ok(Outcome {
        success: status.is_some_and(|s| s.success()),
        detail,
        refused,
    })
}

/// Refuses and counts notifications until every filtered task is gone, or,
/// once the workload has exited, until the listener stays quiet.
fn collect_refusals(listener_fd: i32, done: &AtomicBool) -> io::Result<BTreeMap<i32, usize>> {
    let mut refused = BTreeMap::new();
    let result = loop {
        let mut poll_fd = libc::pollfd {
            fd: listener_fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let ret = unsafe { libc::poll(&mut poll_fd, 1, 100) };
        if ret < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            break Err(err);
        }
        if ret == 0 {
            if done.load(Ordering::SeqCst) {
                break Ok(());
            }
            continue;
        }
        if poll_fd.revents & libc::POLLIN != 0 {
            match refuse_notification(listener_fd, libc::EPERM) {
                Ok(nr) => *refused.entry(nr).or_insert(0) += 1,
                // The task stopped waiting before the notification was read.
                Err(e) if matches!(e.raw_os_error(), Some(libc::EINTR | libc::ENOENT)) => {}
                Err(e) => break Err(e),
            }
        } else if poll_fd.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) != 0 {
            break Ok(());
        }
    };
    unsafe {
        libc::close(listener_fd);
    }
    result.map(|()| refused)
}

/// Names from the kernel's x86_64 syscall table, for readable failures.
fn syscall_names() -> BTreeMap<i32, String> {
    let mut names = BTreeMap::new();
    for header in [
        "/usr/include/x86_64-linux-gnu/asm/unistd_64.h",
        "/usr/include/asm/unistd_64.h",
    ] {
        let Ok(text) = std::fs::read_to_string(header) else {
            continue;
        };
        for line in text.lines() {
            let mut words = line.split_whitespace();
            if let (Some("#define"), Some(name), Some(nr)) =
                (words.next(), words.next(), words.next())
                && let (Some(name), Ok(nr)) = (name.strip_prefix("__NR_"), nr.parse::<i32>())
            {
                names.insert(nr, name.to_string());
            }
        }
        break;
    }
    names
}

fn find_tool(tool: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|dir| dir.join(tool))
        .find(|candidate| candidate.is_file())
}

#[test]
fn gated_seccomp_conformance_common_tools_reach_no_unreviewed_denial() {
    let required: Vec<String> = std::env::var(REQUIRE)
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|tool| !tool.is_empty())
        .map(str::to_string)
        .collect();
    if std::env::var(GATE).as_deref() != Ok("1") {
        assert!(
            required.is_empty(),
            "{REQUIRE} requires tools, but {GATE}=1 is not set, so none would run"
        );
        eprintln!("SKIP: seccomp conformance proof; set {GATE}=1");
        return;
    }
    let known: Vec<&str> = workloads().iter().map(|w| w.tool).collect();
    for tool in &required {
        assert!(
            known.contains(&tool.as_str()),
            "{REQUIRE} names '{tool}', which has no workload; known: {known:?}"
        );
    }

    let names = syscall_names();
    let name = |nr: i32| {
        names
            .get(&nr)
            .map_or_else(|| format!("syscall {nr}"), |n| format!("{n} ({nr})"))
    };

    // `nice` raises its niceness with `setpriority`, which the filter refuses;
    // it warns and runs its command anyway. If that refusal does not reach the
    // listener, nothing below could have failed.
    let nice = find_tool("nice").expect(
        "the control workload needs `nice` (GNU coreutils) on PATH; without it the proof \
         cannot show that it sees refusals",
    );
    let scratch = tempfile::tempdir().expect("scratch directory for the control workload");
    let mut control = Command::new(&nice);
    control.args(["-n", "1", "true"]);
    let control = run_command_filtered(control, scratch.path())
        .unwrap_or_else(|err| panic!("control workload could not run: {err}"));
    let setpriority = libc::SYS_setpriority as i32;
    assert!(
        control.success && control.refused.contains_key(&setpriority),
        "control: the listener saw no refusal of {} from `nice -n 1 true`; \
         or `nice` did not survive it, so the proof cannot be trusted. Refused: {:?}. {}",
        name(setpriority),
        control.refused,
        control.detail
    );

    let mut failures = Vec::new();
    let mut ran = 0;
    for workload in workloads() {
        let is_required = required.iter().any(|tool| tool == workload.tool);
        let Some(tool) = find_tool(workload.tool) else {
            assert!(
                !is_required,
                "{REQUIRE} requires '{}' on PATH",
                workload.tool
            );
            eprintln!("SKIP: {}: not found on PATH", workload.tool);
            continue;
        };
        let resolved = std::fs::canonicalize(&tool).unwrap_or_else(|_| tool.clone());
        if tool.starts_with("/snap") || resolved.file_name() == Some("snap".as_ref()) {
            // snap's launcher needs privileges that no_new_privs removes.
            assert!(
                !is_required,
                "{}: {} is a snap, which cannot run under no_new_privs",
                workload.tool,
                tool.display()
            );
            eprintln!(
                "SKIP: {}: {} is a snap, which cannot run under no_new_privs",
                workload.tool,
                tool.display()
            );
            continue;
        }
        if let Err(err) = baseline(&workload, &tool) {
            assert!(
                !is_required,
                "{}: fails without the filter: {err}",
                workload.tool
            );
            eprintln!("SKIP: {}: fails without the filter: {err}", workload.tool);
            continue;
        }

        let outcome = run_filtered(&workload, &tool).unwrap_or_else(|err| {
            panic!("{}: could not run under the filter: {err}", workload.tool)
        });
        ran += 1;
        let tolerated = |nr: i32| {
            workload
                .tolerated
                .iter()
                .find(|(t, _)| *t == libc::c_long::from(nr))
        };
        for (&nr, &count) in &outcome.refused {
            match tolerated(nr) {
                Some((_, why)) => eprintln!(
                    "{}: {} refused {count}x, tolerated: {why}",
                    workload.tool,
                    name(nr)
                ),
                None => failures.push(format!(
                    "{}: {} reached the default deny {count}x",
                    workload.tool,
                    name(nr)
                )),
            }
        }
        if !outcome.success {
            failures.push(format!(
                "{}: failed under the filter: {}",
                workload.tool, outcome.detail
            ));
        }
        eprintln!(
            "{}: {} under the filter",
            workload.tool,
            if outcome.success { "ran" } else { "FAILED" }
        );
    }

    assert!(ran > 0, "no tool ran; the proof checked nothing");
    assert!(
        failures.is_empty(),
        "unreviewed seccomp denials (allow the syscall, or list it in the workload's \
         `tolerated` with the reason the tool survives it):\n{}",
        failures.join("\n")
    );
}
