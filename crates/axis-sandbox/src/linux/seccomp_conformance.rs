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
//! Gated by `AXIS_TEST_SECCOMP_CONFORMANCE=1`. A tool missing from `PATH` is
//! skipped and reported, unless `AXIS_TEST_SECCOMP_CONFORMANCE_REQUIRE` names
//! it (comma-separated), in which case the test fails.

use super::connect_attribution::{SeccompListenerPair, refuse_notification, send_listener_fd};
use super::seccomp::{SeccompOptions, prepare_seccomp_notifying_default_deny};
use axis_core::policy::ProcessPolicy;
use std::collections::BTreeMap;
use std::io;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

const GATE: &str = "AXIS_TEST_SECCOMP_CONFORMANCE";
const REQUIRE: &str = "AXIS_TEST_SECCOMP_CONFORMANCE_REQUIRE";
const WORKLOAD_TIMEOUT: Duration = Duration::from_secs(180);

/// A refusal the tool handles; the reason says how.
type Tolerated = (libc::c_long, &'static str);

struct Workload {
    tool: &'static str,
    /// Builds the command for the tool at the given path, in a scratch directory.
    command: fn(&Path, &Path) -> Command,
    tolerated: &'static [Tolerated],
}

// The native backend refuses `setpgid`, `kill` and `tgkill`: it ends a sandbox
// by its process group and has no PID namespace. Each workload that meets
// them says what it loses.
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
            // Expires, so its timer and its signal wait both run.
            command: |timeout, _| {
                let mut cmd = Command::new("/bin/sh");
                cmd.args([
                    "-c",
                    "\"$0\" 0.2 sleep 5; [ $? -eq 124 ]",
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
                    "native backend: timeout cannot signal its command, so it exits 124 \
                     and the command runs on until the sandbox ends",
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
            tolerated: &[(
                NATIVE_TGKILL,
                "the Go runtime cannot preempt a running goroutine by signal and preempts at function calls",
            )],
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
    let output = (workload.command)(tool, scratch.path())
        .stdin(Stdio::null())
        .output()
        .map_err(|e| e.to_string())?;
    if output.status.success() {
        Ok(())
    } else {
        Err(format!(
            "{}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        ))
    }
}

fn run_filtered(workload: &Workload, tool: &Path) -> io::Result<Outcome> {
    let scratch = tempfile::tempdir()?;
    let filter = prepare_seccomp_notifying_default_deny(
        &ProcessPolicy::default(),
        SeccompOptions::default(),
    )
    .map_err(io::Error::other)?;
    let mut pair = SeccompListenerPair::new()?;
    let child_socket_fd = pair.child_fd().expect("new listener pair has a child end");

    let mut cmd = (workload.command)(tool, scratch.path());
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    unsafe {
        cmd.pre_exec(move || {
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0 {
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
    let mut child = cmd.spawn()?;
    pair.close_child_in_parent();
    let listener_fd = pair.recv_listener_fd()?;

    let done = Arc::new(AtomicBool::new(false));
    let collector = {
        let done = Arc::clone(&done);
        std::thread::spawn(move || collect_refusals(listener_fd, &done))
    };

    let deadline = Instant::now() + WORKLOAD_TIMEOUT;
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break Some(status);
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let output = child.wait_with_output()?;
    done.store(true, Ordering::SeqCst);
    let refused = collector
        .join()
        .map_err(|_| io::Error::other("refusal collector panicked"))??;

    let detail = format!(
        "{}\nstdout: {}\nstderr: {}",
        status.map_or("timed out".into(), |s| s.to_string()),
        String::from_utf8_lossy(&output.stdout).trim(),
        String::from_utf8_lossy(&output.stderr).trim()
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
    if std::env::var(GATE).as_deref() != Ok("1") {
        eprintln!("SKIP: seccomp conformance proof; set {GATE}=1");
        return;
    }
    let required: Vec<String> = std::env::var(REQUIRE)
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|tool| !tool.is_empty())
        .map(str::to_string)
        .collect();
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
