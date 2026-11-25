# Seccomp Allowlist

Status: proposal. This document is the design review for how AXIS decides which
syscalls a Linux sandbox may make.

## Problem

Every Linux process backend that uses the AXIS filter (native Landlock, native
Bubblewrap, the netns helper and MXC Bubblewrap) builds it from one hand-written
list in `crates/axis-sandbox/src/linux/seccomp.rs`: about 150 x86_64 syscall
numbers, everything else refused with `EPERM`, and any other architecture's
syscall table killed. Option flags add a few calls per backend (process groups,
thread signals and inotify on MXC; `sched_setaffinity` for GPU passthrough).

Default deny is the right shape, but the list has grown call by call, and
common tools fail on its gaps:

- Sibling calls are inconsistent: `wait4` is allowed and `waitid` is not;
  `getpgrp` and `getsid` but not `getpgid`; `getuid` but not `getresuid`;
  `sched_getscheduler` but not `sched_getparam`; `readlink` but not
  `readlinkat`.
- A refused call is invisible until a tool breaks, usually with a message that
  does not name the syscall, and nothing tests the list against the tools
  people run in a sandbox.
- A policy can only remove calls (`process.blocked_syscalls`). A user who needs
  one more call has to change AXIS.

Measured with a release build of `main` on Ubuntu 24.04 (kernel 6.17), native
backend, under `strace` and with the conformance test described below:

| Tool | Refused call | Effect |
| --- | --- | --- |
| `sh` (dash) `wait` | `rt_sigsuspend` | Retries in a loop and uses a whole CPU until the job ends. |
| GNU `timeout` | `timer_create`, `rt_sigsuspend` | Prints `warning: timer_create`, falls back to `alarm`, then spins like `sh`. |
| `uv run` | `getpgid` | Exits with `Failed to get current PID`. |
| Python `os.waitid` | `waitid` | `PermissionError`. |
| Go programs (seen with snap's launcher), `node`, `uv`, `cargo` | `readlinkat` | Go's `os.Readlink` fails, so the launcher cannot find `/proc/self/exe`; the others fall back. |
| snap launcher | `getresuid` | Exits with `getresuid failed`. |

`sendmmsg`, which glibc's resolver needs, is handled separately in
[#125](https://github.com/ROCm/axis/pull/125).

## Options

1. **Keep the hand-written list and add calls as reports arrive.** Cheapest,
   and the cause of the problem: each addition is reviewed alone, siblings are
   missed, and nothing finds the next gap before a user does.
2. **Switch to a denylist** of dangerous calls. Every syscall a new kernel adds
   is allowed until someone lists it, and the x32 ABI (same audit architecture
   as x86_64, numbers with bit 30 set) has to be handled separately. Fails open
   by construction; rejected.
3. **Move the whole allowlist into the policy.** Each policy would carry about
   150 names, so the drift this document is about would move into every policy
   file, and a policy author would have to judge kernel attack surface.
   Rejected.
4. **Default deny in the binary, a baseline of reviewed groups, and an explicit
   opt-in field for rare calls**, tested against real tools. Recommended.

## Decision

### 1. Default deny stays in the binary

The filter keeps refusing everything not granted, and keeps killing calls made
through another architecture's table. Nothing in this proposal lets a policy
turn that off.

### 2. The baseline becomes named groups

The allowlist becomes a table of groups in the source, each with a one-line
rationale, reviewed in pull requests like any other code. A Rust table is
enough; it needs no parser or new dependency. A family is granted or refused as
a whole: adding `wait4` means adding `waitid`, and the review of a group is the
place to argue about a member.

Proposed groups, with today's members redistributed (examples only):

| Group | Examples | Rationale |
| --- | --- | --- |
| `file_io` | `read`, `write`, `openat`, `pread64`, `close_range` | Landlock, Bubblewrap or MXC mounts decide what a path reaches. |
| `file_metadata` | `newfstatat`, `statx`, `readlink`, `readlinkat`, `fchmodat` | Same checks as the path calls. |
| `memory` | `mmap`, `mprotect`, `madvise`, `mremap`, `brk` | Own address space only. |
| `process_lifecycle` | `clone` (namespace flags refused), `execve`, `wait4`, `waitid`, `exit_group` | Own children only. |
| `process_info` | `getpid`, `getpgrp`, `getpgid`, `getsid`, `getresuid`, `capget` | Read-only ids. |
| `signals_self` | `rt_sigaction`, `rt_sigprocmask`, `rt_sigsuspend`, `sigaltstack` | Own process only. |
| `timers` | `nanosleep`, `clock_gettime`, `timerfd_*`, `timer_*`, `setitimer` | Signal only the creator. |
| `scheduling_read` | `sched_getscheduler`, `sched_getparam`, `sched_getaffinity` | Read-only. |
| `sockets` | `socket`, `connect`, `sendmsg`, `sendmmsg`, `recvmsg` | Network mode decides reach (domain rules, connect supervision, netns). |
| `polling` | `epoll_*`, `ppoll`, `pselect6`, `eventfd2` | Own descriptors. |

The calls that today depend on an option become groups a backend turns on:
`process_groups` (`setpgid`, `setsid`) and `thread_signals` (`tgkill`) on MXC,
`file_watch` (inotify) on MXC, and `gpu_runtime` (`sched_setaffinity`) with GPU
passthrough. The calls with their own refusal (extended attributes with
`EOPNOTSUPP`, `clone3` with `ENOSYS`, namespace flags on `clone` and `unshare`,
`execveat` with `AT_EMPTY_PATH`) stay as rules outside the groups.

Introducing groups changes no behavior: the pull request that does it must
produce a filter identical to the one before, checked by a test that compares
the exported BPF.

### 3. A policy field for rare calls

`process.allowed_syscalls`, next to `process.blocked_syscalls`, takes syscall
and group names:

```yaml
process:
  allowed_syscalls: [pidfd_open, copy_file_range]
  blocked_syscalls: [ptrace]
```

- **Floor.** A fixed set can never be allowed, by name or through a group:
  `mount` and the new mount API, `umount2`, `pivot_root`, `chroot`, `ptrace`,
  `process_vm_readv`, `process_vm_writev`, `bpf`, `perf_event_open`,
  `kexec_load`, `kexec_file_load`, `init_module`, `finit_module`,
  `delete_module`, `reboot`, `setns`, `unshare`, `keyctl`, `add_key`,
  `request_key`, `userfaultfd`, `io_uring_*`, `open_by_handle_at`,
  `name_to_handle_at`, and the `pidfd_send_signal`/`kill` family outside a PID
  namespace. A policy that names one is rejected, with the reason.
- **Precedence.** `blocked_syscalls` wins over the baseline and over
  `allowed_syscalls`; naming one call in both is a validation error.
- **Names.** Every name must be known to AXIS for at least one supported
  architecture; an unknown name fails `axis policy validate` and the launch.
  A name absent on the target architecture (for example `open` on aarch64)
  allows nothing there and `validate` says so.
- **Visibility.** `axis policy validate` prints the calls the policy adds to or
  removes from the baseline. The audit record of each launch carries the
  SHA-256 of the exported filter and the architecture, so two runs with the
  same hash ran under the same filter.

Following the steps in AGENTS.md for a new policy field:

| Backend | Treatment |
| --- | --- |
| Native Linux (Landlock, Bubblewrap, netns helper) | Enforced: the names are added to the filter the backend already builds. |
| MXC Bubblewrap | Enforced: the AXIS launcher applies the same filter. |
| MXC LXC | Same support as `process.syscall_filtering` has there today, which is recorded as weaker; whether a widening field may be weaker is an open question below. |
| vxn | Rejected before launch, like `blocked_syscalls`, until in-guest seccomp exists. |
| macOS (native and MXC Seatbelt), Windows | Rejected before launch. Seatbelt and Windows have no syscall filter to widen. The native backends do not consult the planner, so each needs its own check. |

The planner gets a requirement (`process.syscall_allowlist`) with an entry in
every backend's map, and the isolation contract and `docs/linux-setup.md` list
the field. Each backend gets a test that the denied case is denied: a call
neither in the baseline nor in the field is refused, a floor call in the field
is rejected, and a call in both fields is refused.

### 4. Architectures

Today only x86_64 builds a filter, and Linux aarch64 is not a release target.
When it becomes one, the groups hold names, not numbers, and each architecture
resolves them against its own table: aarch64 has no `open`, `stat`, `fork`,
`pipe`, `poll` or `select`, only their `*at` and newer forms, so a group lists
both and each architecture keeps the members it has. The architecture check
and the x32 refusal stay per architecture. The conformance test runs per
architecture.

### 5. Conformance test

A test runs common tools under the native filter and fails on any syscall that
reaches the default deny, naming it. It builds the real filter except that the
default deny returns `SECCOMP_RET_USER_NOTIF`; the test receives each such
call, records it, and answers `EPERM`, so the tool sees what it would see in a
sandbox. This attributes every refusal exactly, which `strace` cannot: an
`EPERM` in a trace may come from the kernel for an allowed call.

Each tool has a list of refusals it is known to survive, each with the reason
(for example: libuv probes `io_uring_setup` and falls back to its thread pool;
tokio waits for children with `SIGCHLD` when `pidfd_open` is refused). Anything
else fails. The workloads cover `sh`, GNU `timeout`, `python3`, `node`, `git`,
`uv`, `cargo`, `go` and `mise`.

It is a Tier 3 test (it needs seccomp user notification), gated by
`AXIS_TEST_SECCOMP_CONFORMANCE=1`. A tool missing from `PATH` is skipped and
named; `AXIS_TEST_SECCOMP_CONFORMANCE_REQUIRE` lists tools that must run, so CI
can require the ones its runner image has and fail when one disappears.

## Out of scope: signals on the native backend

The native backend has no PID namespace, so it refuses `kill`, `tkill` and
`tgkill`: they could reach any process of the same user. As a result GNU
`timeout` cannot stop its command (it exits with 124 and the command runs until
the sandbox ends), and the Go runtime cannot preempt goroutines by signal.
Landlock ABI 6 (Linux 6.12) can scope signals to the sandbox's own Landlock
domain (`LANDLOCK_SCOPE_SIGNAL`); with it, these calls could be allowed on hosts
that support it. That is a backend change with its own design document.

## Rollout

Each step is a separate pull request:

1. Add the missing siblings found so far, each with its rationale and a test,
   and the conformance test.
2. Introduce the groups, with an identical filter.
3. Add `process.allowed_syscalls`, with planner entries, per-backend refusal,
   the floor, `validate` output and the audit hash.
4. Wire the conformance test into CI (a workflow change, reviewed on its own).

## Open questions

- Whether MXC LXC may accept `allowed_syscalls` as weaker, or must refuse it
  until its syscall profile is proven against the AXIS matrix.
- Whether the floor should also forbid widening a group the backend turned off
  (for example `process_groups` on the native backend), or let a policy accept
  that the native backend then cannot stop a process that leaves its group.
- Whether `pidfd_open` belongs in a group. A pidfd for a host process exposes
  its parent, ids and cgroup through `ioctl(PIDFD_GET_INFO)` even where the
  policy denies `/proc`; on MXC, whose PID namespace hides host processes, that
  concern does not apply.
