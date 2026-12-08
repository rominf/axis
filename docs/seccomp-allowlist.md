# Seccomp Allowlist

Status: proposal. This document is the design review for how AXIS decides which
syscalls a Linux sandbox may make.

## Problem

Every Linux process backend that uses the AXIS filter (native Landlock, native
Bubblewrap, the netns helper and MXC) builds it from one hand-written list in
`crates/axis-sandbox/src/linux/seccomp.rs`: about 150 x86_64 syscall numbers,
everything else refused with `EPERM`, and any other architecture's syscall table
killed. Option flags add a few calls per backend (`setpgid`, `setsid`, `tgkill`
and inotify on MXC; `sched_setaffinity` for GPU passthrough).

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

Evidence, measured with a release build of `main` on Ubuntu 24.04 (kernel
6.17), native Landlock backend, under `strace` and with a prototype of the
conformance test described below (the snap rows under `strace` only, since the
test skips snaps):

| Tool | Refused call | Effect |
| --- | --- | --- |
| `sh` (dash) `wait` | `rt_sigsuspend` | Retries in a loop and uses a whole CPU until the job ends. |
| GNU `timeout` | `timer_create`, `rt_sigsuspend` | Prints `warning: timer_create`, falls back to `alarm`, then spins like `sh`. |
| `uv run` | `getpgid` | Exits with `Failed to get current PID`. |
| Python `os.waitid` | `waitid` | `PermissionError`. |
| Go programs (seen with snap's launcher), `node`, `uv`, `cargo` | `readlinkat` | Go's `os.Readlink` fails, so the launcher cannot find `/proc/self/exe`; the others fall back. |
| snap launcher | `getresuid` | Exits with `getresuid failed`. |

`sendmmsg`, which glibc's resolver needs, is added by
[#125](https://github.com/ROCm/axis/pull/125) and
[#126](https://github.com/ROCm/axis/pull/126), which differ on `recvmmsg`;
this proposal does not take it up.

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
   opt-in field limited to a reviewed table of grantable calls**, tested
   against real tools. Recommended.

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

**Allowing a sibling must not weaken a policy written before.** Blocking is by
name, so a policy that blocks `readlink` relied on `readlinkat` being refused by
default deny. Each sibling allowed later is therefore tied to the call it
duplicates: blocking the first by name blocks the second too. The source keeps
these pairs in a table today (`FD_AND_AT_VARIANTS`); with groups, a blocked name
blocks the members of its group that the pairs name. A test lists every
expected pair independently of the table.

Proposed groups, with today's members and, *in italics*, the siblings rollout
step 1 adds (examples only, not the full membership):

| Group | Examples | Rationale |
| --- | --- | --- |
| `file_io` | `read`, `write`, `openat`, `pread64`, `close_range` | Landlock, Bubblewrap or MXC mounts decide what a path reaches. |
| `file_metadata` | `newfstatat`, `statx`, `readlink`, *`readlinkat`*, `fchmodat` | Same checks as the path calls. |
| `memory` | `mmap`, `mprotect`, `madvise`, `mremap`, `brk` | Own address space only. |
| `process_lifecycle` | `clone` (namespace flags refused), `execve`, `wait4`, *`waitid`*, `exit_group` | Own children only. |
| `process_info` | `getpid`, `getpgrp`, `getsid`, *`getpgid`*, *`getresuid`* | Read-only. `getsid` and `getpgid` take a pid, so where there is no PID namespace they read the process group or session of any process the sandbox can name, as `/proc` would. |
| `capabilities_read` | `capget` | Reads capability sets; with a pid argument, those of another process, as `/proc/<pid>/status` would. |
| `signals_self` | `rt_sigaction`, `rt_sigprocmask`, *`rt_sigsuspend`*, `sigaltstack` | Own process only. |
| `timers` | `nanosleep`, `clock_gettime`, `timerfd_*`, `setitimer`, *`timer_*`* | Signal only the creator. `clock_gettime` reads any nameable process's CPU clock (measured from a native Landlock sandbox whose policy denies `/proc`). |
| `scheduling` | `sched_getscheduler`, *`sched_getparam`*, `sched_getaffinity`, `sched_setscheduler` | The reads take a pid and read any nameable process's policy, priority or mask. `sched_setscheduler` changes them, limited by `RLIMIT_RTPRIO` and the kernel's same-user check. |
| `sockets` | `socket`, `connect`, `sendmsg`, `recvmsg` | Network mode decides reach (domain rules, connect supervision, netns). |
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
  allowed_syscalls: [copy_file_range]   # if the grantable table lists it
  blocked_syscalls: [ptrace]
```

- **Only reviewed calls can be granted.** A table in the source lists every call
  and group a policy may grant, each with the backends and launch conditions it
  may be granted under and the reason. Anything not in the table is rejected
  before launch, in each backend's own code. This is the allowlist shape again,
  on the widening side: a call nobody reviewed, including every call a new
  kernel adds, cannot be granted. In particular:
  - Calls whose refusal keeps a guarantee of the isolation contract are never
    grantable where that guarantee depends on the refusal. On native Landlock
    that includes `inotify_*` (Landlock does not check `inotify_add_watch`, so
    a watch could report activity in a denied path), `setsid` and `setpgid`
    (the native provider ends a sandbox by killing its process group), and
    `kill`, `tkill` and `tgkill` (no PID namespace, so they could reach any
    process of the same user; Landlock signal scoping, under *Out of scope*
    below, would be the way to change that). A backend that already enables
    such a group keeps it, and naming it there grants nothing new; a policy
    cannot add it elsewhere. That includes `setsid`, `setpgid` and the signal
    calls on native Bubblewrap until the question under *Out of scope* is
    settled.
  - Calls that change the kernel's or the host's state, or reach other
    processes' memory, are never grantable: the mount family and `pivot_root`,
    `chroot`, `ptrace`, `process_vm_readv` and `process_vm_writev`, `bpf`,
    `perf_event_open`, `kexec_*`, module loading, `reboot`, `setns`,
    `unshare`, the key management calls, `userfaultfd`, `io_uring_*`,
    `open_by_handle_at` and `name_to_handle_at`.
- **Special rules keep their action.** Names whose refusal has its own rule
  are rejected in `allowed_syscalls`: the extended attribute calls, which
  `blocked_syscalls` already rejects, and `clone3`, whose `ENOSYS` lets thread
  runtimes fall back to `clone`.
- **Precedence.** `blocked_syscalls` wins over the baseline. A call or group
  named in both fields, directly or through a sibling pair or group, is a
  validation error, not a silent outcome. Granting a call the baseline already
  allows grants nothing, and `validate` says so.
- **Names.** Today the names live in the Linux-only seccomp module and an
  unknown name in `blocked_syscalls` fails only at launch. Step 3 moves them to
  one platform-independent table in `axis-core`, holding every name AXIS knows
  with its number on each supported architecture and its grantable entry, so
  the same function checks names for `axis policy validate` and at launch, for
  both fields. An unknown name then fails both. A name absent on the target
  architecture (for example `open` on aarch64) grants nothing there, and
  `validate` says so.
- **Visibility.** `axis policy validate`, which today takes only the policy
  file, gains the backend to plan for (with the network mode and GPU setting
  the policy selects) and prints the calls the policy adds to or removes from
  that backend's baseline. Each launch's audit record gains the SHA-256 of the
  exported filter and the architecture. `axis-sandbox`, which builds the filter
  and already depends on `sha2`, computes the hash, including before it hands
  the filter to `axis-seccomp-launcher` for MXC, so an older launcher changes
  nothing and `axis-core` gains no dependency.

Following the steps in AGENTS.md for a new policy field:

| Backend | Treatment |
| --- | --- |
| Native Linux (Landlock, Bubblewrap, netns helper) | Enforced: the names are added to the filter the backend already builds, subject to the grantable table for that backend. |
| MXC Bubblewrap | Enforced: the AXIS launcher applies the same filter. |
| MXC LXC | Refused until the open question below is settled: its capability map records `Unsupported`. LXC launches also plan against the MXC Bubblewrap map, so the LXC entry is the one that refuses. No production code path launches LXC today, so this refusal is exercised only by tests until one does, and that path must consult the planner. |
| vxn | Rejected before launch, as it rejects `blocked_syscalls`, until in-guest seccomp exists. |
| Native macOS | Rejected before launch by a new check in the macOS backend, added in step 3: Seatbelt has no syscall filter to widen, and native backends do not consult the planner. |
| MXC Windows process container | Rejected by the planner, which its launch path consults (`Unsupported` in its capability map). |
| MXC Linux MicroVM and Hyperlight, MXC Seatbelt, native Windows, and the other MXC Windows backends (isolation session, Windows Sandbox, WSLC, MicroVM, Hyperlight) | `Unsupported` in their capability maps; each launch path, when it is added or enabled, must refuse the field before user code runs. |

The planner gets a requirement (`process.syscall_allowlist`) with an entry in
every map listed in `BACKEND_CAPABILITY_MAP_IDS`.

### 4. Architectures

Every architecture builds the same x86_64 filter today, and on any other
architecture its first check kills the process at its first syscall: that
fails closed, but nothing runs. Linux aarch64 is not a release target. When it
becomes one, the groups hold names, not numbers, and each architecture resolves
them against its own table: aarch64 has no `open`, `stat`, `fork`, `pipe`,
`poll` or `select`, only their `*at` and newer forms, so a group lists both and
each architecture keeps the members it has. Each architecture keeps its own
architecture check. x32 calls (bit 30 set) are refused today only because no
number in the list has that bit; that becomes an explicit rule with a test that
makes an x32 call. The conformance test runs per architecture.

### 5. Conformance test

A test runs common tools under the native filter and fails on any syscall that
reaches the default deny, naming it. It builds the real filter except that the
default deny returns `SECCOMP_RET_USER_NOTIF`; the test receives each such
call, records it, and answers `EPERM`, so the tool sees what it would see in a
sandbox. This attributes every refusal exactly, which `strace` cannot: an
`EPERM` in a trace may come from the kernel for an allowed call. A control
workload first proves that a refusal reaches the test at all.

Each tool has a list of refusals it is known to survive, each with the reason
(for example: libuv probes `io_uring_setup` and falls back to its thread pool;
tokio waits for children with `SIGCHLD` when `pidfd_open` is refused). Anything
else fails. The workloads cover `sh`, GNU `timeout`, `python3`, `node`, `git`,
`uv`, `cargo`, `go` and `mise`.

It is a Tier 3 test (it needs seccomp user notification), gated by
`AXIS_TEST_SECCOMP_CONFORMANCE=1`. A tool missing from `PATH` is skipped and
named, and so is a tool installed as a snap, which cannot run under
`no_new_privs`. Unlike the other `AXIS_REQUIRE_*` variables, which are `=1`,
`AXIS_REQUIRE_SECCOMP_CONFORMANCE_TOOLS` takes a comma-separated list of the
tools that must run, so CI can require the ones its runner image has and fail
when one disappears. The control workload needs GNU `nice` on `PATH`.

## Out of scope: signals and process groups without a PID namespace

Native Landlock has no PID namespace, so every backend's filter refuses `kill`
and `tkill`, and the native one also refuses `tgkill`, `setpgid` and `setsid`.
As a result GNU `timeout` cannot stop its command (it waits for the command to
finish and then exits 124), and the Go runtime cannot preempt goroutines by
signal. Native Bubblewrap does run in a PID namespace (`--unshare-pid`) but gets
the same native filter, so whether these calls are safe there is part of the
same question. Landlock ABI 6 (Linux 6.12) can scope signals to the sandbox's
own Landlock domain (`LANDLOCK_SCOPE_SIGNAL`); with it, the signal calls could
be allowed on hosts that support it. That is a backend change with its own
design document.

## Rollout

Each step is a separate pull request:

1. Add the missing siblings found so far, each tied to the call it duplicates,
   with tests, and the conformance test.
2. Introduce the groups, with an identical filter.
3. Add `process.allowed_syscalls`: the grantable table and the name table in
   `axis-core`; refusal in each backend's own code, including the new check in
   the native macOS backend; planner requirement and map entries; `validate`
   output and the audit hash. Tests, one per code path, each for the denied
   case (a call outside the table is refused, and a never-grantable call is
   rejected) and, where the backend enforces the field, the allowed case (a
   granted call reaches the kernel):
   - runtime tests on native Landlock, native Bubblewrap and the netns helper
     launch;
   - a runtime test through `axis-seccomp-launcher` for MXC Bubblewrap, opted
     in like the existing real MXC process tests with
     `AXIS_REAL_MXC_PROCESS_TESTS=1` and run by
     `e2e/linux/test_mxc_process_runtime.sh`;
   - unit tests of vxn's refusal (as for `blocked_syscalls` today) and of the
     native macOS check, the latter run on the macOS CI job;
   - planner unit tests for every capability map.

   Runtime denied-case checks go next to the existing `blocked_syscalls`
   checks in `e2e/linux/test_sandbox.sh`. Docs: the isolation contract (its
   `blocked_syscalls` paragraph), `docs/linux-setup.md`, and `README.md`,
   `docs/vxn-backend.md` and `docs/vxn-integration.md`, which say what vxn
   rejects; and `.agents/skills/axis-e2e` where it describes the filter.
4. Wire the conformance test into CI (a workflow change, reviewed on its own),
   and add it to the DEVELOPMENT.md list of gated tests CI runs, updating that
   list's count.

## Open questions

- The MXC LXC code path prepares the same AXIS filter and launcher, but its
  `process.syscall_filtering` support is recorded as weaker because
  the LXC profile is host-dependent and not yet proven against the AXIS
  matrix. Whether the names a policy grants actually reach an LXC payload has
  to be shown before LXC can accept the field at all; until then it is refused.
  If it is shown, the maintainers decide whether LXC records the field as
  `Exact` or `WeakerOnly`.
- Whether `pidfd_open` is grantable, and where. A pidfd for a host process
  exposes its parent, ids and cgroup through `ioctl(PIDFD_GET_INFO)` even where
  the policy denies `/proc`; in a PID namespace that hides host processes, that
  concern does not apply.
