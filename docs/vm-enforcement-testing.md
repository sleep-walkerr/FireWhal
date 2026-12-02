# VM Enforcement Testing — Runbook & Findings

E2e testing of FireWhal inside the disposable KVM VM `fw-test`. Everything
runs in the VM; the host is never subjected to enforcement or BPF.

## Running the rig (since 2026-09-18, one command)

```
tests/e2e/run-e2e.sh
```

Builds the release workspace on the host, deploys it to the VM, and runs the
regression gate: stack readiness (all FireWhal BPF programs including both TC
classifiers, all three config pushes) plus the enforcement differentials
(allow / rule-block / app-block / ipv6-block, asserted from kernel verdict
log lines). See
`tests/e2e/README.md` for the probe table and `test-vm/README.md` for rig
setup. A report-only dependency-freshness preflight (`tests/e2e/dep_freshness.py`)
runs before phase 1: it compares the locked core crate set against crates.io
and prints drift — warning-level only, it never fails the gate (ticket #106).
The findings below document what the first manual runs found and what
each probe guards against.

## D1 data-level phase (gate phase 6, since 2026-09-26)

Phase 6 is the first **wire-outcome** phase (ticket #106, design doc
`docs/comprehensive-test-design.md` §2.1). The host runs a listener on
`127.0.0.1:9999` (slirp maps guest `10.0.3.2` to the host loopback); the
guest captures `enp0s3` with `tcpdump`/`tshark` per leg. Three legs in one
run, so a broken allow path and a broken block path are told apart:

1. **baseline** — stack down (the phase tears it down and verifies no
   residual FireWhal BPF). `curl` POST → `10.0.3.2:9999` must deliver the
   payload to the listener, and probe frames must appear on the wire. If
   this leg fails, the network path itself is broken — not the firewall.
2. **allow** — full redeploy (the generated config includes an allow rule
   for `:9999`). Payload arrives, frames present, verdict
   `Rule N ALLOWED connection to 10.0.3.2:9999`.
3. **block** — `curl` → `10.0.3.2:8080` (no rule matches). Connect fails and
   **no** probe frames appear on the wire — cut at the boundary, not lost
   downstream — with verdict `No rule matched; default OUTGOING = Block.
   Blocking connection to 10.0.3.2:8080` (post-#159: the rig config's
   fail-closed default is what does the cutting).

## DV default-verdict legs (gate phase 7, since 2026-10-03)

Phase 7 is the first phase that exercises the per-direction **default
verdicts** (ticket #159, the `ufw default` analogue) as the policy itself:
every leg runs with **zero** explicit rules, so whatever crosses or is cut
is the configured default, not a rule. The leg matrix (`vm_dv.sh` writes
each leg's config; the stack restarts per leg under the full readiness
gate):

| Leg | Defaults (in/out) | Assertion |
|---|---|---|
| egress-allow | Block / Allow | guest `curl` POST → `10.0.3.2:9999`: frames on the wire + the host listener receives the payload (byte-level) + `No rule matched; default OUTGOING = Allow. Allowing connection to 10.0.3.2:9999` |
| egress-block | Block / Block | guest `curl` → `10.0.3.2:8080`: 0 frames (cut at the boundary — the egress tap is downstream) + `No rule matched; default OUTGOING = Block. Blocking connection to 10.0.3.2:8080` |
| incoming-allow | Allow / Allow | host `ssh -p 2223` up 3/3; capture: the guest replies (ACK frames for `:22`); `No ingress rule matched; default INCOMING = Allow. Allowing connection from 10.0.3.2:<port>` |
| incoming-block | Block / Allow | host `ssh -p 2223` down 3/3; capture: no guest reply (0 ACK frames for `:22`; blocked SYNs visible at the tap — S1 finding); **M1:** mgmt 2222 up 3/3; `No ingress rule matched; default INCOMING = Block. Blocking connection from 10.0.3.2:<port>` |

Design notes: the outgoing default is `Allow` on the incoming legs because
the sshd's replies are egress and must cross for the handshake to complete
(incoming-allow) or never happen (incoming-block), so INCOMING is the only
variable. The phase needs no self-expiry sleeper (unlike S1): the worst leg
only blocks the OOB 2223 path and the unenforced mgmt 2222 stays up, so the
gate always keeps control; it ends with a full redeploy of the standard
rig config, which S1 and C1 depend on.

## S1 SSH-block phase (gate phase 8, since 2026-09-27)

Phase 7 is the **deliberate SSH block** (ticket #106, design doc
`docs/comprehensive-test-design.md` §2.2) — a feature test, not a bug hunt:
the firewall must be able to cut SSH when told to, and it must touch exactly
what the rules say. It asserts the **M1 mgmt collateral guard** (§2.3) live,
in the same window.

**Inversion for this rig** (documented in §2.2): FireWhal enforces only on
`enforced_interfaces` (`enp0s3` here), so a rule targeting the mgmt NIC
(`enp0s2`) would be a no-op — there are no hooks on that interface. The block
therefore targets the *enforced* path — incoming `tcp/22` on `enp0s3`, i.e.
the `2223` hostfwd — and the unenforced mgmt path (`2222`) must stay up for
the whole window.

1. **Baseline** — both `2223` (OOB, via the enforced path) and `2222` (mgmt)
   up.
2. **Block** — the guest backs up `firewall_rules.toml`, arms a VM-local
   self-expiry sleeper (a detached `setsid` guest process, `fw-e2e-s1-unlock`;
   window 120 s default, `FW_S1_WINDOW` overridable; state in
   `/var/lib/fw-e2e/`) that restores the config and restarts the stack —
   **the VM owns its own unlock**, independent of SSH state — then drops the
   incoming `:22` rule and restarts the stack.
3. **Window** — from the host: `ssh -p 2223` must fail 100 % (the rule cut
   SSH, as configured); the mgmt ping must stay 100 % healthy (M1 — no
   collateral lockout). Wire-verified in-guest: the block log carries the
   verdict `No ingress rule matched; default INCOMING = Block. Blocking
   connection from 10.0.3.2:<port>` (post-#159: dropping the `:22` rule
   leaves no match, so the fail-closed default does the cutting), and the
   capture shows **no guest reply** (no frame with
   the ACK flag for `:22`) — see the capture-semantics finding below.
4. **Self-expiry & recovery** — the sleeper fires, the config is restored
   byte-for-byte, the stack restarts, and `2223` comes back with no outside
   intervention; a second capture proves `:22` traffic crosses the boundary
   again.
5. **Record & reconnect** — a guest timeline
   (`/var/lib/fw-e2e/fw-s1-timeline`) records
   rule-up → block → rule-down (self-expiry) → restored; the gate reconnects
   and asserts the record, the config restore, and readiness.

**Safety** (design §2.2): the only path to losing SSH is the *passing* path,
and the self-expiry restores it. If the block regresses (no cut), `2223`
stays up and the "must be down" checks fail; if the self-expiry fails,
`2222` is never at risk — the test can never lock us out of itself.

### S1 findings (first runs, 2026-09-27)

- **Direction-dependent capture semantics:** on this rig the *ingress*
  AF_PACKET tap sits **upstream** of the TC ingress drop — blocked SYNs are
  visible in the guest `tcpdump` (flags `S` only, no reply), while the
  *egress* tap is downstream (D1's block leg: 0 frames). The design doc's
  "frame not in the capture = never crossed the boundary" oracle holds for
  egress; for ingress the oracle is "the guest never replies" (no frame with
  the ACK flag for the probe flow).
- **Guest real-time delays run late:** the guest runs NTP
  (systemd-timesyncd active; the RTC is ~37 s behind at boot), and the
  resulting real-time slewing makes real-time delays fire +6 s..+43 s over
  (measured on the original `OnActiveSec` timer implementation: a 10 s
  control timer took 16 s; the 30 s dry runs took 51 s/73 s; the 120 s gate
  window fired 17 s late). The same slewing affects the current sleeper's
  `sleep` (it is CLOCK_REALTIME too). The block lifts *later* than the window
  — the safe direction — and the gate's recovery deadline absorbs the
  observed lag (`window + 120 s`).
- **Kernel quirk (guest kernel 6.8, Ubuntu):** root `open(O_CREAT)` on a
  **non-root-owned** file inside a **sticky** dir (`/tmp`) returns EACCES,
  while root-owned files in the same dir are fine (reproducible, isolated by
  an owner/dir/user matrix: owner appends and non-sticky dirs are OK). The
  timeline file is created `root:ubuntu 662` so both the ubuntu-side appends
  (block script, gate window line) and the root-side appends (the
  self-expiry) work. (The timeline moved from /tmp to /var/lib/fw-e2e —
  a non-sticky dir, where the quirk does not apply — but the ownership is
  kept for the cross-user appends.)
- **Self-expiry mechanism: not systemd.** The first implementation used a
  VM-local systemd one-shot + timer. Two traps, both on this guest
  (systemd 255.4-1ubuntu8.17):
  - a daemonized daemon started from a `Type=oneshot` unit stays in the
    unit's cgroup and is SIGTERMed when the unit completes (default
    `KillMode=control-group`; observed on the first dry run: daemon log
    mtime == unit finish, "stack not ready" afterwards);
  - the fix `KillMode=main` is **rejected by this systemd** ("Failed to
    parse kill mode specification, ignoring: main" — reproduced with
    `systemd-analyze verify` on the intact unit, file byte-clean), so the
    default kill mode applied silently and the first full gate run killed
    the just-restored stack at unit finish: the "recovered" 2223 was
    fail-open (no enforcement), the recovery capture was unfiltered, and
    the verify's `stack_ready` correctly reported the dead stack for its
    full 120 s.
  The implementation is therefore a detached `setsid` sleeper (sleep out the
  window, then run the unlock as root) — no kill-mode semantics, no
  periodic-timer re-fire risk; ssh-spawned process survival is proven in
  this rig (the deploy daemon and per-leg captures outlive their ssh
  sessions; a logged-out session scope kept a recovery capture alive for
  105 s). The self-expiry does not survive a guest reboot (the block
  persists on the throwaway overlay, fail-closed by design).
- **Guest /tmp is not durable:** every /tmp artifact of the failed run
  (timeline, snapshots, pcaps, backup, daemon logs) was gone after the
  forensic reboot, while /etc state survived; /tmp is disk-backed (not a
  tmpfs) and the tmpfiles rules are stock 30 d, so the exact agent is
  unidentified (boot-bound, 02:31-epoch). S1 state therefore lives in
  `/var/lib/fw-e2e/` (the daemon's own logs stay in /tmp — the binary
  hardcodes the path; the block-window snapshot protects what verify needs).
- **Guest journal is lossy on this image:** all journal files cap at exactly
  8 MiB and the post-rotation segment does not survive to the archive (the
  failed run's journal stops 40 s before the guest died). For forensics,
  the guest timeline + the host tee-log of the gate are the authoritative
  record, not `journalctl`.
- **Verdict-line grep hardened:** the first full gate run failed the
  block-verdict check even though the printed haystack (byte-verified clean
  ASCII) contained the matching line; the mechanism was not fully
  determined, so the check now greps the snapshot file directly (no
  `$(cat)`-into-variable, no pipe), which removes the mechanism class.

## C1 config-path phase (gate phase 9, since 2026-09-27)

Phase 9 is the **config-path regression** (ticket #106, design doc
`docs/comprehensive-test-design.md` §2.4): deploy with a toml missing or
malformed must leave the stack **up in the fail-closed default** (a dead
firewall detaches every eBPF hook — fail-open) and **announced on every
channel**. Three wire-verified legs + the `firewhal-health` validator:

| Leg | Posture asserted on the wire |
|---|---|
| rules | `firewall_rules.toml` moved aside → empty rule set (default-deny): probe `:9999` (allowed under normal config) cut — 0 frames |
| interfaces | `interface_state.toml` moved aside → hooks on **all non-loopback** interfaces: enforcement still active (`:8080` cut, `:9999` delivered) and **M1 under the default** — mgmt 2222 reachable 3/3 from the host |
| apps | `app_identity.toml` moved aside → daemon bootstraps an empty allowlist: egress denied at the app gate (`:9999` cut — the rule allows it, the allowlist does not) |

Each leg: move → validator rc=1 → detached `start` + `wait-start` → probe →
(leg 2: mgmt 2222 ×3) → `restore` (stack restarts healthy) → validator rc=0
→ `verify` (alarm log has `CONFIG ALERT` + `CONFIG RECOVERED` for the file,
all three pushes back at `(configured)`).

**New daemon log lines** (readiness greps the `C1: … sent` prefixes; the
alarm log at `/var/log/firewhal/config-alert.log` is the e2e ground truth
for the wall/TUI channels on the headless rig):

```
[Supervisor] C1: rules sent (configured | fail-closed empty default).
[Supervisor] C1: app ids sent (configured | fail-closed empty default).
[Supervisor] C1: interface state sent (configured | fail-closed all-non-loopback default).
[<ts>Z] CONFIG ALERT <file>: <posture in plain language + the fix>
[<ts>Z] CONFIG RECOVERED <file>: <…in effect again>
```

### C1 findings (first dry runs, 2026-09-27)

- **TCX mode on kernel 6.8 (aya ≥ 0.14, kernel ≥ 6.6):** enforcement
  attaches via the TCX interface (`bpf` link), **not** legacy TC filters —
  `tc qdisc show` / `tc filter show` show nothing on an enforced interface.
  The authoritative view is `bpftool link show type tcx` (2 links per
  enforced interface: tcx_ingress + tcx_egress). The readiness check counts
  `sched_cls` in `bpftool prog show` — that counts *loaded programs*, not
  attachments, so a degraded start (which still loads + attaches) passes the
  same readiness check as a healthy one. The C1 readiness variant relies on
  exactly that.
- **The kernel registers its IPC client twice** (the router logs
  `Registered client 'Firewall'` twice per stack), so the daemon receives
  the `Firewall: Ready` status twice and evaluates the config twice.
  Pre-existing (the old code re-pushed on every Ready too — invisible
  because the readiness grep was `-q`). The C1 machinery is transition-based
  (alarms only on state changes), so the duplicate evaluation is idempotent
  and spam-free.
- **Pre-existing connections are re-evaluated at attach:** when enforcement
  starts on an interface carrying an active connection, the session's return
  packets fall under the new BPF instance (which has no listener-port /
  cookie registration for the pre-existing socket yet) and are dropped — the
  in-flight ssh session hangs while **fresh** connections matching the rules
  work. Observed live on the interfaces leg (mgmt 2222 cut mid-session at
  the attach moment; every subsequent fresh connection up). The gate
  therefore dispatches `start` detached (`setsid`) and polls `c1-status`
  from the HOST with fresh short probes (raw ssh with
  `ServerAliveInterval`/`ConnectTimeout`): a probe that spans the attach
  moment is severed and self-terminates in ~20 s; the loop converges once
  the window has passed.
- **The `wait-start` race (gate-side, fixed in the first official run):**
  the first official run stalled ~6 min on the interfaces leg: the
  gate's single long-lived `wait-start` ssh session connected just before
  the attach and was severed by it (the guest-side poll kept running, the
  host-side client hung on the dead channel — the guest session does not
  RST, and the FIN is itself dropped by the new enforcement). Un-stuck by
  killing the host ssh client; the run otherwise passed 49/49 checks. The
  fix is the host-side fresh-probe poll above (the guest `wait-start`
  remains for manual use).
- **Empty allowlist is a degraded posture:** the daemon bootstraps the empty
  `app_identity.toml` on a missing file; the duplicate-Ready's second
  evaluation then saw the self-created file as "present and valid" and fired
  a spurious `CONFIG RECOVERED` with the state file lying green during the
  degraded window. Fix: an empty allowlist is degraded by definition (all
  egress denied at the app gate) — the same classification the
  `firewhal-health` validator uses, so daemon and validator can never
  disagree.

### C1 gate fix (640-mode ghost, 2026-11-30)

A full gate run went red on all three C1 legs (`firewhal-health rc=1 after
restore`) while every per-leg verify passed — the validator and the daemon
disagreed about the *same* file. Root cause (proven by an A/B run: the
validator as `ubuntu` vs `root`):

- **The validator must read config the way the daemon does.** `health_rc`
  ran `firewhal-health` as the unprivileged ssh user, but the production
  validator is a **root oneshot unit** (design §2.4). With
  `app_identity.toml` at mode 640 (root-only), the unprivileged validator
  read "permission denied" → `Malformed (unreadable)` → degraded → rc=1 on
  every leg, while the root daemon read the same file as a healthy allowlist
  and honestly logged `(configured)`. Fix: guest `sudo` in `health_rc` (both
  call sites share it).
- **`tee` onto an existing file preserves its mode/owner — the deploy owns
  the full on-disk state.** The 640 was a *ghost*: an Oct-3 run's apps leg
  left the file missing, the daemon bootstrapped it at mode 640, and that
  mode persisted into the VM image; every subsequent `sudo tee` wrote healthy
  content but inherited the stale mode — invisible to root-run components,
  fatal to the unprivileged validator. Fix: `rm -f` before the `tee`s
  (deploy: all three tomls; DV legs: the rules toml).

## L1 lineage self-check phase (gate phase 10, since 2026-11-30, ticket #160)

The #160 regression guard: the app gate used to walk the connecting process's
lineage root-first and let the FIRST allowlisted ancestor decide — allowlisting
bash/sshd trusted everything they spawned, and a `(deleted)`/memfd exe skipped
its own level and reached the trusted ancestor. The fix inverts the check: only
the connecting process's OWN `(exe, hash)` is consulted; ancestors grant
nothing; an unresolvable own exe is a hard deny.

The leg isolates the app gate as the ONLY variable: the rules config is
untouched (still allows `:9999`), only `app_identity.toml` changes — the L1
config allowlists **bash + sshd, not curl**. Under the old first-ancestor-wins
semantics a curl spawned under bash (`bash -c 'curl …'`) or sshd (direct, the
ssh session) would have crossed; under the self-check both probes must be cut
(0 frames on the wire). sshd IS allowlisted, so the host's ssh 2223 staying up
3/3 during the window is the positive control (the gate is selective, not a
blanket deny); M1 keeps mgmt 2222 up 3/3. The leg ends with a standard
redeploy.

- **The wire oracle is guest-outbound frames only.** `frames()` counts
  `tcp.dstport==9999 and ip.src==10.0.3.15` — an allowed guest dial to
  `10.0.3.2:9999` is looped by the rig's slirp hostfwd back at the guest
  (a gateway→guest SYN that the incoming default-Block drops, so the host
  retransmits the half-open connection into every later capture). Counting
  frames either direction let a leftover baseline dial fake "frames present"
  inside the block window (hit on the first manual run, 2026-11-30).
- **`printf | grep -q` under `set -o pipefail` is a false-negative trap.**
  With a >64 KiB haystack, `grep -q` exits on the first match before
  `printf` has filled the pipe; `printf` dies of SIGPIPE (141) and pipefail
  flips a true match into a miss. The #160 log line was present in the log
  yet `check_verdict` WARNed. Fix: grep from a process substitution
  (`vm_lin.sh` and the same latent pattern in `vm_dv.sh`'s `check`/
  `check_verdict`).

## L2 trust-cache invalidation phase (gate phase 11, since 2026-12-02, ticket #163)

The #163 regression guard: trust was cached per tgid and never invalidated on
exec, exit, or PID reuse — the eBPF fast path (`TRUSTED_PIDS`) and the
userspace cache both let a cached-allow tgid flow without re-verification, so
a trusted process that `execve()`d an untrusted binary kept flowing. The fix:
a `sched_process_exec` BTF tracepoint revokes the in-kernel verdict
synchronously (and emits a `ProcessExec` event handled BEFORE the event
loop's cache short-circuit, so it isn't swallowed by the stale entry it
clears), plus a userspace reaper (2 s cadence) drops entries whose process
exited or whose `/proc/<tgid>/stat` start_time (field 22) no longer matches
— the PID-reuse detection, and what stops `TRUSTED_PIDS` growing without
bound.

The leg isolates the app gate again (rules untouched, still allows `:9999`);
the L2 app config allowlists **bash + sshd + python3, not curl**. Three
probes, all in-guest:

- **PRIME** — the allowlisted python3 wrapper dials `:9999`: frames must
  cross (≥1, the positive control that the wrapper got a cached Allow).
- **EXEC** — the same kind of wrapper dials (captured, ≥1), then — same
  tgid, new exe — execs into curl and dials in a SEPARATE capture: **0
  frames** is the assertion (the tracepoint revoked the verdict before
  curl's connect). The capture split makes it race-free: the post-exec
  window starts after the pre-exec dial settled and contains only post-exec
  traffic.
- **REAPER** — the wrapper dials, is killed, and its tgid must leave the
  kernel `TRUSTED_PIDS` map (`bpftool map dump` before/after diff — the
  authoritative check; the reaper log line corroborates).

The wire + map-diff checks are PASS-level; the mechanism log lines
(`PROC_EXEC`, the post-exec re-verification, `Reaped trust for TGID`) are
warn-level per the DV/L1 convention. PID reuse itself is NOT asserted by the
gate (a forced reuse is a race by nature — reaper interval vs reuse timing);
the reaper's start_time decision is covered by the `reaper_tests` unit tests
instead, plus manual validation with a lowered `kernel.pid_max`.

## Findings (first manual run, 2026-09-18)

## Rig layout

- Raw qemu (no libvirt), manager script `fw-vm {reset|boot|stop|ssh}`.
- Disk chain: `noble.img` (pristine) -> `golden.qcow2` (provisioned state) ->
  `run.qcow2` (throwaway overlay; `fw-vm reset` recreates it).
- Networking: `enp0s2` = slirp mgmt NIC (`10.0.2.0/24`, SSH hostfwd
  `127.0.0.1:2222`); `enp0s3` = isolated slirp test NIC in its own subnet
  (`10.0.3.0/24`; gateway `10.0.3.2`) — the interface under test. The own
  subnet is deliberate: sharing `10.0.2.0/24` makes both slirp instances
  present the same gateway `10.0.2.2`, and the guest's FIB then routes
  replies to `10.0.2.2` via whichever interface won the boot-order tie —
  the other slirp RSTs them (a per-boot coin flip that silently kills one
  path).
- Probes still pin egress to the test NIC with `SO_BINDTODEVICE`
  (`--interface enp0s3`), so the enforced path is exercised regardless of
  routing.
- Deploy: `cargo build --release` on the host, tarball into
  `/opt/firewhal/{bin,config}` in the guest.

## Test procedure used

1. **IPC smoke** — `firewhal-core/examples/ipc_smoke.rs`: connect as DEALER to
   `ipc:///tmp/firewhal_ipc.sock`, register as TUI (`Status{Ready}`), send
   `Ping{source:"TUI"}`, expect `Pong{source:"IPC"}` (plus relayed Pongs from
   Firewall and Daemon). Pass.
2. **Enforcement** — baseline (no rules) vs enforced, via enp0s3:
   - baseline: TCP 443/80/53 all connect
   - restart daemon with rules in place
   - data-transfer probes (connect alone is not a sufficient probe — see below)

## Findings

### 1. Daemon config path mismatch (deploy bug)

The daemon loads all three tomls from `/opt/firewhal/bin/`
(`firewall_rules.toml`, `app_identity.toml`, `interface_state.toml`) — **not**
from `/opt/firewhal/config/` where the deploy layout puts them. With the file
in the wrong place the daemon starts cleanly with zero rules and no error.

### 2. Router registration race (fixed)

The router dropped messages for not-yet-registered components. Component
registration order is a race (the router is a child of the Daemon, so the
Daemon's own slow-joiner connect can lose it to the Firewall). A dropped
`Firewall -> Ready` left the Daemon's one-shot rule-load gate waiting forever.
Fixed in `firewhal-ipc`: bounded pending buffer (100/component), flushed on
registration, reset on rebind.

### 3. Swallowed TC attach errors (fixed)

`firewhal-kernel` discarded `load()` results and reused the "ingress" warn
text in the egress branch. Now prints the real errors.

### 4. FAIL-OPEN: TC classifiers failed to load on kernel 6.8 (**fixed**, PR #97)

Architecture (by design): the cgroup `sock_addr` programs are deliberately
pass-through (`Ok(1) // blocking delegated to tc egress program`). They log
every `CONN_ATTEMPT` and userspace records allowlist verdicts
(`Inserted trust ...: Deny` appears even for allowlisted flows — the default
is Deny in the trust map; per-connection allows come from rule matching).
Actual packet drops happen in the **TC classifiers** (default `TC_ACT_SHOT`
on no match).

On this VM (Ubuntu 24.04, kernel `6.8.0-139-generic`) both TC classifiers
failed `BPF_PROG_LOAD`:

- aya verifier log: a single line `0: R1=ctx() R10=fp0` (buffer is 10KB+, so
  the kernel genuinely logged only that)
- no BPF lines in dmesg/journal at all
- `bpftool prog load` cannot load the object at all: aya's legacy map format
  (`maps` section) is rejected by libbpf v1.0+
- the cgroup programs from the **same object** load fine, so BPF itself works
  in this environment

Observed behavior at the time: allowlisted ports (80, 443 TCP) pass;
**non-allowlisted ports also pass** (8080 TCP returned an HTTP response
through enp0s3). The firewall monitored and logged but dropped nothing — a
silent fail-open.

**Resolution (2026-09-18):** the eBPF object was fixed (PR #97) and the
release build verified in this VM: both `sched_cls` classifiers now load on
6.8.0-139 and actually drop. The e2e rig's readiness phase asserts both TC
programs are present on every run, so a regression to this state fails the
gate before any probe runs.

### 5. Connect-only probes are insufficient

`SO_BINDTODEVICE` + TCP connect succeeds even for a connection that will be
cut at send time (the cgroup layer lets connects through; blocking happens on
data). Probes must transfer data (e.g. an HTTP GET) to measure enforcement.
(The port-53 "block" in raw testing was the DNS server not answering an HTTP
probe, not a firewall drop.)

### 6. IPv6 was completely unguarded (fail-open, fixed — ticket #70)

The whole stack was IPv4-only by construction: the cgroup hooks only cover
`connect4`/`sendmsg4`/`bind4` (no v6 variants), and the TC parser returned an
error for ether type `0x86dd` which the classifier wrappers converted to
`TC_ACT_OK` (allow). Net effect: an app on an enforced interface could
communicate over IPv6 bypassing both the app gate and the rule gate.

Fix: `parse_packet_tuple` now distinguishes the failure modes
(`PacketParseError::Ipv6` vs `Other`), and both TC classifiers drop IPv6
packets with `TC_ACT_SHOT` (`IPv6 packet blocked (policy: all IPv6 is
blocked)`), while still passing through truly unhandled ether types (ARP,
VLAN, ...) as before. The e2e rig asserts this with the ipv6-block probe
(`ping6` to the connected `fec0::/64` subnet — deterministic guest v6 egress,
no raw sockets needed).

## Open work

- [x] TC classifier load failure — fixed (PR #97), regression-guarded by the
      e2e rig's readiness phase.
- [x] Wire the procedure into a permanent, repo-integrated test rig —
      `tests/e2e/` + `test-vm/` (one command: `tests/e2e/run-e2e.sh`).
- [x] Design the comprehensive test mechanism (ticket #106; design doc
      `docs/comprehensive-test-design.md`); D1 data-level phase landed as
      gate phase 6 on 2026-09-26.
- [x] S1 SSH-block + M1 mgmt collateral guard (gate phase 8, 2026-09-27;
      see the S1 section above for the inverted mechanism + first-run
      findings).
- [x] DV default-verdict legs (gate phase 7, 2026-10-03; ticket #159 —
      the per-direction defaults exercised with zero rules; see the DV
      section above).
- [ ] Remaining #106 sequence: C1 config-path fail-loud, R resilience
      (ticket #114), CI on a KVM runner. Host-side TAP/netns wire visibility:
      ticket #115.
