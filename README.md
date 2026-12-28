# FireWhal

An application-aware, integrity-checked firewall for Linux, built on eBPF.

FireWhal ties every connection to **the process that opened it**, verifies that the
executable (and its process lineage) matches a cryptographic allowlist, and only
then lets it talk to destinations permitted by the rule set. A terminal UI drives
everything over a local ZeroMQ bus, and blocks can be mirrored to Discord.

The core idea: Linux egress filtering is *path-based* and has no concept of
application identity or integrity — if you allow `/usr/bin/curl`, a **tampered**
binary at the same path gets the same access. FireWhal makes trust a function of
*content*, not location: each allowed application is a `(path, SHA3-256 hash)`
pair, re-checked against the running binary. A patched binary is a different hash,
so it is treated as a new, untrusted application and blocked.

## How it works (in one paragraph)

FireWhal composes several eBPF hooks into a **two-gate, default-deny** model. A
cgroup `sock_addr` hook records every connection attempt; userspace walks the
process lineage, SHA3-256-hashes each binary, and checks the allowlist, caching the
result per process. Every packet then passes a TC (traffic control) classifier,
where it is allowed only if *both* its owning process is trusted *and* an explicit
allow rule matches its (protocol, address, port) tuple. Default is deny at every
layer. Return traffic for an allowed connection is then permitted statefully.

```
  TUI ────────────────┐
                      │  ZeroMQ ROUTER  (ipc:///tmp/firewhal_ipc.sock)
  Discord bot ────────┤            │
                      │            │ routes by message type
  Daemon (supervisor) ┤            │  + owns the TOML config
                      │            ▼
                      │     firewhal-kernel  (root)
                      │        loads + attaches  ▼
                      │   ┌──────────────────────────────────────────┐
                      └──┤ firewhal-kernel-ebpf  (kernel, eBPF)      │
                          │  TC classifiers · cgroup sock_addr        │
                          │  sock_ops · 13 BPF maps                   │
                          └──────────────────────────────────────────┘
```

## Features

- **Two-gate default-deny** — application gate (is the *process* trusted?) and
  network gate (is the *destination* allowed?), both defaulting to deny.
- **SHA3-256 integrity checking** — trust is `(path, hash)`; the running binary is
  re-hashed and compared, so a replaced binary loses its trust.
- **Process-lineage verification** — walks up to 10 ancestors, so a trusted
  interpreter does not automatically trust an arbitrary script it runs.
- **Stateful return path** — allow an egress connection once and its return traffic
  is admitted without re-checking.
- **Per-connection trust states** — connections move `PENDING → TRUSTED` as they
  are verified; stale trust is pruned; established server connections are trusted by
  socket cookie.
- **Permissive detection mode** — observe and explicitly approve new applications
  to build the allowlist (see [Modes & Features](./docs/modes-and-features.md)).
- **Per-interface enforcement** — TC programs attach only to interfaces you select.
- **Discord notifications** — blocks are DM'd to a configured user.
- **Privilege separation** — root only where eBPF attach requires it; the IPC router
  and Discord bot drop to `nobody`; the IPC socket is restricted to a `firewhal-admin`
  group.

## Components

Eight crates in a cargo workspace (five runtime binaries, two shared libraries, one
eBPF object):

| Crate | Role |
|---|---|
| `firewhal-kernel-ebpf` | The eBPF object: TC classifiers, cgroup `sock_addr` hooks, `sock_ops`, all BPF maps. |
| `firewhal-kernel` | Userspace eBPF loader / the "Firewall" component (runs as root). |
| `firewhal-ipc` | ZeroMQ ROUTER — the message broker (drops to `nobody`). |
| `firewhal-daemon` | Supervisor + config authority; starts and monitors everything. |
| `firewhal-tui` | The terminal user interface. |
| `firewhal-discord-bot` | Discord notification sink. |
| `firewhal-core` | Shared userspace types + the IPC message enum + the ZMQ client. |
| `firewhal-kernel-common` | Shared `no_std` structs + packet parsers (kernel & userspace). |

## Requirements

- A Linux distribution with kernel **5.8+** (newer is better; the eBPF features used
  are `cgroup/sock_addr`, `sock_ops`, and TC classifiers).
- Rust (stable + nightly), via `rustup`.
- LLVM from the system package manager, and `bpf-linker` (via Cargo).
- The `firewhal-admin` system group and a `nobody` user (the install scripts create
  the group; re-login afterward).

## Building & installing

The stack is packaged for pacman hosts (ticket #136) — see the
[Developer Guide](./docs/developer-guide.md) for the full workflow:

```sh
just install   # build + versioned pacman install (commit + push first)
just dev       # inner loop: build + in-place update + restart
just gate      # the full e2e test (boots the VM)
```

The package installs binaries to `/usr/bin`, the units to
`/usr/lib/systemd/system`, and **config templates** to `/etc/firewhal`
(pacman config files — your edits survive upgrades). A fresh install is
deliberately fail-closed: no rules, empty allowlist, and a placeholder
interface that maps to the all-deny default the first time the stack is
started — and the unit ships **disabled**, so nothing is enforced until
you configure `/etc/firewhal/` and start it deliberately.

The firewall runs as a systemd service (`firewhal.service`); start it with:

```sh
sudo systemctl enable --now firewhal
```

Run the TUI with:

```sh
firewhal-tui
```

### Development notes

Run the eBPF program under `sudo` from a terminal:

```sh
RUST_LOG=info cargo run --config 'target."cfg(all())".runner="sudo -E"' --
```

Sync a local build to a remote test VM with Mutagen:

```sh
mutagen sync create --name=firewhal-dir-syncing --sync-mode=one-way-replica \
    {directory to send} {user}@{ip or hostname}:{target directory} -i target
```

> **Note on config location:** the daemon reads its three TOML files from
> `/etc/firewhal/` (the single shared location, `firewhal_core::DEFAULT_CONFIG_DIR`).
> A missing/malformed file is no longer silent — the stack boots fail-closed and
> announces the degraded posture (C1, design doc §2.4; check
> `systemctl status firewhal-health`).

## Documentation

- [**Documentation index**](./docs/README.md)
- [Overview](./docs/overview.md) — the problem, the security model, the architecture
- [Components & Relationships](./docs/components.md) — the eight crates, the IPC routing table, startup/shutdown
- [Data Paths](./docs/data-paths.md) — every client/server path (slow & fast), step by step
- [Modes & Features](./docs/modes-and-features.md) — strict & permissive modes, permissive future work
- [VM Enforcement Testing](./docs/vm-enforcement-testing.md) — findings from the end-to-end test in the `fw-test` KVM VM

## License

FireWhal is free and open source software under the **GNU Affero General Public
License, version 3** ([LICENSE](./LICENSE)). In short:

- You may use, study, change, share and sell it.
- If you pass it on, changed or not, you must offer the source code under the
  same license. If others use your changed version over a network, you must offer
  them its source too.
- You must keep the copyright notices and the author credit described in
  [NOTICE](./NOTICE).

The two crates that go into the Linux kernel, `firewhal-kernel-ebpf` and
`firewhal-kernel-common`, are available under the GNU GPL version 2
([LICENSE-GPL-2.0](./LICENSE-GPL-2.0)) or the AGPL version 3, at your choice.

**Commercial license:** if you want to use FireWhal in a product without following
the AGPL, for example in closed source software, contact
[the author](https://github.com/sleep-walkerr) for a separate license.

This summary explains the license, it does not replace it. Versions published
before this change remain available under the licenses they were published with.

Want to contribute? See [CONTRIBUTING.md](./CONTRIBUTING.md).
