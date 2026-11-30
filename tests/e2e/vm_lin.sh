#!/usr/bin/env bash
# FireWhal e2e L1 — lineage self-check (ticket #160).
#
# #160: the app gate used to walk the process lineage root-first and let the
# FIRST allowlisted ancestor decide — allowlisting bash/sshd/systemd trusted
# everything they spawned, and a (deleted)/memfd exe skipped its own level
# and reached the trusted ancestor. Fix: only the connecting process's OWN
# (exe, hash) is consulted; ancestors no longer grant; an unresolvable own
# exe is a hard deny.
#
# This leg isolates the app gate as the ONLY variable: the rules config is
# untouched (it still ALLOWS :9999), only app_identity.toml changes — the
# L1 config allowlists bash + sshd but NOT curl. Under the old
# first-ancestor-wins semantics a curl spawned under bash/sshd would cross
# (an allowlisted ancestor); under the self-check both probes must be cut at
# the app gate (0 frames on the wire).
#
# Subcommands (S1/DV-style; the gate drives the host-side ssh 2223/2222
# probes during the arm window):
#   baseline    standard config (deploy phase): curl -> :9999 crosses
#               (frames on the wire) — the app gate is up, the allow path works
#   arm         write the L1 app config (bash + sshd, no curl), restart the
#               stack under the full readiness gate, start the wire capture
#   probe       in-guest, during the capture:
#                 A: bash -c 'curl -> :9999'   (ancestor bash allowlisted)
#                 B: direct  curl -> :9999     (ancestor sshd allowlisted)
#   stop-capture
#   verify      0 frames for :9999 (both probes cut — the #160 assertion) +
#               the #160 log line (warn-level: the aya-log ring is lossy,
#               the wire is authoritative, same as DV)
#   restore     redeploy the standard rig config, curl -> :9999 crosses again
#
# The gate additionally asserts during the arm window: ssh 2223 up 3/3 —
# sshd IS allowlisted in the L1 config, so this is the positive control
# (the gate is selective, not a blanket deny) — and M1: mgmt 2222 up 3/3.
set -uo pipefail

CMD="${1:?usage: vm_lin.sh baseline | arm | probe | stop-capture | verify | restore}"

LOG_OUT=/tmp/firewhal-daemon.out
LOG_ERR=/tmp/firewhal-daemon.err
IFACE=enp0s3
PEER=10.0.3.2
CAP=/tmp/lin-cap.pcap
PASS=0
FAIL=0

say() { printf '[lin] %s\n' "$*"; }
# Like check, but a miss is a warning, not a failure (DV convention): the
# verdict lines travel through the lossy aya-log ring; the wire oracle is
# authoritative for "did the decision take effect at the wire".
check_verdict() { # $1=name  $2=haystack  $3=ERE pattern
    # grep from a process substitution, NOT a printf|grep pipe: with the
    # script's `set -o pipefail`, a >64 KiB haystack makes grep -q exit
    # before printf has finished writing; printf gets SIGPIPE (141) and
    # pipefail flips a true match into a miss (observed 2026-11-30: the #160
    # line present in the log, the check still WARNed — it was this, not the
    # ringbuf, at least for the L1 leg).
    if grep -qE -- "$3" < <(printf '%s\n' "$2"); then
        say "PASS: $1"
        PASS=$((PASS + 1))
    else
        say "WARN: $1 — line not relayed (aya-log ringbuf is lossy; the wire oracle above is authoritative)"
        printf '%s\n' "$2" | grep -E 'Verify|not in allowlist' | head -n 5 | sed 's/^/        | /'
    fi
}

teardown() {
    # Match by process name (comm), not command line (DV/S1 convention).
    for name in firewhal-daemon firewhal-ipc firewhal-kernel firewhal-discor; do
        sudo pkill -9 "$name" 2>/dev/null || true
    done
    sleep 2
    if sudo pgrep 'firewhal-(daemon|ipc|kernel|discor)' >/dev/null 2>&1; then
        say "FATAL: firewhal processes survived the teardown"
        return 1
    fi
    sudo rm -f "$LOG_OUT" "$LOG_ERR"
}

# Same readiness criteria as vm_deploy.sh / vm_c1.sh / vm_dv.sh (3 procs, all
# FireWhal BPF programs incl. both TC classifiers, all three config pushes +
# the TC attach ack — #181).
wait_ready() {
    local i procs bpf tc cg so
    for i in $(seq 1 24); do
        sleep 5
        procs=$(sudo pgrep -cf 'firewhal-(daemon|ipc|kernel)' || true)
        bpf="$(sudo bpftool prog show 2>/dev/null || true)"
        tc=$(printf '%s\n' "$bpf" | grep -c 'sched_cls.*firewhal' || true)
        cg=$(printf '%s\n' "$bpf" | grep -c 'cgroup_sock_addr.*firewhal' || true)
        so=$(printf '%s\n' "$bpf" | grep -c 'sock_ops.*firewhal' || true)
        if [ "${procs:-0}" -ge 3 ] && [ "${tc:-0}" -ge 2 ] && [ "${cg:-0}" -ge 1 ] && [ "${so:-0}" -ge 1 ] \
            && sudo grep -q 'C1: rules sent' "$LOG_OUT" \
            && sudo grep -q 'C1: app ids sent' "$LOG_OUT" \
            && sudo awk '/C1: interface state sent/{s=NR} /C1: interface state applied \(attached:/{if(NR>s) f=1} END{exit !f}' "$LOG_OUT"; then
            say "stack ready after $((i * 5))s: $procs procs, ${tc} sched_cls, ${cg} cgroup_sock_addr, ${so} sock_ops"
            return 0
        fi
    done
    say "FATAL: stack not ready within 120s"
    sudo tail -n 40 "$LOG_OUT" 2>/dev/null || true
    sudo tail -n 40 "$LOG_ERR" 2>/dev/null || true
    return 1
}

# The L1 app allowlist: bash + sshd, NO curl. Hashes computed in-guest (the
# deploy convention — nothing goes stale).
write_lin_config() {
    local bash_hash sshd_hash
    bash_hash=$(sudo python3 -c 'import hashlib;print(hashlib.sha3_256(open("/usr/bin/bash","rb").read()).hexdigest())')
    sshd_hash=$(sudo python3 -c 'import hashlib;print(hashlib.sha3_256(open("/usr/sbin/sshd","rb").read()).hexdigest())')
    # rm first: `tee` on an existing file preserves the stale mode/owner
    # (640-ghost incident, 2026-11-30 — see vm_deploy.sh).
    sudo rm -f /etc/firewhal/app_identity.toml
    sudo tee /etc/firewhal/app_identity.toml >/dev/null <<EOF
# e2e L1 leg: bash + sshd allowlisted, curl NOT — the app gate is the only
# variable (the rules config still allows :9999).
[apps.bash]
path = "/usr/bin/bash"
hash = "$bash_hash"

[apps.sshd]
path = "/usr/sbin/sshd"
hash = "$sshd_hash"
EOF
    say "wrote /etc/firewhal/app_identity.toml (L1: bash + sshd, no curl)"
}

start_capture() {
    # stdout MUST be redirected (S1's .out pattern): a backgrounded tcpdump
    # that inherits the ssh session's stdout holds the pipe open and hangs
    # the caller. The pid is saved to a file: stop-capture runs in a
    # SEPARATE ssh call, where $TCPPID is not inherited (DV convention).
    sudo rm -f "$CAP" "${CAP}.err" "${CAP}.out" "${CAP}.pid"
    sudo tcpdump -i "$IFACE" -w "$CAP" >"$CAP.out" 2>"$CAP.err" &
    local pid=$!
    echo "$pid" > "$CAP.pid"
    local i
    for i in $(seq 1 25); do
        if grep -q "listening on" "$CAP.err" 2>/dev/null; then return 0; fi
        sleep 0.2
    done
    say "FATAL: tcpdump did not reach 'listening on' within 5s (see ${CAP}.err)"
    sed 's/^/       | /' "$CAP.err" 2>/dev/null || true
    return 1
}

stop_capture() {
    local pid="" i
    if [ -f "$CAP.pid" ]; then
        pid=$(cat "$CAP.pid" 2>/dev/null || true)
    fi
    sleep 1
    if [ -n "$pid" ]; then
        sudo kill "$pid" 2>/dev/null || true
        for i in $(seq 1 10); do
            sudo kill -0 "$pid" 2>/dev/null || break
            sleep 0.5
        done
    fi
    rm -f "$CAP.pid"
    if [ ! -s "$CAP" ]; then
        say "FATAL: capture file missing/empty (tcpdump did not run)"
        sed 's/^/       | /' "${CAP}.err" 2>/dev/null || true
        return 1
    fi
}

frames() { # $1=dst port -> the GUEST's OWN TCP frame count to that port
           # (outbound only: the rig's 9999 hostfwd loops an ALLOWED guest
           # dial back to the guest as 10.0.3.2 -> guest SYNs, and the
           # half-open leftover retransmits into every later capture — count
           # only the guest's own sends, which is what "the probe crossed"
           # means. First hit: 2026-11-30 L1 leg, a baseline-probe loopback
           # faked "frames present" in the block window.)
    local n
    n=$(sudo tshark -r "$CAP" -Y "tcp and tcp.dstport==$1 and ip.src==10.0.3.15" 2>/dev/null | wc -l)
    if [ "$n" -eq 0 ]; then
        say "diag: 0 outbound frames for dst port $1" >&2
    fi
    echo "$n"
}

case "$CMD" in
  baseline) # standard config active (deploy phase): the allow path crosses
      start_capture || exit 1
      curl --interface "$IFACE" --max-time 8 -s -o /dev/null "http://${PEER}:9999" || true
      sleep 1
      stop_capture || exit 1
      n=$(frames 9999)
      if [ "$n" -ge 1 ]; then
          say "PASS: baseline: $n frames for :9999 (curl allowlisted — the allow path works)"
          PASS=$((PASS + 1))
      else
          say "FAIL: baseline: 0 frames for :9999 — the standard config is not allowing the probe"
          FAIL=$((FAIL + 1))
      fi
      say "results: $PASS passed, $FAIL failed"
      [ "$FAIL" -eq 0 ]
      ;;

  arm) # L1 config + restart + capture; the gate runs the host ssh probes
       # during the window, then: probe; stop-capture; verify; restore
      write_lin_config
      teardown || exit 1
      sudo /opt/firewhal/bin/firewhal-daemon
      wait_ready || exit 1
      start_capture || exit 1
      say "armed (capture running; the gate should probe ssh 2223/2222 now, then: $0 probe; $0 stop-capture; $0 verify)"
      ;;

  probe) # the two connecting probes (in-guest, during the capture). Both
         # must be cut: curl's OWN exe is not allowlisted; its ancestors
         # (bash for A, sshd for B) are — under the old first-ancestor-wins
         # semantics both would cross.
      rcA=0
      bash -c 'curl --interface '"$IFACE"' --max-time 8 -s -o /dev/null http://'"$PEER"':9999' || rcA=$?
      rcB=0
      curl --interface "$IFACE" --max-time 8 -s -o /dev/null "http://${PEER}:9999" || rcB=$?
      # a cut connect times out (rc 28) or fails at connect; an allowed
      # connect returns 0 — the frame count in verify is authoritative.
      say "probe exit codes (0 would mean the app gate let curl through): bash-c=$rcA direct=$rcB"
      echo "rcA=$rcA rcB=$rcB" > /tmp/lin-probe-rc
      ;;

  stop-capture)
      stop_capture || exit 1
      say "capture stopped"
      ;;

  verify) # the #160 assertion: 0 frames for :9999 (both probes cut at the
          # app gate) — an allowlisted ancestor must not have let curl cross.
      if [ ! -s "$CAP" ]; then
          say "FAIL: verify: capture missing (stop-capture never ran cleanly)"
          FAIL=$((FAIL + 1))
      else
          n=$(frames 9999)
          if [ "$n" -eq 0 ]; then
              say "PASS: verify: 0 frames for :9999 — both probes cut at the app gate (curl's own exe not allowlisted; the allowlisted bash/sshd ancestors grant nothing, #160)"
              PASS=$((PASS + 1))
          else
              say "FAIL: verify: $n frames for :9999 — an allowlisted ancestor let curl through (the #160 regression)"
              sudo tshark -r "$CAP" -Y 'tcp and tcp.dstport==9999' 2>/dev/null \
                  | head -n 5 | sed 's/^/       | /'
              FAIL=$((FAIL + 1))
          fi
          # mechanism evidence (warn-level, DV convention): the arm's
          # teardown removed the log, so the whole file is this leg's window.
          hay=$(cat "$LOG_ERR" 2>/dev/null || true)
          check_verdict "verify: #160 log line (own exe not in allowlist)" \
              "$hay" "not in allowlist — blocking \(ancestors no longer grant trust, #160\)"
      fi
      say "results: $PASS passed, $FAIL failed"
      [ "$FAIL" -eq 0 ]
      ;;

  restore) # redeploy the standard rig config; curl must cross again
      say "redeploying the standard rig config"
      bash /tmp/fw-e2e-vm_deploy.sh || exit 1
      start_capture || exit 1
      curl --interface "$IFACE" --max-time 8 -s -o /dev/null "http://${PEER}:9999" || true
      sleep 1
      stop_capture || exit 1
      n=$(frames 9999)
      if [ "$n" -ge 1 ]; then
          say "PASS: restore: $n frames for :9999 — standard config back, curl allowed again"
          PASS=$((PASS + 1))
      else
          say "FAIL: restore: 0 frames for :9999 — curl is not allowed again after the redeploy"
          FAIL=$((FAIL + 1))
      fi
      say "results: $PASS passed, $FAIL failed"
      [ "$FAIL" -eq 0 ]
      ;;

  *)
      say "FATAL: unknown command '$CMD' (expected baseline|arm|probe|stop-capture|verify|restore)"
      exit 2
      ;;
esac
