#!/usr/bin/env bash
# FireWhal e2e L2 — trust-cache invalidation (ticket #163).
#
# #163: trust is cached per tgid and was never invalidated on exec/exit/PID
# reuse. The eBPF fast path (TRUSTED_PIDS) and the userspace cache both let a
# cached-allow tgid flow without re-verification, so a trusted process that
# execve()'d an untrusted binary kept flowing.
#
# This leg isolates the app gate again (rules config untouched — it still
# ALLOWS :9999); the L2 app config allowlists bash + sshd + python3 but NOT
# curl. Probe sequence, all in-guest:
#
#   PRIME  an allowlisted python3 wrapper dials :9999 -> frames on the wire
#          (positive control: the wrapper crosses, its tgid gets a cached
#          Allow verdict).
#   EXEC   the same kind of wrapper dials (captured, >=1 frame), then —
#          same tgid, new exe — execs into curl and dials again in a
#          SEPARATE capture: 0 frames is the #163 exec assertion (the exec
#          tracepoint revoked the verdict before curl's connect; the wire
#          oracle is authoritative, the log lines corroborate).
#   REAPER the wrapper dials (tgid trusted), is then killed: the userspace
#          reaper must drop the entry from BOTH caches within two ticks —
#          authoritative check: the tgid leaves the kernel TRUSTED_PIDS map
#          (bpftool map dump before/after).
#
# Subcommands (L1 convention; the gate drives the ssh leg by leg):
#   baseline    standard config (deploy phase): curl -> :9999 crosses
#   arm         write the L2 app config (bash + sshd + python3, no curl),
#               restart under the readiness gate, deploy the probe, and
#               confirm the exec tracepoint attached
#   probe       PRIME + EXEC wire probes (two captures, counts saved)
#   probe-exit  the REAPER probe (kill the wrapper, tgid before/after dump)
#   verify      prime >=1 frames, post-exec 0 frames, reaper drained the
#               map (PASS checks) + the mechanism log lines (warn-level,
#               DV/L1 convention)
#   restore     redeploy the standard rig config, curl -> :9999 crosses again
set -uo pipefail

CMD="${1:?usage: vm_l2.sh baseline | arm | probe | probe-exit | verify | restore}"

LOG_OUT=/tmp/firewhal-daemon.out
LOG_ERR=/tmp/firewhal-daemon.err
IFACE=enp0s3
PEER=10.0.3.2
GUEST_IP=10.0.3.15
CAP=/tmp/l2-cap.pcap
PASS=0
FAIL=0

say() { printf '[l2] %s\n' "$*"; }
# Warn-level line check (DV/L1 convention): the wire is authoritative for the
# decision; the log lines are mechanism evidence. Same process-substitution
# grep as L1 (a printf|grep pipe SIGPIPEs the printer under pipefail on big
# haystacks — 2026-11-30 L1 incident).
check_verdict() { # $1=name  $2=haystack  $3=ERE pattern
    if grep -qE -- "$3" < <(printf '%s\n' "$2"); then
        say "PASS: $1"
        PASS=$((PASS + 1))
    else
        say "WARN: $1 — line not found (the wire oracle above is authoritative)"
        printf '%s\n' "$2" | grep -E 'PROC_EXEC|Reaper|not in allowlist|Verify' | head -n 5 | sed 's/^/        | /'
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

# Same readiness criteria as vm_deploy.sh / vm_lin.sh (3 procs, all FireWhal
# BPF programs incl. both TC classifiers, all three config pushes + the TC
# attach ack — #181).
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

# The L2 app allowlist: bash + sshd + python3, NO curl. The python3 wrapper
# is the exec probe's first exe (allowlisted); curl is the second (not).
# Hashes computed in-guest (the deploy convention — nothing goes stale).
write_l2_config() {
    local bash_hash sshd_hash py_path py_hash
    bash_hash=$(sudo python3 -c 'import hashlib;print(hashlib.sha3_256(open("/usr/bin/bash","rb").read()).hexdigest())')
    sshd_hash=$(sudo python3 -c 'import hashlib;print(hashlib.sha3_256(open("/usr/sbin/sshd","rb").read()).hexdigest())')
    # The allowlist is keyed by the RESOLVED exe path: /proc/<pid>/exe
    # resolves symlinks, so on this guest the python3 wrapper's own exe is
    # /usr/bin/python3.12 — allowlisting the symlink name would never match.
    py_path=$(readlink -f /usr/bin/python3)
    py_hash=$(sudo python3 -c "import hashlib;print(hashlib.sha3_256(open('$py_path','rb').read()).hexdigest())")
    # rm first: `tee` on an existing file preserves the stale mode/owner
    # (640-ghost incident, 2026-11-30 — see vm_deploy.sh).
    sudo rm -f /etc/firewhal/app_identity.toml
    sudo tee /etc/firewhal/app_identity.toml >/dev/null <<EOF
# e2e L2 leg: bash + sshd + python3 allowlisted, curl NOT. The python3
# wrapper is the exec probe's first exe; curl is the second. The rules
# config still allows :9999 — the app gate is the only variable.
[apps.bash]
path = "/usr/bin/bash"
hash = "$bash_hash"

[apps.sshd]
path = "/usr/sbin/sshd"
hash = "$sshd_hash"

[apps.python3]
path = "$py_path"
hash = "$py_hash"
EOF
    say "wrote /etc/firewhal/app_identity.toml (L2: bash + sshd + $py_path, no curl)"
}

# The exec probe (deployed by arm). Modes:
#   prime : dial once, then sleep (the REAPER probe's wrapper)
#   exec  : dial, wait for /tmp/l2-execgo, then os.execv into curl — same
#           tgid, new exe — which dials again
deploy_probe() {
    sudo rm -f /tmp/l2-execprobe.py /tmp/l2-execgo
    sudo tee /tmp/l2-execprobe.py >/dev/null <<'EOF'
import os, socket, sys, time
PEER = ("10.0.3.2", 9999)

def dial(tag):
    s = socket.socket()
    s.settimeout(8)
    try:
        s.connect(PEER)
        # The handshake has completed; a long recv here would keep the
        # socket (and its final FIN) alive far past the probe's capture
        # windows. Close it quickly — the wire frames from the SYN are
        # all the probe needs.
        s.settimeout(1.0)
        s.sendall(b"GET / HTTP/1.0\r\n\r\n")
        s.recv(64)
    except OSError as e:
        print(tag, "dial failed:", e)
    finally:
        s.close()

mode = sys.argv[1] if len(sys.argv) > 1 else "exec"
dial("pre-exec")
if mode in ("prime", "prime2"):
    time.sleep(60)
else:
    for _ in range(600):
        if os.path.exists("/tmp/l2-execgo"):
            break
        time.sleep(0.1)
    os.execv("/usr/bin/curl", ["curl", "--interface", "enp0s3", "--max-time",
                                "6", "-s", "-o", "/dev/null",
                                "http://10.0.3.2:9999"])
EOF
    say "deployed /tmp/l2-execprobe.py"
}

start_capture() { # $1=capfile
    local cap="$1"
    sudo rm -f "$cap" "$cap.err" "$cap.out" "$cap.pid"
    sudo tcpdump -i "$IFACE" -w "$cap" >"$cap.out" 2>"$cap.err" &
    local pid=$!
    echo "$pid" > "$cap.pid"
    local i
    for i in $(seq 1 25); do
        if grep -q "listening on" "$cap.err" 2>/dev/null; then return 0; fi
        sleep 0.2
    done
    say "FATAL: tcpdump did not reach 'listening on' within 5s (see ${cap}.err)"
    sed 's/^/       | /' "$cap.err" 2>/dev/null || true
    return 1
}

stop_capture() { # $1=capfile
    local cap="$1" pid="" i
    if [ -f "$cap.pid" ]; then
        pid=$(cat "$cap.pid" 2>/dev/null || true)
    fi
    sleep 1
    if [ -n "$pid" ]; then
        sudo kill "$pid" 2>/dev/null || true
        for i in $(seq 1 10); do
            sudo kill -0 "$pid" 2>/dev/null || break
            sleep 0.5
        done
    fi
    sudo rm -f "$cap.pid"
    if [ ! -s "$cap" ]; then
        say "FATAL: capture file missing/empty (tcpdump did not run)"
        sed 's/^/       | /' "$cap.err" 2>/dev/null || true
        return 1
    fi
}

frames() { # $1=capfile $2=dst port -> the GUEST's OWN TCP frame count to that port
           # (outbound only: the rig's 9999 hostfwd loops an ALLOWED guest dial
           # back to the guest as 10.0.3.2 -> guest SYNs — count only the guest's
           # own sends, same convention as L1's frames()).
    local n
    n=$(sudo tshark -r "$1" -Y "tcp and tcp.dstport==$2 and ip.src==$GUEST_IP" 2>/dev/null | wc -l)
    echo "$n"
}

case "$CMD" in
  baseline) # standard config active (deploy phase): the allow path crosses
      start_capture "$CAP" || exit 1
      curl --interface "$IFACE" --max-time 8 -s -o /dev/null "http://${PEER}:9999" || true
      sleep 1
      stop_capture "$CAP" || exit 1
      n=$(frames "$CAP" 9999)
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

  arm) # L2 config + restart + probe deploy + tracepoint-attach check
      write_l2_config
      teardown || exit 1
      sudo /opt/firewhal/bin/firewhal-daemon
      wait_ready || exit 1
      deploy_probe || exit 1
      if sudo grep -q 'Attached firewhal_process_exec BTF tracepoint' "$LOG_OUT" "$LOG_ERR" 2>/dev/null; then
          say "PASS: arm: exec tracepoint attached (#163)"
          PASS=$((PASS + 1))
      else
          say "WARN: arm: no 'Attached firewhal_process_exec' line found (the wire checks are authoritative)"
      fi
      say "results: $PASS passed, $FAIL failed"
      [ "$FAIL" -eq 0 ]
      ;;

  probe) # PRIME + EXEC wire probes. Two captures: the prime window must
         # carry the wrapper's pre-exec dial (>=1); the post-exec window —
         # which starts AFTER the pre-exec dial settled and contains only
         # the post-exec curl dial — must be empty (0).
      local_cap="/tmp/l2-cap-prime.pcap"
      # --- PRIME: the allowlisted wrapper crosses pre-exec ---
      start_capture "$local_cap" || exit 1
      nohup sudo python3 /tmp/l2-execprobe.py prime >/dev/null 2>&1 &
      sleep 4
      stop_capture "$local_cap" || exit 1
      nA=$(frames "$local_cap" 9999)
      echo "$nA" > /tmp/l2-prime-frames
      say "prime: $nA frames (expect >=1 — the python3 wrapper is allowlisted)"
      sleep 2  # let the reaper/perf rings settle between windows

      # --- EXEC: same wrapper dials (captured, >=1 — it crossed pre-exec and
      #     cached trust), then execs into curl (not allowlisted) in a
      #     SEPARATE capture that starts AFTER the pre-exec dial settled:
      #     that window contains only post-exec traffic and must be 0.
      #     (The pre-exec dial must NOT be in the post-exec capture — it is
      #     allowlisted python3 and would carry frames of its own.)
      local_cap="/tmp/l2-cap-pre.pcap"
      sudo rm -f /tmp/l2-execgo
      start_capture "$local_cap" || exit 1
      nohup sudo python3 /tmp/l2-execprobe.py exec >/dev/null 2>&1 &
      sleep 4          # the pre-exec dial has crossed (trust cached); the
                       # wrapper is now idle, polling for the go signal
      stop_capture "$local_cap" || exit 1
      nPre=$(frames "$local_cap" 9999)
      echo "$nPre" > /tmp/l2-pre-frames
      say "exec-pre: $nPre frames (expect >=1 — the wrapper crossed and cached trust)"

      local_cap="/tmp/l2-cap-post.pcap"
      start_capture "$local_cap" || exit 1
      sudo touch /tmp/l2-execgo    # the wrapper execs into curl and dials
      sleep 9          # curl max-time 6 + margin
      stop_capture "$local_cap" || exit 1
      nB=$(frames "$local_cap" 9999)
      echo "$nB" > /tmp/l2-exec-frames
      say "exec-post: $nB frames after execve (expect 0 — trust must not survive the exec)"
      say "results: $PASS passed, $FAIL failed"
      [ "$FAIL" -eq 0 ]
      ;;

  probe-exit) # REAPER probe: the wrapper dials (its tgid gets cached trust),
              # is then killed; the reaper must drain the tgid from the
              # kernel TRUSTED_PIDS map within two ticks (2 s cadence).
              # The killed tgid is captured BEFORE the kill (its python3
              # child, the dialer) so verify can assert its exact absence
              # from the after-dump (a bare before/after diff would be
              # noise-sensitive: ssh logins add/remove their own tgids).
      nohup sudo python3 /tmp/l2-execprobe.py prime2 >/dev/null 2>&1 &
      wpid=$!
      sleep 4   # the dial has crossed; the wrapper's tgid is now trusted
      # The python3 child (the actual dialer; sudo forks it) is the tgid
      # that is in the map. 'prime2' keeps this distinct from the probe
      # step's prime wrapper (it may still be in its 60 s sleep).
      tgid=$(sudo pgrep -f 'python3 /tmp/l2-execprobe.py prime2' | head -1)
      [ -n "$tgid" ] || { say "FATAL: probe-exit: could not find the wrapper's python3 pid"; exit 1; }
      # Snapshot the map while the wrapper is alive, kill it, wait two
      # reaper ticks, snapshot again.
      sudo bpftool map dump name TRUSTED_PIDS > /tmp/l2-tpids-before 2>/dev/null || true
      sudo kill "$wpid" 2>/dev/null || true
      sudo pkill -f 'l2-execprobe.py' 2>/dev/null || true
      sleep 5   # two reaper ticks + margin
      sudo bpftool map dump name TRUSTED_PIDS > /tmp/l2-tpids-after 2>/dev/null || true
      echo "$tgid" > /tmp/l2-reaped-pid
      say "probe-exit: wrapper killed (python3 tgid $tgid); TRUSTED_PIDS dumps saved"
      say "results: $PASS passed, $FAIL failed"
      [ "$FAIL" -eq 0 ]
      ;;

  verify) # the #163 assertions (wire + map state are authoritative)
      # --- 1. PRIME: the allowlisted wrapper crossed pre-exec ---
      if [ -s /tmp/l2-prime-frames ]; then
          nA=$(cat /tmp/l2-prime-frames)
          if [ "$nA" -ge 1 ]; then
              say "PASS: prime: $nA frames — the allowlisted wrapper crossed and cached trust"
              PASS=$((PASS + 1))
          else
              say "FAIL: prime: 0 frames — the wrapper did not cross; the exec check below is vacuous"
              FAIL=$((FAIL + 1))
          fi
      else
          say "FAIL: verify: /tmp/l2-prime-frames missing (probe never ran)"
          FAIL=$((FAIL + 1))
      fi

      # --- 2. EXEC-pre: the exec wrapper's OWN pre-exec dial crossed
      #      (>=1) — without this, the 0 in check 3 would be vacuous ---
      if [ -s /tmp/l2-pre-frames ]; then
          nPre=$(cat /tmp/l2-pre-frames)
          if [ "$nPre" -ge 1 ]; then
              say "PASS: exec-pre: $nPre frames — the exec wrapper crossed and cached trust"
              PASS=$((PASS + 1))
          else
              say "FAIL: exec-pre: 0 frames — the exec wrapper did not cross; the post-exec check is vacuous"
              FAIL=$((FAIL + 1))
          fi
      else
          say "FAIL: verify: /tmp/l2-pre-frames missing (probe never ran)"
          FAIL=$((FAIL + 1))
      fi

      # --- 3. EXEC: 0 frames after the execve (the #163 assertion) ---
      if [ -s /tmp/l2-exec-frames ]; then
          nB=$(cat /tmp/l2-exec-frames)
          if [ "$nB" -eq 0 ]; then
              say "PASS: exec: 0 frames post-exec — the new exe did not inherit trust (#163)"
              PASS=$((PASS + 1))
          else
              say "FAIL: exec: $nB frames post-exec — trust survived the execve (the #163 hole)"
              FAIL=$((FAIL + 1))
          fi
      else
          say "FAIL: verify: /tmp/l2-exec-frames missing (probe never ran)"
          FAIL=$((FAIL + 1))
      fi

      # --- 4. REAPER: the killed tgid left the kernel map (exact check) ---
      if [ -s /tmp/l2-reaped-pid ] && [ -s /tmp/l2-tpids-before ] && [ -s /tmp/l2-tpids-after ]; then
          reaped=$(cat /tmp/l2-reaped-pid)
          # The map key is the tgid as 4 little-endian bytes.
          kb=$(printf '%02x %02x %02x %02x' $((reaped & 0xff)) $(((reaped >> 8) & 0xff)) $(((reaped >> 16) & 0xff)) $(((reaped >> 24) & 0xff)))
          if grep -q "key: $kb" /tmp/l2-tpids-before; then
              if grep -q "key: $kb" /tmp/l2-tpids-after; then
                  say "FAIL: reaper: tgid $reaped (key $kb) still in TRUSTED_PIDS after the kill — the reaper did not drain it"
                  FAIL=$((FAIL + 1))
              else
                  say "PASS: reaper: tgid $reaped (key $kb) was in the map while alive and gone after the kill — drained (#163)"
                  PASS=$((PASS + 1))
              fi
          else
              say "FAIL: reaper: tgid $reaped (key $kb) was never in the BEFORE dump — the wrapper never cached trust; the check is vacuous"
              FAIL=$((FAIL + 1))
          fi
      else
          say "FAIL: verify: reaped-pid / TRUSTED_PIDS dumps missing (probe-exit never ran)"
          FAIL=$((FAIL + 1))
      fi

      # --- 5. mechanism evidence (warn-level, DV/L1 convention) ---
      hay=$(cat "$LOG_ERR" 2>/dev/null || true)
      check_verdict "verify: PROC_EXEC line (the exec tracepoint fired, both caches dropped)" \
          "$hay" "PROC_EXEC: TGID [0-9]+ exec'd; trust revoked"
      check_verdict "verify: post-exec re-verification (curl's own exe checked, blocked)" \
          "$hay" "not in allowlist — blocking"
      check_verdict "verify: reaper log line (the exited wrapper was reaped)" \
          "$hay" "Reaped trust for TGID [0-9]+"
      say "results: $PASS passed, $FAIL failed"
      [ "$FAIL" -eq 0 ]
      ;;

  restore) # redeploy the standard rig config; curl must cross again
      say "redeploying the standard rig config"
      bash /tmp/fw-e2e-vm_deploy.sh || exit 1
      start_capture "$CAP" || exit 1
      curl --interface "$IFACE" --max-time 8 -s -o /dev/null "http://${PEER}:9999" || true
      sleep 1
      stop_capture "$CAP" || exit 1
      n=$(frames "$CAP" 9999)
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
      say "FATAL: unknown command '$CMD' (expected baseline|arm|probe|probe-exit|verify|restore)"
      exit 2
      ;;
esac
