#!/usr/bin/env bash
# lab.sh - drive the LayeredPivotLab double-pivot chain using pivot.py
#
#   ./lab.sh start   start hop1 (server attacker-pc / agent external-host)
#                    and hop2 (server external-host / agent internal-pc), detached
#   ./lab.sh status  show pivot processes + logs in every container
#   ./lab.sh test    run control + single-pivot + double-pivot tests
#   ./lab.sh stop    restart containers (kills every pivot process)
#   ./lab.sh logs    tail the pivot logs
#
# Topology
#   attacker-pc 10.10.0.20  --net1--  external-host 10.10.0.2 / 192.168.10.2
#   --net2--  internal-pc 192.168.10.3 / 172.25.1.3  --net3--  isolated-db 172.25.1.4

set -u

ATT=attacker-pc
EXT=external-host
INT=internal-pc
DB=isolated-db

A_IP=10.10.0.20         # attacker-pc  (net1)
E_NET2=192.168.10.2     # external-host (net2)
I_NET2=192.168.10.3     # internal-pc  (net2)
D_NET3=172.25.1.4       # isolated-db  (net3)

PIVOT="$(cd "$(dirname "$0")/.." && pwd)/pivot.py"

ensure_pivot() {
  for c in "$ATT" "$EXT" "$INT" "$DB"; do
    docker cp "$PIVOT" "$c:/root/pivot.py" >/dev/null 2>&1
    docker cp "$(dirname "$0")/pivotcheck.py" "$c:/root/pivotcheck.py" >/dev/null 2>&1
  done
}

# bg <container> <logtag> <command...>
bg() {
  local c="$1" tag="$2"; shift 2
  docker exec -d "$c" sh -c "exec $* > /tmp/$tag.log 2>&1"
}

start() {
  echo '[*] clean slate: restarting containers'
  docker restart "$ATT" "$EXT" "$INT" "$DB" >/dev/null
  sleep 4
  ensure_pivot
  plant_flags

  echo '[*] hop 1: server on attacker-pc :9001 (socks 127.0.0.1:1080)'
  bg "$ATT" srv1 python3 /root/pivot.py server --port 9001 --socks-port 1080
  sleep 2
  echo '[*] hop 1: agent on external-host -> 10.10.0.20:9001'
  bg "$EXT" agent1 python3 /root/pivot.py agent --connect "$A_IP:9001" -v

  sleep 2
  echo '[*] hop 2: server on external-host :9002 (socks 0.0.0.0:1081)'
  bg "$EXT" srv2 python3 /root/pivot.py server --port 9002 --socks-host 0.0.0.0 --socks-port 1081
  sleep 2
  echo '[*] hop 2: agent on internal-pc -> 192.168.10.2:9002'
  bg "$INT" agent2 python3 /root/pivot.py agent --connect "$E_NET2:9002" -v

  echo '[*] writing two-hop proxychains config into attacker-pc'
  docker exec "$ATT" sh -c "printf 'strict_chain\nproxy_dns\n[ProxyList]\nsocks5 127.0.0.1 1080\nsocks5 192.168.10.2 1081\n' > /etc/proxychains4.conf"

  sleep 3
  status
}

status() {
  for c in "$ATT" "$EXT" "$INT" "$DB"; do
    echo "===== $c ====="
    docker exec "$c" sh -c 'ls /proc | grep -E "^[0-9]+$" | while read p; do
        t=$(tr "\0" " " < /proc/$p/cmdline 2>/dev/null); case "$t" in *pivot.py*) echo "  PID $p: $t";; esac
      done' 2>/dev/null
    for t in srv1 agent1 srv2 agent2; do
      docker exec "$c" sh -c "[ -s /tmp/$t.log ] && { echo \"  --- $t.log ---\"; sed 's/^/    /' /tmp/$t.log; }" 2>/dev/null
    done
  done
}

test_all() {
  echo
  echo '=== 1. CONTROL: attacker-pc -> internal-pc (net2) direct ==='
  docker exec -i "$ATT" python3 /root/pivotcheck.py direct "$I_NET2" 22
  echo
  echo '=== 2. SINGLE PIVOT: attacker-pc -> internal-pc:22 via hop 1 ==='
  docker exec -i "$ATT" python3 /root/pivotcheck.py single "$I_NET2" 22
  echo
  echo '=== 3. CONTROL: attacker-pc -> isolated-db (net3) direct ==='
  docker exec -i "$ATT" python3 /root/pivotcheck.py direct "$D_NET3" 22
  echo
  echo '=== 4. DOUBLE PIVOT: attacker-pc -> isolated-db:22 via hop1 + hop2 ==='
  docker exec -i "$ATT" python3 /root/pivotcheck.py double "$D_NET3" 22
}

plant_flags() {
  docker exec "$ATT" sh -c "printf 'FLAG{base_attacker_pc_your_jump_off_point}\n' > /root/flag.txt"
  docker exec "$EXT" sh -c "printf 'FLAG{hop1_external_host_owned_first_pivot_complete}\n' > /root/flag.txt"
  docker exec "$INT" sh -c "printf 'FLAG{hop2_internal_pc_reached_chain_holds}\n' > /root/flag.txt"
  docker exec "$DB" sh -c "printf 'FLAG{target_isolated_db_owned_full_chain_mastery}\n' > /root/flag.txt"
  echo '[ok] flags planted on all 4 containers'
}

case "${1:-}" in
  start)  start ;;
  flags)  plant_flags ;;
  status) status ;;
  test)   test_all ;;
  stop)   docker restart "$ATT" "$EXT" "$INT" "$DB" >/dev/null && echo '[ok] containers restarted, pivots cleared' ;;
  logs)
    for c in "$ATT" "$EXT" "$INT"; do
      for t in srv1 agent1 srv2 agent2; do
        docker exec "$c" sh -c "[ -f /tmp/$t.log ] && echo \"== $c:$t ==\" && cat /tmp/$t.log" 2>/dev/null
      done
    done ;;
  *) sed -n '2,20p' "$0" ;;
esac
