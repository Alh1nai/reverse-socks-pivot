#!/usr/bin/env python3
"""pivotcheck.py - verify pivot.py tunnels from INSIDE the attacker container.

Usage (run on the Kali host):
    docker exec -i attacker-pc python3 /root/pivotcheck.py direct 192.168.10.3 22
    docker exec -i attacker-pc python3 /root/pivotcheck.py single 192.168.10.3 22
    docker exec -i attacker-pc python3 /root/pivotcheck.py double 172.25.1.4 22

  direct : plain TCP connect (CONTROL - must FAIL from attacker-pc)
  single : via hop-1 SOCKS on 127.0.0.1:1080          -> reach net2
  double : hop1 (127.0.0.1:1080) then hop2 (192.168.10.2:1081) -> reach net3
"""
import socket
import struct
import sys

HOP1 = ('127.0.0.1', 1080)
HOP2 = ('192.168.10.2', 1081)


def recvn(sock, n):
    buf = b''
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise RuntimeError('connection closed while reading')
        buf += chunk
    return buf


def socks5_connect(sock, host, port, label):
    """Perform a SOCKS5 CONNECT on an already-connected socket."""
    sock.sendall(bytes([5, 1, 0]))                      # greeting: no-auth
    rep = recvn(sock, 2)
    if rep != bytes([5, 0]):
        raise RuntimeError('%s: greeting rejected %r' % (label, rep))
    sock.sendall(bytes([5, 1, 0, 1]) + socket.inet_aton(host) + struct.pack('>H', port))
    head = recvn(sock, 4)
    if head[1] != 0:
        raise RuntimeError('%s: CONNECT to %s:%d failed (rep=%d)' % (label, host, port, head[1]))
    atyp = head[3]                                       # drain bound address
    if atyp == 1:
        recvn(sock, 6)
    elif atyp == 3:
        recvn(sock, recvn(sock, 1)[0] + 2)
    elif atyp == 4:
        recvn(sock, 18)
    print('  [%s] CONNECT %s:%d -> OK' % (label, host, port))
    return sock


def main():
    if len(sys.argv) < 4:
        print(__doc__)
        return 2
    mode, host, port = sys.argv[1], sys.argv[2], int(sys.argv[3])

    if mode == 'direct':
        print('[*] CONTROL: direct TCP from this container to %s:%d (expect FAILURE)' % (host, port))
        try:
            socket.create_connection((host, port), timeout=5).close()
            print('  [!!] UNEXPECTED SUCCESS - you are NOT testing from the right place')
            return 1
        except OSError as e:
            print('  [ok] blocked as expected: %s' % e)
            return 0

    if mode == 'single':
        print('[*] single pivot: attacker-pc -> %s:%d via hop1' % (host, port))
        s = socket.create_connection(HOP1, timeout=10)
        socks5_connect(s, host, port, 'hop1')
        banner = s.recv(128)
        print('  banner: %r' % banner[:64])
        return 0

    if mode == 'double':
        print('[*] double pivot: attacker-pc -> %s:%d via hop1 then hop2' % (host, port))
        s = socket.create_connection(HOP1, timeout=10)
        socks5_connect(s, *HOP2, label='hop1->hop2socks')
        socks5_connect(s, host, port, 'hop2')
        banner = s.recv(128)
        print('  banner: %r' % banner[:64])
        return 0

    print('unknown mode: %s' % mode)
    return 2


if __name__ == '__main__':
    sys.exit(main())
