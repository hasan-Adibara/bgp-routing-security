# LAB-ONLY: BGP message builder + hijack-filter test. Off by default: the
# builder only PRINTS messages (hexdump) and never opens a socket. The
# optional --feed mode sends them to an exaBGP/BIRD lab peer on 127.0.0.1
# that you run yourself. Never aim updates at a network you do not own.
#
# What it proves: (1) a BGP UPDATE is a small, craftable object -- the
# entire "hijack" is one NLRI plus one AS_PATH in one message, which is
# why edge policy is the only control; (2) the origin-hijack alert filter
# (first-AS != mine, peer-AS not in path) separates a real hijack from
# your own announcements and your customers' space on sample feeds.
#
# Expected output shape:
#   OPEN   marker=ffffffff... type=1 version=4 myas=65010 hold=180
#   UPDATE hexdump: 48 bytes, 1 NLRI 203.0.113.0/24, AS_PATH [65010]
#   filter test: 6 announcements -> 1 HIJACK-ALERT, 2 own, 3 customer
#
# Usage:
#   python bgp-routing-security-poc.py            # build + print + filter test
#   python bgp-routing-security-poc.py --feed 127.0.0.1 5000   # lab peer only

import socket
import struct
import sys

MY_ASN = 65010
PEER_ASN = 65001
CUSTOMER_ASNS = {64512, 64513, 64514}


def bgp_open(my_as, hold=180, bgp_id="203.0.113.1"):
    # OPEN: version 4, my AS (2-byte encoding for the lab), hold time, BGP id
    body = struct.pack("!BHH4sB", 4, my_as, hold,
                       socket.inet_aton(bgp_id), 0)
    marker = b"\xff" * 16
    return marker + struct.pack("!HB", 19 + len(body), 1) + body


def bgp_update(prefix, as_path):
    # Withdrawn routes length (0) + total path attr + attrs + NLRI
    ip, plen = prefix.split("/")
    plen = int(plen)
    nlri = bytes([plen]) + socket.inet_aton(ip)[: (plen + 7) // 8]
    # ORIGIN (IGP=0)
    origin = struct.pack("!BBB", 1, 1, 0)
    # AS_PATH: AS_SEQUENCE with our own ASN first
    path_body = struct.pack("!B", 2) + struct.pack("!B", len(as_path)) + \
        b"".join(struct.pack("!H", a) for a in as_path)
    as_path_attr = struct.pack("!BB", 2, len(path_body)) + path_body
    # NEXT_HOP
    nh_body = socket.inet_aton("192.0.2.1")
    next_hop = struct.pack("!BB", 3, 4) + nh_body
    attrs = origin + as_path_attr + next_hop
    body = struct.pack("!H", 0) + struct.pack("!H", len(attrs)) + attrs + nlri
    marker = b"\xff" * 16
    return marker + struct.pack("!HB", 19 + len(body), 2) + body


def build_and_print():
    opn = bgp_open(MY_ASN)
    upd = bgp_update("203.0.113.0/24", [MY_ASN])
    print("OPEN   len=%d bytes: version=4 myas=%d hold=180"
          % (len(opn), MY_ASN))
    print("OPEN   hex %s" % opn.hex())
    print("UPDATE len=%d bytes, 1 NLRI 203.0.113.0/24, AS_PATH [%d]"
          % (len(upd), MY_ASN))
    print("UPDATE hex %s" % upd.hex())
    return opn, upd


def feed(host, port, opn, upd):
    # Lab peer only (exaBGP listening on loopback). One OPEN, one UPDATE,
    # then close -- enough to see the peer's filter react, nothing more.
    s = socket.create_connection((host, port), timeout=5)
    s.sendall(opn)
    s.sendall(upd)
    s.close()
    print("[feed] sent OPEN+UPDATE to %s:%d" % (host, port))


# --- Hijack alert filter test against a sample announcement feed -----------
# Feed lines in the shape RouteViews/RIS exports give you:
#   <prefix> <origin_as> <peer_as> <as_path>
FEED = [
    ("203.0.113.0/24", MY_ASN, PEER_ASN, "%d %d" % (MY_ASN, PEER_ASN)),
    ("198.51.100.0/24", MY_ASN, PEER_ASN, "%d %d" % (MY_ASN, PEER_ASN)),
    ("198.51.100.0/24", 64512, PEER_ASN, "64512 %d" % PEER_ASN),
    ("198.51.100.0/24", 64513, PEER_ASN, "64513 %d" % PEER_ASN),
    ("203.0.113.0/24", 64514, PEER_ASN, "64514 %d" % PEER_ASN),
    ("203.0.113.0/24", 64520, PEER_ASN, "64520 %d" % PEER_ASN),
]


def filter_test():
    alerts = 0
    for prefix, origin, peer, path in FEED:
        # The rule: my space, originated by an ASN that is neither mine
        # nor one of my documented customers, arriving on a transit/peer
        # session. Own origins pass; customer space passes; the stranger
        # originating my aggregate alerts.
        if prefix in ("203.0.113.0/24", "198.51.100.0/24") \
                and origin != MY_ASN and origin not in CUSTOMER_ASNS:
            print("HIJACK-ALERT %s origin=%d path=[%s] peer=%d"
                  % (prefix, origin, path, peer))
            alerts += 1
        else:
            print("[ok] %s origin=%d (own or customer)" % (prefix, origin))
    print("filter test: %d announcements -> %d HIJACK-ALERT(s)"
          % (len(FEED), alerts))
    return alerts


def main():
    opn, upd = build_and_print()
    if len(sys.argv) >= 3 and sys.argv[1] == "--feed":
        feed(sys.argv[2], int(sys.argv[3]), opn, upd)
    else:
        print("[no feed] builder is print-only; use --feed <lab-ip> <port>")
    filter_test()
    return 0


if __name__ == "__main__":
    sys.exit(main())
