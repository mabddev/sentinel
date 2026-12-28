"""Sanitized binary fixtures for network forensics tests.

All data is synthetic — no real captures, credentials, or personal info.
"""

# Minimal valid PCAP file (little-endian magic) with one Ethernet/IPv4/TCP packet.
# PCAP file header (24 bytes):
#   magic a1 b2 c3 d4 (little-endian file)
#   version 2.4, thiszone 0, sigfigs 0, snaplen 65535, linktype 1 (ethernet)
# Packet header (16 bytes): ts_sec, ts_usec, incl_len, orig_len
# Ethernet header (14 bytes): dst(6) src(6) ethertype(2)
# IPv4 header (20 bytes)
# TCP header (20 bytes)
PCAP_SINGLE_PACKET = bytes.fromhex(
    # File header
    "d4c3b2a1"  # magic little-endian
    "0200"  # version major 2
    "0400"  # version minor 4
    "00000000"  # thiszone
    "00000000"  # sigfigs
    "ffffffff"  # snaplen
    "01000000"  # linktype = 1 (ethernet)
    # Packet header
    "5e8f2a1c"  # ts_sec
    "00000000"  # ts_usec
    "36000000"  # incl_len = 54 (14 eth + 20 ip + 20 tcp)
    "36000000"  # orig_len = 54
    # Ethernet header
    "001122334455"  # dst mac
    "66778899aabb"  # src mac
    "0800"  # ethertype IPv4
    # IPv4 header (20 bytes)
    "4500"  # version+ihl, tos
    "002c"  # total length = 44
    "0000"  # id
    "0000"  # flags+frag
    "40"  # ttl
    "06"  # protocol = TCP
    "0000"  # checksum (placeholder)
    "c000020a"  # src ip 192.0.2.10
    "c0000201"  # dst ip 192.0.2.1
    # TCP header (20 bytes)
    "0bb8"  # src port 3000
    "0035"  # dst port 53 (DNS)
    "00000000"  # seq
    "00000000"  # ack
    "5002"  # data offset + flags
    "ffff"  # window
    "0000"  # checksum
    "0000"  # urgent pointer
)

# PCAP with two packets: one DNS query (UDP port 53) and one TCP packet
PCAP_TWO_PACKETS = bytes.fromhex(
    # File header
    "d4c3b2a1"
    "0200"
    "0400"
    "00000000"
    "00000000"
    "ffffffff"
    "01000000"
    # Packet 1: DNS query UDP
    "5e8f2a1c"
    "00000000"
    "47000000"  # incl_len = 71 (14 eth + 20 ip + 8 udp + 29 dns)
    "47000000"  # orig_len = 71
    # Ethernet
    "001122334455"
    "66778899aabb"
    "0800"
    # IPv4
    "4500"
    "002e"  # total length 46
    "0000"
    "0000"
    "40"
    "11"  # protocol = UDP
    "0000"
    "c000020a"  # 192.0.2.10
    "c0000201"  # 192.0.2.1
    # UDP
    "0bb8"  # src port 3000
    "0035"  # dst port 53
    "001a"  # length 26
    "0000"
    # DNS query: example.com A
    "0001"  # transaction id
    "0100"  # flags: standard query
    "0001"  # questions
    "0000"
    "0000"
    "0000"
    "076578616d706c65"  # label length 7 + "example"
    "03636f6d"  # label length 3 + "com"
    "00"  # null terminator
    "0001"  # type A
    "0001"  # class IN
    # Packet 2: TCP
    "5e8f2a1d"
    "00000000"
    "36000000"  # incl_len = 54
    "36000000"  # orig_len = 54
    # Ethernet
    "001122334455"
    "66778899aabb"
    "0800"
    # IPv4
    "4500"
    "002c"
    "0000"
    "0000"
    "40"
    "06"  # TCP
    "0000"
    "c0000201"  # 192.0.2.1
    "c000020a"  # 192.0.2.10
    # TCP
    "0035"  # src port 53
    "0bb8"  # dst port 3000
    "00000000"
    "00000000"
    "5002"
    "ffff"
    "0000"
    "0000",
)

# Invalid / truncated PCAP (magic ok but truncated packet data)
PCAP_TRUNCATED = PCAP_SINGLE_PACKET[:40]

# Non-PCAP bytes
NOT_A_PCAP = b"this is not a pcap file at all"
