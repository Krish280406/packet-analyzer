#!/usr/bin/env python3
"""
Generate a big PCAP for testing and benchmarking the DPI engines.

Each flow: [optional DNS lookup], SYN, SYN-ACK, ACK, TLS ClientHello, then
N data packets. Flows are mixed together (see --window) like real traffic.

It also prints how many packets each --block-app rule should drop, worked
out here and not by the Java code (ground truth).

  python3 generate_big_pcap.py --flows 20000
  python3 generate_big_pcap.py --flows 20000 --window 1 --out big_seq.pcap
"""

import argparse
import random
from collections import defaultdict, deque

import generate_test_pcap as g

USER_MAC = '00:11:22:33:44:55'
GATEWAY_MAC = 'aa:bb:cc:dd:ee:ff'
DNS_SERVER = '8.8.8.8'

# (domain, app label the Java code should give it)
DOMAINS = [
    ("www.youtube.com", "YouTube"), ("r4---sn-abc.googlevideo.com", "YouTube"),
    ("www.google.com", "Google"), ("fonts.googleapis.com", "Google"),
    ("www.facebook.com", "Facebook"), ("www.instagram.com", "Instagram"),
    ("twitter.com", "Twitter"), ("www.netflix.com", "Netflix"),
    ("www.amazon.com", "Amazon"), ("github.com", "GitHub"),
    ("discord.com", "Discord"), ("zoom.us", "Zoom"),
    ("web.telegram.org", "Telegram"), ("www.tiktok.com", "TikTok"),
    ("open.spotify.com", "Spotify"), ("www.cloudflare.com", "Cloudflare"),
    ("www.microsoft.com", "Microsoft"), ("www.apple.com", "Apple"),
    ("example.org", "HTTPS"), ("pineapple.com", "HTTPS"), ("notfacebook.com", "HTTPS"),
]


def tcp_packet(eth, src_ip, dst_ip, src_port, dst_port, seq, ack, flags, payload=b''):
    tcp = g.create_tcp_header(src_port, dst_port, seq, ack, flags)
    ip = g.create_ip_header(src_ip, dst_ip, 6, len(tcp) + len(payload))
    return eth + ip + tcp + payload


def make_stream(i, args, expected):
    # reseed per flow, so a flow looks the same whatever --window is
    random.seed(f"{args.seed}-{i}")

    domain, app = random.choice(DOMAINS)
    client = f"10.{(i >> 16) & 255}.{(i >> 8) & 255}.{i & 255}"
    server = (f"{random.randint(11, 223)}.{random.randint(0, 255)}."
              f"{random.randint(0, 255)}.{random.randint(1, 254)}")
    sport = random.randint(49152, 65535)
    seq = 1000 + i * 100

    c2s = g.create_ethernet_header(USER_MAC, GATEWAY_MAC)
    s2c = g.create_ethernet_header(GATEWAY_MAC, USER_MAC)
    packets = []

    if random.random() < args.dns:
        dns = g.create_dns_query(domain)
        udp = g.create_udp_header(random.randint(49152, 65535), 53, len(dns))
        ip = g.create_ip_header(client, DNS_SERVER, 17, len(udp) + len(dns))
        packets.append(c2s + ip + udp + dns)
        expected["DNS" if app == "HTTPS" else app] += 1

    packets.append(tcp_packet(c2s, client, server, sport, 443, seq, 0, 0x02))                   # SYN
    packets.append(tcp_packet(s2c, server, client, 443, sport, seq + 1000, seq + 1, 0x12))      # SYN-ACK
    packets.append(tcp_packet(c2s, client, server, sport, 443, seq + 1, seq + 1001, 0x10))      # ACK

    hello = g.create_tls_client_hello(domain)
    packets.append(tcp_packet(c2s, client, server, sport, 443, seq + 1, seq + 1001, 0x18, hello))
    expected[app] += 1                      # the ClientHello is dropped once the flow is classified

    for k in range(args.data):
        size = random.randint(20, 400)
        body = bytes([0x17, 0x03, 0x03]) + bytes(random.randint(0, 255) for _ in range(size))
        packets.append(tcp_packet(c2s, client, server, sport, 443,
                                  seq + 1 + len(hello) + k * 500, seq + 1001, 0x18, body))
        expected[app] += 1                  # and so is every data packet after it

    return packets


def interleave(args, expected, rng):
    active = []
    next_flow = 0
    while active or next_flow < args.flows:
        while len(active) < args.window and next_flow < args.flows:
            active.append(deque(make_stream(next_flow, args, expected)))
            next_flow += 1
        i = rng.randrange(len(active))
        yield active[i].popleft()
        if not active[i]:
            active[i] = active[-1]
            active.pop()


def main():
    ap = argparse.ArgumentParser(description="Generate a big test PCAP")
    ap.add_argument("--flows", type=int, default=20000)
    ap.add_argument("--data", type=int, default=4, help="data packets after each ClientHello")
    ap.add_argument("--window", type=int, default=3,
                    help="flows mixed at once; 1 = packets of a flow are next to each other")
    ap.add_argument("--dns", type=float, default=0.3, help="share of flows with a DNS lookup")
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--out", default="big_test.pcap")
    args = ap.parse_args()

    expected = defaultdict(int)
    rng = random.Random(args.seed + 1)
    writer = g.PCAPWriter(args.out)
    count = 0
    for packet in interleave(args, expected, rng):
        writer.write_packet(packet)
        count += 1
    writer.close()

    print(f"Created {args.out}: {args.flows} flows, {count} packets (window {args.window})")
    print("Packets each rule should drop (ground truth):")
    for app in sorted(expected):
        print(f"  --block-app {app:<11} {expected[app]}")


if __name__ == '__main__':
    main()
