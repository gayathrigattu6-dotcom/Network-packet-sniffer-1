
import struct
import socket
from collections import Counter

def create_packet(src, dst, protocol, transport):
    header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0, 20 + len(transport),
        0x1234, 0, 64, protocol, 0,
        socket.inet_aton(src),
        socket.inet_aton(dst)
    )
    return header + transport

def analyze(packet):
    ihl = (packet[0] & 15) * 4
    protocol = packet[9]

    src = socket.inet_ntoa(packet[12:16])
    dst = socket.inet_ntoa(packet[16:20])

    if protocol == 6:
        name = "TCP"
    elif protocol == 17:
        name = "UDP"
    else:
        name = "Other"

    src_port, dst_port = struct.unpack(
        "!HH", packet[ihl:ihl+4]
    ) if name in ("TCP", "UDP") else ("-", "-")

    return name, src, dst, src_port, dst_port

def main():
    packets = [
        create_packet("192.0.2.1", "198.51.100.1", 6,
                      struct.pack("!HHLLBBHHH",
                      5000, 80, 0, 0, 80, 2, 4096, 0, 0)),
        create_packet("192.0.2.2", "198.51.100.2", 17,
                      struct.pack("!HHHH", 5001, 53, 8, 0))
    ]

    counts = Counter()
    lines = []

    for packet in packets:
        result = analyze(packet)
        name, src, dst, sport, dport = result
        counts[name] += 1
        line = f"{name}: {src}:{sport} -> {dst}:{dport}"
        print(line)
        lines.append(line)

    with open("sample_network_log.txt", "w") as f:
        f.write("\n".join(lines))
        f.write(f"\nTCP: {counts['TCP']}, UDP: {counts['UDP']}\n")

    print("Log saved successfully!")

if __name__ == "__main__":
    main()
