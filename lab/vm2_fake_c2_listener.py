#!/usr/bin/env python3
"""
VNVP Course Project — Team 4 (CYB3003-ENG-1)
VM2 (Ubuntu Monitor, 192.168.56.20) Benign Gh0st-Framed Listener

Strictly defensive telemetry receiver for Stage 2 live demo:
  - Listens on a Host-Only TCP port (default 192.168.56.20:8000).
  - Parses incoming benign emulation frames matching the documented Gh0st RAT
    13-byte header format (Infosec Part 2 [S3], Cysinfo [S6]):
      [0..4]   : 5-byte cleartext magic word (e.g., b"Gh0st")
      [5..8]   : uint32 little-endian total packet size
      [9..12]  : uint32 little-endian uncompressed payload size
      [13..]   : zlib-compressed payload (typically starts with 0x78 0x9c)
  - Decompresses only the benign test marker string and prints forensic evidence.
  - Sends a small benign ACK frame and closes cleanly.
"""

import argparse
import socket
import struct
import zlib
from datetime import datetime, timezone

KNOWN_MAGICS = {b"Gh0st", b"HEART", b"cb1st", b"W0LFK", b"DrAgO", b"nbLGX", b"ngLGX"}


def parse_gh0st_frame(data: bytes) -> dict:
    if len(data) < 13:
        raise ValueError(f"Frame too short ({len(data)} bytes < 13-byte header)")

    magic = data[:5]
    total_size, uncompressed_size = struct.unpack("<II", data[5:13])
    compressed_payload = data[13:]

    zlib_header_hex = compressed_payload[:2].hex() if len(compressed_payload) >= 2 else ""
    decompressed = zlib.decompress(compressed_payload)

    return {
        "magic_ascii": magic.decode("ascii", errors="replace"),
        "magic_hex": magic.hex(),
        "known_magic": magic in KNOWN_MAGICS,
        "total_size_field": total_size,
        "actual_bytes_received": len(data),
        "uncompressed_size_field": uncompressed_size,
        "actual_decompressed_len": len(decompressed),
        "zlib_header_hex": zlib_header_hex,
        "payload_preview": decompressed.decode("utf-8", errors="replace")[:256],
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Benign Gh0st-framed telemetry listener for VM2")
    parser.add_argument("--host", default="192.168.56.20", help="Bind IP (default: 192.168.56.20)")
    parser.add_argument("--port", type=int, default=8000, help="Bind TCP port (default: 8000)")
    parser.add_argument("--max-connections", type=int, default=0, help="Stop after N connections (0=infinite)")
    args = parser.parse_args()

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((args.host, args.port))
    srv.listen(5)

    print(f"[+] VNVP Team 4 Benign Listener active on {args.host}:{args.port} (UTC {datetime.now(timezone.utc).isoformat()})")
    handled = 0

    try:
        while True:
            conn, addr = srv.accept()
            with conn:
                raw = conn.recv(65536)
                ts = datetime.now(timezone.utc).isoformat()
                print(f"\n[{ts}] Connection from {addr[0]}:{addr[1]} ({len(raw)} bytes)")
                try:
                    info = parse_gh0st_frame(raw)
                    print(f"  Magic Header      : {info['magic_ascii']} (hex: {info['magic_hex']}, known={info['known_magic']})")
                    print(f"  Header Sizes      : total={info['total_size_field']} (actual={info['actual_bytes_received']}), uncompressed={info['uncompressed_size_field']} (actual={info['actual_decompressed_len']})")
                    print(f"  zlib Header       : {info['zlib_header_hex']}")
                    print(f"  Decoded Payload   : {info['payload_preview']}")
                    conn.sendall(b"ACK:BENIGN_TELEMETRY_LOGGED\n")
                except Exception as exc:
                    print(f"  [!] Parse error: {exc}")
                    conn.sendall(b"ERR:INVALID_FRAME\n")
            handled += 1
            if args.max_connections > 0 and handled >= args.max_connections:
                break
    except KeyboardInterrupt:
        print("\n[+] Listener stopped by operator.")
    finally:
        srv.close()


if __name__ == "__main__":
    main()
