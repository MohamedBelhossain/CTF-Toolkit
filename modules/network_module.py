"""📡 Lightweight PCAP/network CTF analysis."""

import struct

from modules.base_module import BaseModule
from modules.ctf_patterns import extract_ascii_strings, find_patterns
from modules.display import Display


class NetworkModule(BaseModule):
    name = "Network"
    description = "PCAP magic, packet count, HTTP/string extraction"

    def run(self):
        path = self.get_file_path()
        if not path:
            Display.error("Network module requires a capture file. Use -f <path>")
            return

        data = open(path, "rb").read()
        Display.subsection("Capture Triage")
        if data.startswith(b"\x0a\x0d\x0d\x0a"):
            Display.result("Type", "PCAPNG", highlight=True)
            Display.info("PCAPNG full parsing is not implemented; extracting strings instead")
            self._string_scan(data)
        elif data[:4] in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4"):
            self._pcap_scan(data)
        else:
            Display.warning("Not a recognized PCAP/PCAPNG file; extracting strings anyway")
            self._string_scan(data)

    def _pcap_scan(self, data):
        endian = "<" if data[:4] == b"\xd4\xc3\xb2\xa1" else ">"
        if len(data) < 24:
            Display.error("Truncated PCAP header")
            return
        header = struct.unpack(endian + "IHHIIII", data[:24])
        _, major, minor, _, _, snaplen, linktype = header
        Display.result("Type", "PCAP", highlight=True)
        Display.result("Version", f"{major}.{minor}")
        Display.result("Snaplen", snaplen)
        Display.result("Linktype", linktype)

        offset = 24
        packets = []
        payloads = bytearray()
        while offset + 16 <= len(data):
            ts_sec, ts_usec, incl_len, orig_len = struct.unpack(endian + "IIII", data[offset:offset + 16])
            offset += 16
            packet = data[offset:offset + incl_len]
            if len(packet) < incl_len:
                break
            packets.append((ts_sec, ts_usec, incl_len, orig_len))
            payloads.extend(packet)
            offset += incl_len

        Display.result("Packets", len(packets), highlight=bool(packets))
        if packets:
            biggest = max(packets, key=lambda row: row[2])
            Display.result("Largest packet", f"{biggest[2]} bytes")
        self._string_scan(bytes(payloads))

    def _string_scan(self, data):
        strings = extract_ascii_strings(data, min_len=4)
        interesting = []
        for value in strings:
            if any(marker in value for marker in ("GET ", "POST ", "HTTP/", "Host:", "Cookie:", "Authorization:")):
                interesting.append(value)
            for label, match in find_patterns(value, include_hashes=False):
                Display.found(label, match)
                self.add_finding(label, match, score=10)
        for value in interesting[:30]:
            Display.result("HTTP/string", value[:220])
            self.add_finding("NetworkString", value, score=7)
        if not interesting:
            Display.info("No obvious HTTP strings found")

