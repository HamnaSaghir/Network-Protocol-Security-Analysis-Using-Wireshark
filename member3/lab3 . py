"""Member 3: protocol identification and comparison.
  python lab3.py capture <interface>   capture all traffic (Ctrl+C to stop)
  python lab3.py generate <server_ip>  generate DNS, ICMP and TCP SYN/RST traffic
  python lab3.py identify              run protocol-identification filters
  python lab3.py compare               is the password visible in each capture?
"""
import os, sys, socket, subprocess

ALL = "all_capture.pcapng"
PCAPS = {"HTTP": "plaintext.pcapng", "HTTPS": "tls_capture.pcapng", "SSH": "ssh_capture.pcapng"}
PASSWORD = 'frame contains "Test@123" || frame contains "Test%40123"'  # %40 = URL-encoded @
FILTERS = ["dns", "arp", "icmp", "tcp.flags.syn == 1 && tcp.flags.ack == 0", "tcp.flags.reset == 1",
           "http", "tls.handshake", "ssh", "telnet", "ftp"]


def run(pcap, display_filter):
    out = subprocess.run(["tshark", "-r", pcap, "-Y", display_filter], capture_output=True, text=True)
    return out.stdout.splitlines()


def capture(interface):
    try:
        subprocess.run(["tshark", "-i", interface, "-w", ALL])
    except KeyboardInterrupt:
        pass


def generate(server):
    try:
        socket.gethostbyname("example.com")                                   
    except OSError:
        print("DNS lookup failed")
    flag = "-n" if sys.platform.startswith("win") else "-c"
    subprocess.run(["ping", flag, "3", server])                              
    for port in (22, 23, 80, 443, 8080):                                     
        try:
            socket.create_connection((server, port), timeout=2).close()
            print("port", port, "open")
        except OSError:
            print("port", port, "closed")


def identify():
    for f in FILTERS:
        lines = run(ALL, f)
        print("==", f, ":", len(lines), "packets ==")
        for line in lines[:3]:
            print("  " + line)


def compare():
    print("Protocol".ljust(10) + "Packets".ljust(10) + "Password visible")
    for name, pcap in PCAPS.items():
        if not os.path.exists(pcap):
            print(name.ljust(10) + pcap + " not found")
            continue
        found = run(pcap, PASSWORD)
        print(name.ljust(10) + str(len(run(pcap, "frame"))).ljust(10) + ("YES" if found else "NO"))


cmd = sys.argv[1] if len(sys.argv) > 1 else ""
if cmd == "capture":
    capture(sys.argv[2])
elif cmd == "generate":
    generate(sys.argv[2])
elif cmd == "identify":
    identify()
elif cmd == "compare":
    compare()
else:
    print(__doc__)
