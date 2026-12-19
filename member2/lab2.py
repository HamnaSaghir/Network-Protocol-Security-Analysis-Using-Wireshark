"""
Member 2 lab script: encrypted protocol analysis (HTTPS/TLS and SSH).

Usage:
  python lab2.py cert                                  create self-signed certificate
  python lab2.py capture <interface> tls|ssh           capture traffic (Ctrl+C to stop)
  python lab2.py https <server_ip> [1.2|1.3]           generate HTTPS traffic
  python lab2.py ssh <server_ip> <user> <password>     generate SSH traffic
  python lab2.py analyse tls|ssh                       run the display filters
"""
import sys
import ssl
import socket
import subprocess
import urllib.request
import urllib.parse

HTTPS_PORT = "443"   # must match https_server.py
SSH_PORT = "22"
TLS_PCAP = "tls_capture.pcapng"
SSH_PCAP = "ssh_capture.pcapng"


def cert():
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                    "-keyout", "server.key", "-out", "server.crt", "-days", "365",
                    "-subj", "/CN=lab.local", "-addext", "subjectAltName=DNS:lab.local"])


def capture(interface, kind):
    port, pcap = (HTTPS_PORT, TLS_PCAP) if kind == "tls" else (SSH_PORT, SSH_PCAP)
    try:
        subprocess.run(["tshark", "-i", interface, "-f", "tcp port " + port, "-w", pcap])
    except KeyboardInterrupt:
        pass


def https_traffic(server, version="1.3"):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False          # self-signed certificate
    ctx.verify_mode = ssl.CERT_NONE
    v = ssl.TLSVersion.TLSv1_2 if version == "1.2" else ssl.TLSVersion.TLSv1_3
    ctx.minimum_version = v
    ctx.maximum_version = v
    url = "https://" + server + ":" + HTTPS_PORT + "/"
    urllib.request.urlopen(url, context=ctx).read()
    data = urllib.parse.urlencode({"username": "testuser", "password": "Test@123"}).encode()
    urllib.request.urlopen(url, data=data, context=ctx).read()


def ssh_traffic(server, user, password):
    import paramiko                      # pip install paramiko
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    client.connect(server, port=int(SSH_PORT), username=user, password=password)
    _, out, _ = client.exec_command("whoami && hostname")
    print(out.read().decode())
    client.close()


def tshark(pcap, display_filter, fields=None):
    cmd = ["tshark", "-r", pcap, "-Y", display_filter]
    if fields:
        cmd += ["-T", "fields"]
        for f in fields:
            cmd += ["-e", f]
    subprocess.run(cmd)


def analyse_tls():
    print("== ClientHello (tls.handshake.type == 1): visible SNI, version, offered ciphers ==")
    tshark(TLS_PCAP, "tls.handshake.type == 1",
           ["ip.src", "ip.dst", "tls.handshake.extensions_server_name",
            "tls.handshake.version", "tls.handshake.ciphersuite"])
    print("== ServerHello (tls.handshake.type == 2): chosen cipher ==")
    tshark(TLS_PCAP, "tls.handshake.type == 2",
           ["tls.handshake.version", "tls.handshake.ciphersuite"])
    print("== Certificate (tls.handshake.type == 11): visible only in TLS 1.2 ==")
    tshark(TLS_PCAP, "tls.handshake.type == 11")
    print("== Application data (tls.record.content_type == 23): unreadable payload ==")
    tshark(TLS_PCAP, "tls.record.content_type == 23 or tls.record.opaque_type == 23", ["tls.app_data"])
    print("== Is the password visible anywhere? (should print nothing) ==")
    tshark(TLS_PCAP, 'frame contains "Test@123"')


def analyse_ssh():
    print("== SSH banners (ssh.protocol) ==")
    tshark(SSH_PCAP, "ssh.protocol", ["ip.src", "ssh.protocol"])
    print("== Key exchange init (ssh.message_code == 20): algorithms offered ==")
    tshark(SSH_PCAP, "ssh.message_code == 20",
           ["ip.src", "ssh.kex_algorithms", "ssh.encryption_algorithms_client_to_server",
            "ssh.mac_algorithms_client_to_server"])
    print("== Encrypted packets (ssh.encrypted_packet) ==")
    tshark(SSH_PCAP, "ssh.encrypted_packet", ["ssh.encrypted_packet"])
    print("== Is the password visible anywhere? (should print nothing) ==")
    tshark(SSH_PCAP, "frame contains \"" + (sys.argv[3] if len(sys.argv) > 3 else "Test@123") + "\"")


command = sys.argv[1]
if command == "cert":
    cert()
elif command == "capture":
    capture(sys.argv[2], sys.argv[3])
elif command == "https":
    https_traffic(sys.argv[2], sys.argv[3] if len(sys.argv) > 3 else "1.3")
elif command == "ssh":
    ssh_traffic(sys.argv[2], sys.argv[3], sys.argv[4])
elif command == "analyse":
    analyse_tls() if sys.argv[2] == "tls" else analyse_ssh()

