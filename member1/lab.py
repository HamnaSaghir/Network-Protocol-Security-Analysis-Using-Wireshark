import sys
import subprocess
import urllib.request
import urllib.parse

PCAP = "plaintext.pcapng"
PORT = "8080"


def capture(interface):
    try:
        subprocess.run(["sudo", "tshark", "-i", interface, "-f", "tcp port " + PORT, "-w", PCAP])
    except KeyboardInterrupt:
        pass
    subprocess.run(["sudo", "chmod", "644", PCAP])


def traffic(server):
    url = "http://" + server + ":" + PORT + "/"
    urllib.request.urlopen(url).read()
    data = urllib.parse.urlencode({"username": "testuser", "password": "Test@123"}).encode()
    urllib.request.urlopen(url, data=data).read()


def analyse():
    print("HTTP requests:")
    subprocess.run(["tshark", "-r", PCAP, "-Y", "http.request"])
    print("Login data in POST:")
    subprocess.run(["tshark", "-r", PCAP, "-Y", 'http.request.method == "POST"',
                    "-T", "fields", "-e", "urlencoded-form.key", "-e", "urlencoded-form.value"])
    print("Full TCP stream:")
    subprocess.run(["tshark", "-r", PCAP, "-q", "-z", "follow,tcp,ascii,0"])


command = sys.argv[1]
if command == "capture":
    capture(sys.argv[2])
elif command == "traffic":
    traffic(sys.argv[2])
elif command == "analyse":
    analyse()