# Plaintext HTTP Findings: Lab Setup and Exposed Data

## 1. Setup

| Item | Detail |
|---|---|
| Server machine | Fedora Linux (physical host): runs the HTTP server and captures the traffic |
| Client machine | Kali Linux virtual machine (QEMU/KVM): sends the login |
| Network | libvirt default virtual network `192.168.122.0/24` (isolated, no real network involved); see `topology.png` |
| Addresses | Fedora `192.168.122.1` (interface `virbr0`), Kali `192.168.122.202` (interface `eth0`) |
| Tools | Python 3.14 (`http.server`, `urllib`), tshark / Wireshark |
| HTTP server | `server.py`, plain HTTP on port 8080, login form with GET and POST handlers |
| Traffic | `lab.py traffic 192.168.122.1`: one GET (load the page) and one POST (submit the login) |
| Capture | `plaintext.pcapng`: 22 packets, 2 TCP connections, 0.005 seconds; capture filter `tcp port 8080` on `virbr0` |
| Credentials | Dummy account only: `testuser` / `Test@123` (the same login is used in the HTTPS and SSH tests, so the results can be compared) |

## 2. What was done (screenshots in `screenshots/`)

| Step | Screenshot | What it shows |
|---|---|---|
| Lab check | `01_fedora_ip.png`, `02_kali_Ip.png` | Addresses of the two machines |
| Lab check | `03_ping.png` | Kali reaches Fedora, 0% packet loss |
| Server | `04_server_running.png`, `05_curl_kali.png` | `server.py` running; Kali fetches the login form from Fedora |
| Capture | `06_capture_running.png`, `07_traffic_sent.png`, `08_capture_saved.png` | Capture started, login sent from Kali, capture stopped and saved |
| Analysis | `09_analyse_output.png` | `lab.py analyse` prints the requests, the form data and the TCP stream |
| Wireshark | `10_filter_http.png` | Display filter `http`: the GET, the POST and the replies |
| Wireshark | `11_post_credentials.png` | Display filter `http.request.method == "POST"`: the form fields in one packet |
| Wireshark | `12_follow_tcp_stream.png` | Follow TCP Stream: the whole conversation as readable text |
| Wireshark | `13_tcp_handshake.png` | Display filter `tcp.flags.syn == 1`: the start of each connection |
| Wireshark | `14_annotated_packet.png` | Packet comment on the POST packet (packet 16) |

## 3. Findings: everything is visible

Filters used: `http`, `http.request`, `http.request.method == "POST"`, `tcp.flags.syn == 1`, Follow TCP Stream (the POST is in stream 1, the GET in stream 0).

| Item | What an eavesdropper sees | Where |
|---|---|---|
| IP addresses | `192.168.122.202` talking to `192.168.122.1` | Packet list (screenshot 10) |
| Ports | Client ports `33962` and `33974` (random), server port `8080` | Packet list, Follow TCP Stream |
| TCP handshake and closing | SYN, SYN-ACK, ACK at packets 1 to 3 and 11 to 13; FIN and ACK at the end | Screenshot 13 |
| HTTP method and path | `GET /` (packet 4) and `POST /` (packet 16) | Screenshot 10 |
| Client software | `User-Agent: Python-urllib/3.14` | Packet details, Follow TCP Stream |
| Server address and software | `Host: 192.168.122.1:8080` and the reply header `Server: BaseHTTP/0.6 Python/3.14.7` | Packet details, Follow TCP Stream |
| **Username and password** | `username=testuser&password=Test%40123` (`%40` is only the URL encoding of `@`) | Screenshots 09, 11 and 12 |
| Form details | `Content-Type: application/x-www-form-urlencoded`, `Content-Length: 37` | Screenshot 11 |
| Page content | The HTML of the login form in the server reply | Screenshot 12 |
| Sizes and timing | 22 packets in 5 milliseconds, two short connections | Packet list |

Other observations:
- The POST was sent in two TCP segments (packets 14 and 16, 192 and 37 bytes). Wireshark reassembled them into one 229-byte request, so the password appears in the second segment.
- The server answered with `HTTP/1.0 200 OK` and closed each connection, so the GET and the POST use two separate TCP streams.
- URL encoding is not encryption: anyone can turn `Test%40123` back into `Test@123`.

## 4. What is protected

Nothing. HTTP has no encryption, no integrity protection and no server authentication. The credentials, the page content and all headers are readable, and a person on the path could also change them.

## 5. Security implications

- **Eavesdropping:** anyone on the same network path (shared Wi-Fi, a compromised router or switch, a monitoring port) can record the packets and read the password with ordinary tools. No hacking skill is needed, as `lab.py analyse` shows.
- **Account takeover and reuse:** with the username and password an attacker can log in as the user, and because many people reuse passwords, they can try the same login on other services.
- **Replay and tampering:** captured requests can be replayed, and without integrity protection an attacker can modify requests or replies in transit.
- **Metadata:** even without the password, the addresses, ports, software versions and timing reveal who talks to whom and what software they run.

## 6. Recommendations

- Use HTTPS (TLS 1.2 or 1.3) for every login page and redirect all HTTP traffic to it. Use SSH instead of Telnet or FTP.
- Never send credentials in plaintext, and never treat encoding (URL encoding, Base64) as protection.
- Add multi-factor authentication and use unique passwords, so a stolen password alone is not enough.
- Keep test credentials for labs only and never reuse real ones.

## 7. Comparison with the encrypted protocols

The same login over HTTPS and SSH (see `member2/findings.md`) shows no match for the password in the captures. A direct check across the three captures gives:

| Protocol | Packets | Password visible |
|---|---|---|
| HTTP (`plaintext.pcapng`) | 22 | YES |
| HTTPS (TLS 1.3 capture) | 48 | NO |
| SSH | 50 | NO |

## 8. Files

| File | Purpose |
|---|---|
| `server.py` | The plain HTTP login server (port 8080) |
| `lab.py` | `capture`, `traffic` and `analyse` commands |
| `plaintext.pcapng` | The capture, with a packet comment on the POST packet |
| `screenshots/` | Screenshots 01 to 14 |
| `topology.png` | Lab diagram |
