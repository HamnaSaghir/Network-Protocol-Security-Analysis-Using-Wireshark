# Encrypted Protocol Findings: Visible Metadata vs. Protected Data

## 1. Setup

| Item | Detail |
|---|---|
| Host | Windows 11, single machine, traffic over the loopback interface (127.0.0.1) |
| Tools | Wireshark / TShark 5.0.0, Npcap, Python 3, OpenSSL, OpenSSH Server for Windows 9.5, paramiko 5.1.0 |
| HTTPS server | `https_server.py`, port 443, self-signed RSA-2048 certificate, CN = `lab.local` |
| SSH server | OpenSSH Server for Windows, port 22, test account `sshtest` |
| Traffic | `lab2.py https lab.local 1.2` / `1.3` (GET + POST login form), `lab2.py ssh` (login + `whoami && hostname`) |
| Captures | `tls13_capture.pcapng` (48 packets), `tls12_capture.pcapng` (44 packets), `ssh_capture.pcapng` (50 packets), `tls13_ip_capture.pcapng` (connected by IP, no SNI) |

The same test credentials as the plaintext lab (`testuser` / `Test@123`) were sent over HTTPS to allow a direct comparison.

## 2. HTTPS / TLS findings

Filters used: `tls`, `tls.handshake.type == 1`, `tls.handshake.type == 2`, `tls.handshake.type == 11`, `tls.handshake.extensions_server_name`, `tls.record.opaque_type == 23` (TLS 1.3 encrypted records).

**Visible in the handshake**
- ClientHello shows the server name (SNI = `lab.local`), the offered cipher suites and the supported versions (Screenshots 01, 02, 07).
- ServerHello shows the chosen cipher: `TLS_AES_256_GCM_SHA384` (0x1302) for TLS 1.3 and `TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384` (0xc030) for TLS 1.2 (Screenshot 06).
- In TLS 1.2 the server certificate is sent in plaintext (subject and issuer `lab.local`, Screenshot 05).
- The record-layer version field shows TLS 1.2 (0x0303) even for TLS 1.3. This is a legacy compatibility value; the real version is in the `supported_versions` extension.
- When the client connected by IP address (`tls13_ip_capture.pcapng`), no SNI was sent.

**Protected**
- In TLS 1.3 the certificate and other handshake messages after ServerHello are encrypted and appear as Application Data (Screenshot 03).
- In both versions the HTTP request, the login form and the POST body are Application Data. Follow TCP Stream shows only the SNI as readable text (Screenshot 04). A search for the password string (`Test@123`) returned no matches.
- Wireshark labels the payload "Hypertext Transfer Protocol" because of port 443. This is only a guess; the content is not decrypted.

**TLS 1.2 vs 1.3**
- The TLS 1.3 ClientHello was larger (1513 bytes vs 227 bytes) because of the additional key-share data.
- TLS 1.3 hides more of the handshake (certificate) than TLS 1.2.

## 3. SSH findings

Filters used: `ssh`, `tcp.port == 22`, `ssh.message_code == 20`, `ssh.encrypted_packet`.

**Visible**
- Identification banners reveal the software and version: `SSH-2.0-paramiko_5.1.0` (client) and `SSH-2.0-OpenSSH_for_Windows_9.5` (server) (Screenshot 08).
- Both KEXINIT messages list the supported key exchange, host key, encryption, MAC and compression algorithms (Screenshots 09a, 09b). The server list can be turned into a fingerprint (HASSH).
- The negotiated algorithms are shown in the packet header: `curve25519-sha256@libssh.org`, `aes128-ctr`, `hmac-sha2-256`, no compression.
- Packet sizes, timing and direction remain observable (Screenshot 10).

**Protected**
- After the `New Keys` message, all packets are "Encrypted packet" entries. Authentication, the executed command and its output are unreadable (Screenshot 11).
- Follow TCP Stream shows readable banners and algorithm lists followed by ciphertext only (Screenshot 12). The password search returned no matches.

## 4. Summary: visible metadata vs. protected data

| | HTTPS (TLS 1.2) | HTTPS (TLS 1.3) | SSH |
|---|---|---|---|
| IP addresses, ports | Visible | Visible | Visible |
| Server name | Visible (SNI) | Visible (SNI) | Not applicable |
| Protocol version / software | Visible | Visible | Visible (banner) |
| Cipher or algorithm lists | Visible | Visible | Visible (KEXINIT) |
| Certificate | Visible | Encrypted | Host key exchanged during key exchange |
| Credentials | Protected | Protected | Protected |
| Page content / commands | Protected | Protected | Protected |
| Packet sizes and timing | Visible | Visible | Visible |

## 5. Security implications

- Encryption protects the content (credentials, pages, commands), unlike the plaintext HTTP capture where the password was readable.
- Metadata still leaks: who talks to whom, when, how much, and which software and versions are used.
- Banners and algorithm lists help fingerprinting; the SSH client also offered legacy algorithms (3des-cbc, hmac-md5, hmac-sha1), which should be disabled by configuration.
- The self-signed certificate is acceptable in a lab but gives no identity assurance. A real deployment needs a certificate from a trusted CA and clients that verify it (the lab client had verification turned off).
