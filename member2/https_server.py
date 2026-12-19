import ssl
from http.server import BaseHTTPRequestHandler, HTTPServer

PORT = 443  # use 8443 if you are not running as admin/root
CERT = "server.crt"
KEY = "server.key"


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"<form method='POST'>User: <input name='username'> Pass: <input name='password'> <input type='submit'></form>")

    def do_POST(self):
        length = int(self.headers["Content-Length"])
        self.rfile.read(length)
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"Login received (over HTTPS)")


context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain(CERT, KEY)

server = HTTPServer(("0.0.0.0", PORT), Handler)
server.socket = context.wrap_socket(server.socket, server_side=True)
print("HTTPS server listening on port", PORT)
server.serve_forever()
