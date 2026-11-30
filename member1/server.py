from http.server import BaseHTTPRequestHandler, HTTPServer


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
        self.wfile.write(b"Login received")


HTTPServer(("0.0.0.0", 8080), Handler).serve_forever()