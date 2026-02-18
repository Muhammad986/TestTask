from http.server import ThreadingHTTPServer

from .constants import HOST, PORT
from .database import init_db
from .http_handler import ApiHandler


def run_server() -> None:
    init_db()
    server = ThreadingHTTPServer((HOST, PORT), ApiHandler)
    print(f"Server started at http://{HOST}:{PORT}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
