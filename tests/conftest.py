"""Shared pytest fixtures: spin up the local vulnerable lab app in-process."""
import os
import sys
import threading
import importlib.util

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)


def _load_lab():
    path = os.path.join(ROOT, "labs", "vulnerable_app.py")
    spec = importlib.util.spec_from_file_location("vulnerable_app", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture(scope="session")
def lab_server():
    from http.server import ThreadingHTTPServer
    lab = _load_lab()
    srv = ThreadingHTTPServer(("127.0.0.1", 0), lab.Handler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{port}"
    srv.shutdown()
