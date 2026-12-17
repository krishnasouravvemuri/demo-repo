"""Demo file: exercises Task 8's custom Semgrep taint-mode rule
(qualitify/scanners/taint_rules.yml) specifically -- real request.args.get(...)
-> requests.get(...) data flow, not just a bare function parameter (that case
is what the AST-based SEC-SSRF-TAINTED-URL check in demo_task8_task9.py covers)."""

from flask import request
import requests


def fetch_route():
    url = request.args.get("target")
    return requests.get(url)  # BUG: untrusted request data flows into an outbound call


def fetch_route_safe():
    return requests.get("https://api.example.com/health")  # safe: fixed URL, no taint
