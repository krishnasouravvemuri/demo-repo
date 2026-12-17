"""Demo file: one planted bug + one safe twin per new check from Task 8/9.
Scan this file (qualitify scan demo_task8_task9.py) to see each fire exactly once."""

import random
import secrets
import requests
import xml.etree.ElementTree as ET
from flask import redirect


# ---- SEC-SSRF-TAINTED-URL (CWE-918) ----------------------------------------------------

def fetch(url):
    return requests.get(url)  # BUG: tainted URL reaches an outbound request


def fetch_safe():
    return requests.get("https://api.example.com/health")  # safe: fixed URL


# ---- SEC-PATH-TRAVERSAL (CWE-22) -------------------------------------------------------

def read_file(name):
    return open("/data/" + name).read()  # BUG: tainted path, no sanitizing


def read_file_safe(name):
    return open(secure_filename(name)).read()  # safe: sanitized first


# ---- SEC-OPEN-REDIRECT (CWE-601) -------------------------------------------------------

def go(next_url):
    return redirect(next_url)  # BUG: tainted redirect target


def go_safe():
    return redirect("/dashboard")  # safe: fixed destination


# ---- SEC-INSECURE-RANDOMNESS (CWE-330) -------------------------------------------------

def issue_token():
    reset_token = random.randint(100000, 999999)  # BUG: predictable generator for a security value
    return reset_token


def issue_token_safe():
    reset_token = secrets.token_urlsafe(32)  # safe: cryptographically secure generator
    return reset_token


# ---- SEC-XXE-UNSAFE-XML-PARSE (CWE-611) ------------------------------------------------

def load_xml(data):
    return ET.fromstring(data)  # BUG: stdlib parser resolves external entities


def load_xml_safe(data):
    import defusedxml.ElementTree as SafeET
    return SafeET.fromstring(data)  # safe: defusedxml


# ---- QUAL-BARE-EXCEPT (moved to a structural check) ------------------------------------

def risky():
    try:
        risky_call()
    except:  # BUG: swallows everything, including Ctrl+C
        pass


def risky_safe():
    try:
        risky_call()
    except ValueError as exc:  # safe: specific, logged
        log.error(exc)


# ---- QUAL-MUTABLE-DEFAULT (moved to a structural check) --------------------------------

def add(item, bucket=[]):  # BUG: shared across every call
    bucket.append(item)
    return bucket


def add_safe(item, bucket=None):  # safe: created fresh each call
    bucket = bucket if bucket is not None else []
    bucket.append(item)
    return bucket
