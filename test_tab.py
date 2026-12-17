#!/usr/bin/env python3
"""End-to-end tests for tab. No dependencies - just `python3 test_tab.py`.

Starts a real server on a spare port against a throwaway database and talks to
it over HTTP, so what's tested is the actual request path a browser takes, not
a mocked stand-in. The unit-level checks at the top cover the two things that
would be worst to get wrong quietly: rounding that loses money, and the
settle-up algorithm.
"""

import http.cookiejar
import json
import os
import queue
import re
import socket
import sqlite3
import struct
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import server  # noqa: E402  - imported for the pure functions, not to run it
import push
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

PASSED = 0


def ok(message):
    global PASSED
    PASSED += 1
    print("  ok:", message)


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


# ---------------------------------------------------------------- unit checks
def test_rounding():
    for total, n in [(10000, 3), (1, 3), (9999, 7), (100, 6), (5, 2), (333, 4), (2, 7)]:
        parts = server.split_by_weights(total, [1] * n)
        assert sum(parts) == total, (total, n, parts)
        assert max(parts) - min(parts) <= 1, parts
    ok("equal splits never lose or invent a unit, and stay within 1 of each other")

    assert server.split_by_weights(10000, [1, 1, 1]) == [3334, 3333, 3333]
    ok("100.00 three ways -> 33.34 / 33.33 / 33.33")
    assert server.split_by_weights(10000, [2, 1, 1]) == [5000, 2500, 2500]
    ok("shares 2:1:1 of 100.00 -> 50 / 25 / 25")

    owed = server.compute_owed(10000, "percent", [
        {"member_id": 1, "value": 33.33},
        {"member_id": 2, "value": 33.33},
        {"member_id": 3, "value": 33.34}])
    assert sum(owed.values()) == 10000, owed
    ok("percentages that sum to 100 divide the total exactly")

    for total, percentages, expected in [
        (783384, [35.38, 42.98, 16.16, 5.48], [277161, 336699, 126595, 42929]),
        (253576, [3.72, 2.18, 0.27, 5.23, 39.95, 13.27, 0.77, 24.59, 10.02],
         [9433, 5528, 685, 13262, 101304, 33650, 1952, 62354, 25408]),
    ]:
        # Descending IDs verify that input order, not member ID, breaks ties.
        participants = [{"member_id": 20-i, "value": pct} for i, pct in enumerate(percentages)]
        owed = server.compute_owed(total, "percent", participants)
        assert [owed[p["member_id"]] for p in participants] == expected
    ok("two percentage regressions award the tied cent to the first eligible participant")

    for bad in (
        ("exact", [{"member_id": 1, "value": 50}, {"member_id": 2, "value": 40}]),
        ("percent", [{"member_id": 1, "value": 50}, {"member_id": 2, "value": 30}]),
        ("shares", [{"member_id": 1, "value": 0}, {"member_id": 2, "value": 0}]),
    ):
        try:
            server.compute_owed(10000, bad[0], bad[1])
            raise AssertionError("accepted a bad %s split" % bad[0])
        except server.ApiError:
            pass
    ok("splits that don't add up are rejected (exact, percent, shares)")


def test_simplify():
    plan = server.simplify({1: -5000, 2: -3000, 3: 8000})
    assert plan == [{"from": 1, "to": 3, "amount": 5000},
                    {"from": 2, "to": 3, "amount": 3000}], plan
    ok("two debtors, one creditor -> two payments")

    net = {1: 4000, 2: -1500, 3: -2500, 4: 0}
    plan = server.simplify(net)
    assert len(plan) <= len([v for v in net.values() if v]) - 1, plan
    # Paying settles a debt: the payer's negative balance rises toward zero and
    # the receiver's positive balance falls toward zero.
    moved = {}
    for p in plan:
        moved[p["from"]] = moved.get(p["from"], 0) + p["amount"]
        moved[p["to"]] = moved.get(p["to"], 0) - p["amount"]
    assert all(net[k] + moved.get(k, 0) == 0 for k in net), (net, plan)
    ok("the settle-up plan zeroes every balance in at most n-1 payments")


def test_push_crypto():
    client = ec.generate_private_key(ec.SECP256R1())
    client_public = push.public_bytes(client)
    auth = os.urandom(16)
    payload = {"title": "test", "body": "You owe $3.00"}
    packet = push.encrypted_body(payload, push.b64(client_public), push.b64(auth))
    salt, server_public = packet[:16], packet[21:86]
    shared = client.exchange(ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(
        ec.SECP256R1(), server_public))
    def derive(ikm, salt, info, size):
        return HKDF(algorithm=hashes.SHA256(), length=size, salt=salt, info=info).derive(ikm)
    ikm = derive(shared, auth, b"WebPush: info\x00" + client_public + server_public, 32)
    key = derive(ikm, salt, b"Content-Encoding: aes128gcm\x00", 16)
    nonce = derive(ikm, salt, b"Content-Encoding: nonce\x00", 12)
    assert json.loads(AESGCM(key).decrypt(nonce, packet[86:], None)[:-1]) == payload
    assert not push.valid_endpoint("http://127.0.0.1/push")
    assert not push.valid_endpoint("https://fcm.googleapis.com:444/push")
    ok("Web Push payload decrypts and endpoints cannot target arbitrary hosts")


def test_push_events():
    original_db, original_queue = server.DB_FILE, server.PUSH_QUEUE
    with tempfile.TemporaryDirectory() as tmp:
        try:
            server.DB_FILE = os.path.join(tmp, "push.db")
            server.PUSH_QUEUE = queue.Queue()
            server.init_db()
            conn = server.connect()
            with conn:
                conn.execute("""INSERT INTO groups
                    (id, name, invite_code, created_by, created_at)
                    VALUES (1, 'Trip', 'PUSHTEST', 'alice', '2026-01-01')""")
                conn.execute("""INSERT INTO members
                    (id, group_id, name, username, joined_at) VALUES
                    (1, 1, 'Alice', 'alice', '2026-01-01'),
                    (2, 1, 'Bob', 'bob', '2026-01-01')""")
                conn.execute("""INSERT INTO expenses
                    (id, group_id, description, amount, spent_on, created_by, created_at)
                    VALUES (1, 1, 'Lunch', 1200, '2026-01-01', 'alice', '2026-01-01')""")
                conn.execute("INSERT INTO shares VALUES (1, 1, 1200, 600), (1, 2, 0, 600)")
                conn.execute("""INSERT INTO push_subscriptions VALUES
                    ('https://fcm.googleapis.com/fcm/send/test', 'bob', 'key', 'auth')""")
            server.queue_push_for_group(conn, 1, "alice", "Lunch", 1200)
            endpoint, message, day = server.PUSH_QUEUE.get_nowait()
            assert endpoint.endswith("/test") and "12.00" in message["body"]
            assert message["url"] == "/g/1" and day is None
            server.queue_daily_pushes("2026-01-02")
            _, message, day = server.PUSH_QUEUE.get_nowait()
            assert "6.00" in message["body"] and "0.00" in message["body"]
            assert day == "2026-01-02"
            conn.close()
        finally:
            server.DB_FILE, server.PUSH_QUEUE = original_db, original_queue
    ok("new expenses notify other accounts and daily reminders use live balances")


def test_push_api(base):
    a, b = Client(base), Client(base)
    a.call("POST", "/api/signup", {"username": "pushone", "password": "hunter2hunter2"})
    b.call("POST", "/api/signup", {"username": "pushtwo", "password": "hunter2hunter2"})
    assert Client(base).raw("GET", "/api/push")[0] == 401
    settings = a.call("GET", "/api/push")
    assert len(push.unb64(settings["public_key"])) == 65
    client = ec.generate_private_key(ec.SECP256R1())
    endpoint = "https://fcm.googleapis.com/fcm/send/test-push-subscription"
    subscription = {"endpoint": endpoint,
                    "keys": {"p256dh": push.b64(push.public_bytes(client)),
                             "auth": push.b64(os.urandom(16))}}
    a.call("POST", "/api/push", {"subscription": subscription})
    assert endpoint in a.call("GET", "/api/push")["endpoints"]
    assert endpoint not in b.call("GET", "/api/push")["endpoints"]
    b.call("POST", "/api/push/unsubscribe", {"endpoint": endpoint})
    assert endpoint in a.call("GET", "/api/push")["endpoints"]
    a.call("POST", "/api/push/unsubscribe", {"endpoint": endpoint})
    assert not a.call("GET", "/api/push")["endpoints"]
    a.call("POST", "/api/push", {"subscription": dict(subscription, endpoint="https://localhost/push")}, expect=400)
    ok("push subscriptions require login, validate endpoints, and stay account scoped")


# ---------------------------------------------------------------- http checks
class Client:
    def __init__(self, base):
        self.base = base
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))

    def raw(self, method, path, body=None, raw_body=None):
        """raw_body sends bytes verbatim, for testing malformed JSON."""
        data = raw_body if raw_body is not None else (
            json.dumps(body).encode() if body is not None else None)
        req = urllib.request.Request(
            self.base + path, data=data, method=method,
            headers={"Content-Type": "application/json"} if data else {})
        try:
            res = self.opener.open(req, timeout=10)
            return res.status, res.read().decode()
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read().decode()

    def fetch_bytes(self, path):
        """Undecoded response body - icons are PNG, not text."""
        try:
            res = self.opener.open(self.base + path, timeout=10)
            return res.status, res.read()
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read()

    def call(self, method, path, body=None, expect=200):
        code, text = self.raw(method, path, body)
        assert code == expect, "%s %s -> %d %s (wanted %d)" % (method, path, code, text[:300], expect)
        return json.loads(text) if text.strip().startswith(("{", "[")) else text


def test_pwa(base):
    """The install surface: everything a browser needs before it will offer
    "Install", all of it reachable with no session (an installed-but-logged-out
    device lands on /login and must still be able to fetch its own icon)."""
    a = Client(base)

    code, text = a.raw("GET", "/manifest.json")
    assert code == 200, code
    man = json.loads(text)
    for key in ("name", "short_name", "start_url", "display", "icons",
                "background_color", "theme_color"):
        assert key in man, "manifest missing " + key
    assert man["display"] == "standalone", man["display"]
    ok("the manifest has every field a browser needs to offer installation")

    sizes = {i["sizes"] for i in man["icons"]}
    assert {"192x192", "512x512"} <= sizes, sizes
    assert any("maskable" in i.get("purpose", "") for i in man["icons"])
    ok("it declares 192px and 512px icons, one of them maskable")

    for icon in man["icons"]:
        code, data = a.fetch_bytes(icon["src"])
        assert code == 200, "%s -> %d" % (icon["src"], code)
        assert data[:8] == b"\x89PNG\r\n\x1a\n", icon["src"] + " is not a PNG"
        width, height = struct.unpack(">II", data[16:24])
        declared = int(icon["sizes"].split("x")[0])
        assert width == height == declared, (icon["src"], width, height, declared)
    ok("both icons serve as real PNGs at exactly the sizes they claim")

    code, text = a.raw("GET", "/sw.js")
    assert code == 200 and "addEventListener" in text
    ok("the service worker serves (installability depends on it)")

    # A stale balance is worse than none, so /api must never be cached.
    assert "/api/" in text and "startsWith" in text
    ok("the service worker explicitly refuses to cache /api")

    for path in ("/manifest.json", "/sw.js", "/icons/192.png", "/icons/512.png"):
        assert a.fetch_bytes(path)[0] == 200, path + " needs a session"
    ok("manifest, worker and icons are all reachable while logged out")

    for bad in ("/icons/../server.py", "/icons/..", "/icons/nope.png", "/icons/x.txt"):
        assert a.fetch_bytes(bad)[0] == 404, bad + " was reachable"
    ok("the icon route can't be walked out of to reach other files")

    for page in ("/", "/login"):
        _, html = a.raw("GET", page)
        assert 'rel="manifest"' in html, page + " doesn't link the manifest"
        assert "apple-touch-icon" in html, page + " has no iOS home-screen icon"
        assert 'name="theme-color"' in html, page + " has no theme colour"
    ok("both the app and the login page link the manifest and iOS icon")


def test_activity(base):
    viewer, other = Client(base), Client(base)
    for client, name in ((viewer, "feedviewer"), (other, "feedother")):
        client.call("POST", "/api/signup", {"username": name, "password": "fixture-password"})
    gid = viewer.call("POST", "/api/groups", {"name": "Feed group", "members": ["Alex"]})["id"]
    path = "/api/groups/%d" % gid
    a, b = [m["id"] for m in viewer.call("GET", path)["members"]]
    viewer.call("POST", path + "/expenses", {"description": "Test lunch", "amount": 20, "paid_by": a,
                "participants": [{"member_id": a}, {"member_id": b}]})
    viewer.call("POST", path + "/settlements", {"from_member": b, "to_member": a, "amount": 10})
    items = viewer.call("GET", "/api/activity")["items"]
    assert {(r["kind"], r["title"], r["amount"]) for r in items} == {
        ("expense","Test lunch",2000), ("settlement","Alex paid feedviewer",1000)}
    assert other.call("GET", "/api/activity")["items"] == []
    Client(base).call("GET", "/api/activity", expect=401)
    ok("activity includes expenses and settlements only in the viewer's ledgers")


def test_theme(base):
    a = Client(base)
    login = a.call("GET", "/login")
    a.call("POST", "/api/signup", {"username":"themecheck","password":"fixture-password"})
    app = a.call("GET", "/")
    css = a.call("GET", "/tab.css")
    assert 'data-theme="dark"' in css and "#f7f9f7" in css and "#12231e" in css
    ok("the shared stylesheet has distinct light and dark palettes")
    for html in (login, app, a.call("GET", "/legal")):
        assert '<link rel="stylesheet" href="/tab.css">' in html
        assert 'localStorage.getItem("tab:theme")' in html
        assert html.index('localStorage.getItem("tab:theme")') < html.index('rel="stylesheet"')
    ok("all pages restore the saved appearance before loading the shared stylesheet")
    assert "font-family" in css or "--font:" in css
    assert 'src="/dashboard.js"' in app
    ok("the signed-in shell loads its navigation and shared typography")
    defined = set(re.findall(r"(--[\w-]+)\s*:", css + app + a.call("GET", "/dashboard.js")))
    used = set(re.findall(r"var\((--[\w-]+)", css + app))
    assert used <= defined, used - defined
    ok("all theme variables resolve")



def test_legal(base):
    """The terms page, and the promises it makes about the code."""
    a = Client(base)

    # Three names, one page - people look for it under all of them, and all
    # three have to work with no session since the login page links there.
    for path in ("/legal", "/privacy", "/terms"):
        code, html = a.raw("GET", path)
        assert code == 200, "%s -> %d" % (path, code)
        assert "privacy" in html.lower() and "terms" in html.lower(), path
    ok("/legal, /privacy and /terms all serve the page, logged out")

    _, legal = a.raw("GET", "/legal")
    assert "tab_session" in legal
    ok("it names the one cookie tab actually sets")

    _, login = a.raw("GET", "/login")
    assert "/legal" in login, "the login page doesn't link the terms"
    ok("the login page links the terms before you make an account")

    b = Client(base)
    b.call("POST", "/api/signup", {"username": "footer", "password": "hunter2hunter2"})
    _, app = b.raw("GET", "/")
    nav = b.call("GET", "/dashboard.js")
    assert 'src="/dashboard.js"' in app and "<details" in nav and "btn-delete-account" in nav, "no account toggle in the app"
    assert "/legal" in nav and "/legal#contact" in nav, "the toggle is missing terms or contact"
    ok("the app's account toggle holds terms, contact and delete account")

    assert "browser's push service" in legal and "encrypted" in legal
    ok("the privacy page discloses push delivery through the browser's service")

    for page in ("/", "/login", "/legal"):
        _, html = a.raw("GET", page)
        external = re.findall(r'(?:src|href)="(https?://[^"]+)"', html)
        assert not external, "%s loads third-party resources: %s" % (page, external)
    ok("no page loads a script, font or image from anyone else's domain")


def test_delete_account(base):
    """Deleting an account must not quietly rewrite anyone else's balance."""
    a, b, c = Client(base), Client(base), Client(base)
    for client, name in ((a, "dele"), (b, "keepa"), (c, "keepb")):
        client.call("POST", "/api/signup", {"username": name, "password": "hunter2hunter2"})

    gid = a.call("POST", "/api/groups", {"name": "Flat", "currency": "USD"})["id"]
    code = a.call("GET", "/api/groups/%d" % gid)["invite_code"]
    b.call("POST", "/api/groups/join", {"code": code})
    c.call("POST", "/api/groups/join", {"code": code})
    ids = {m["username"]: m["id"] for m in a.call("GET", "/api/groups/%d" % gid)["members"]}
    a.call("POST", "/api/groups/%d/expenses" % gid, {
        "description": "Rent", "amount": 900, "paid_by": ids["dele"], "split_type": "equal",
        "participants": [{"member_id": ids[n]} for n in ("dele", "keepa", "keepb")]})
    before = {m["name"]: m["balance"] for m in b.call("GET", "/api/groups/%d" % gid)["members"]}

    solo = a.call("POST", "/api/groups", {"name": "Solo", "currency": "USD"})["id"]
    a.call("POST", "/api/friends/request", {"username": "keepa"})
    b.call("POST", "/api/friends/respond", {"username": "dele", "accept": True})

    a.call("POST", "/api/account/delete", {"password": "nope"}, expect=401)
    ok("deleting an account needs the password again, session or not")

    a.call("POST", "/api/account/delete", {"password": "hunter2hunter2"})
    a.call("GET", "/api/groups", expect=401)
    ok("the account is gone and its session dies immediately")

    after = {m["name"]: m["balance"] for m in b.call("GET", "/api/groups/%d" % gid)["members"]}
    assert after == before, (before, after)
    ok("no one else's balance moved by a single unit")

    members = b.call("GET", "/api/groups/%d" % gid)["members"]
    gone = [m for m in members if m["name"] == "dele"][0]
    assert gone["username"] is None and len(members) == 3
    ok("they stay in the shared group as an unclaimed name, history intact")

    assert b.call("GET", "/api/friends")["friends"] == []
    ok("they disappear from their friend's list")
    b.call("GET", "/api/groups/%d" % solo, expect=404)
    ok("a group only they were in is deleted with the account")

    fresh = Client(base)
    fresh.call("POST", "/api/signup", {"username": "dele", "password": "hunter2hunter2"})
    assert fresh.call("GET", "/api/groups")["groups"] == []
    ok("the username frees up, but a new owner inherits none of the old access")


def test_hostile_input(base):
    """Malformed requests must come back as 400s, not 500s.

    Every case here crashed the handler at some point and was found by fuzzing:
    a 500 means an unhandled exception and a traceback in the log, and it hides
    real faults among the noise.
    """
    a = Client(base)
    a.call("POST", "/api/signup", {"username": "hostile", "password": "hunter2hunter2"})
    gid = a.call("POST", "/api/groups", {"name": "Hostile", "members": ["P"]})["id"]
    ids = [m["id"] for m in a.call("GET", "/api/groups/%d" % gid)["members"]]

    def expense(**over):
        body = {"description": "x", "amount": 10, "paid_by": ids[0], "split_type": "equal",
                "participants": [{"member_id": ids[0]}]}
        body.update(over)
        return a.raw("POST", "/api/groups/%d/expenses" % gid, body)[0]

    # `in` against a set raises TypeError on an unhashable value
    for value in ([1, 2], {"a": 1}, 5, True):
        assert expense(split_type=value) == 400, "split_type=%r wasn't a 400" % (value,)
    ok("a non-string split type is rejected, not a crash")

    # lone surrogates survive JSON but can't be encoded on the way into SQLite
    for field in ("description", "notes"):
        assert expense(**{field: "\ud800"}) == 400, field + " accepted a lone surrogate"
    assert a.raw("POST", "/api/groups/%d/members" % gid, {"name": "\ud800bad"})[0] == 400
    ok("text that can't be encoded as UTF-8 is rejected at the door")

    for field in ("description", "notes"):
        assert expense(**{field: "a\x00b"}) == 400, field + " accepted a NUL"
    ok("control characters in names and descriptions are rejected")

    # list elements that aren't objects reached .get() and raised AttributeError
    for parts in ([None], [[]], ["x"], [1]):
        assert expense(participants=parts) == 400, "participants=%r wasn't a 400" % (parts,)
    for payers in ([None], [[]], ["x"]):
        assert expense(payers=payers, amount=10) == 400, "payers=%r wasn't a 400" % (payers,)
    ok("participants and payers that aren't objects are rejected, not a crash")

    for body in (b"not json", b"[]", b'"s"', b"123", b"null", b"{"):
        code, _ = a.raw("POST", "/api/groups/%d/expenses" % gid, raw_body=body)
        assert code == 400, "raw body %r -> %d" % (body, code)
    ok("malformed JSON bodies are 400s")


def test_pair_archive_consistency(base):
    """A pair ledger's archived flag isn't a user-facing switch.

    The dashboard totals skip archived groups; the friends list doesn't. Letting
    the generic group PATCH archive a pair made the same debt read as zero above
    and its real value below.
    """
    x, y = Client(base), Client(base)
    x.call("POST", "/api/signup", {"username": "pairx", "password": "hunter2hunter2"})
    y.call("POST", "/api/signup", {"username": "pairy", "password": "hunter2hunter2"})
    x.call("POST", "/api/friends/request", {"username": "pairy"})
    gid = y.call("POST", "/api/friends/respond",
                 {"username": "pairx", "accept": True})["group_id"]
    ids = {m["username"]: m["id"] for m in x.call("GET", "/api/groups/%d" % gid)["members"]}
    x.call("POST", "/api/groups/%d/expenses" % gid, {
        "description": "Lunch", "amount": 100, "paid_by": ids["pairx"], "split_type": "equal",
        "participants": [{"member_id": v} for v in ids.values()]})

    before = x.call("GET", "/api/summary")["owed_to_me"]
    x.call("PATCH", "/api/groups/%d" % gid, {"archived": True})
    after = x.call("GET", "/api/summary")["owed_to_me"]
    listed = x.call("GET", "/api/friends")["friends"][0]["balance"]
    assert before == after == listed, (before, after, listed)
    assert x.call("GET", "/api/groups/%d" % gid)["archived"] is False
    ok("a pair ledger can't be archived into disagreeing with the friends list")


def test_no_install_button(base):
    """The in-app install button was removed; the app stays installable through
    the browser's own control, so the manifest and worker must survive it."""
    # / only serves the app shell to someone logged in; logged out it's the
    # login page, which never had the button in the first place.
    a = Client(base)
    a.call("POST", "/api/signup", {"username": "installer", "password": "hunter2hunter2"})
    _, html = a.raw("GET", "/")
    assert 'id="view"' in html, "expected the app shell, got the login page"
    for gone in ("btn-install", "beforeinstallprompt", "iosInstallHelp"):
        assert gone not in html, "install code left behind: " + gone
    ok("the install button and all its logic are gone from the app")

    assert 'rel="manifest"' in html and "serviceWorker" in html
    assert a.raw("GET", "/manifest.json")[0] == 200
    ok("but the manifest and worker remain, so it's still installable")


def test_http(base):
    a = Client(base)

    a.call("GET", "/api/groups", expect=401)
    ok("the API is closed to anyone not logged in")
    # id="un" is the login form's username field; id="view" is the app shell.
    # Structural markers, not visible copy, so restyling can't silently break these.
    code, text = a.raw("GET", "/")
    assert code == 200 and 'id="un"' in text and 'id="view"' not in text
    ok("logged out, / serves the login page - never group data")
    code, text = a.raw("GET", "/g/1")
    assert 'id="un"' in text and 'id="view"' not in text
    ok("logged out, a deep link serves login instead of the app")
    assert a.raw("GET", "/nope")[0] == 404
    ok("unknown paths 404")

    a.call("POST", "/api/signup", {"username": "demo_user", "password": "hunter2hunter2"})
    ok("signup")
    a.call("POST", "/api/signup", {"username": "demo_user", "password": "different1"}, expect=400)
    ok("a taken username is refused")
    a.call("POST", "/api/signup", {"username": "ab", "password": "longenough1"}, expect=400)
    a.call("POST", "/api/signup", {"username": "newperson", "password": "short"}, expect=400)
    ok("too-short usernames and passwords are refused")
    code, text = a.raw("GET", "/")
    assert code == 200 and 'id="view"' in text and 'id="un"' not in text
    ok("logged in, / serves the app shell")

    gid = a.call("POST", "/api/groups",
                 {"name": "Goa trip", "currency": "USD", "members": ["Priya", "Ravi"]})["id"]
    detail = a.call("GET", "/api/groups/%d" % gid)
    assert [m["name"] for m in detail["members"]] == ["demo_user", "Priya", "Ravi"]
    ok("a group is created with its creator plus the names typed in")
    me, priya, ravi = [m["id"] for m in detail["members"]]

    # the expense form always sends a `value` key, even when splitting equally
    a.call("POST", "/api/groups/%d/expenses" % gid, {
        "description": "Hotel", "amount": 9000, "paid_by": me, "split_type": "equal",
        "spent_on": "2026-07-01", "category": "travel",
        "participants": [{"member_id": me, "value": 0}, {"member_id": priya, "value": 0},
                         {"member_id": ravi, "value": 0}]})
    bal = {m["name"]: m["balance"] for m in a.call("GET", "/api/groups/%d" % gid)["members"]}
    assert bal == {"demo_user": 600000, "Priya": -300000, "Ravi": -300000}, bal
    ok("9000 paid by one person, split three ways")

    a.call("POST", "/api/groups/%d/expenses" % gid, {
        "description": "Dinner", "amount": 3000, "paid_by": priya, "split_type": "exact",
        "participants": [{"member_id": me, "value": 1000}, {"member_id": priya, "value": 1500},
                         {"member_id": ravi, "value": 500}]})
    bal = {m["name"]: m["balance"] for m in a.call("GET", "/api/groups/%d" % gid)["members"]}
    assert bal == {"demo_user": 500000, "Priya": -150000, "Ravi": -350000}, bal
    ok("an uneven exact split paid by someone else")

    a.call("POST", "/api/groups/%d/expenses" % gid, {
        "description": "Boat", "amount": 1000, "split_type": "equal",
        "payers": [{"member_id": priya, "amount": 600}, {"member_id": ravi, "amount": 400}],
        "participants": [{"member_id": me}, {"member_id": priya}, {"member_id": ravi}]})
    detail = a.call("GET", "/api/groups/%d" % gid)
    assert sum(m["balance"] for m in detail["members"]) == 0
    ok("two people paying one bill still balances to zero")

    a.call("POST", "/api/groups/%d/expenses" % gid, {
        "description": "Wifi", "amount": 1200, "paid_by": priya, "split_type": "shares",
        "participants": [{"member_id": me, "value": 2}, {"member_id": priya, "value": 1},
                         {"member_id": ravi, "value": 1}]})
    wifi = [e for e in a.call("GET", "/api/groups/%d" % gid)["expenses"]
            if e["description"] == "Wifi"][0]
    got = {s["member_id"]: s["amount"] for s in wifi["splits"]}
    assert got == {me: 60000, priya: 30000, ravi: 30000}, got
    ok("a 2:1:1 share split lands 600 / 300 / 300")

    plan = a.call("GET", "/api/groups/%d" % gid)["settle_up"]
    assert len(plan) <= 2, plan
    a.call("POST", "/api/groups/%d/settlements" % gid, {
        "from_member": plan[0]["from"], "to_member": plan[0]["to"],
        "amount": plan[0]["amount"] / 100, "note": "UPI"})
    after = a.call("GET", "/api/groups/%d" % gid)["settle_up"]
    assert all(not (p["from"] == plan[0]["from"] and p["to"] == plan[0]["to"]) for p in after)
    ok("recording a suggested payment clears exactly that debt")

    for bad in (
        {"description": "x", "amount": 100, "paid_by": me, "split_type": "percent",
         "participants": [{"member_id": me, "value": 50}, {"member_id": priya, "value": 30}]},
        {"description": "x", "amount": 0, "paid_by": me,
         "participants": [{"member_id": me}]},
        {"description": "x", "amount": 100, "paid_by": me,
         "participants": [{"member_id": 999999}]},
        {"description": "", "amount": 100, "paid_by": me,
         "participants": [{"member_id": me}]},
    ):
        a.call("POST", "/api/groups/%d/expenses" % gid, bad, expect=400)
    ok("bad expenses refused: percentages off 100, zero amount, stranger, no description")

    a.call("POST", "/api/groups/%d/settlements" % gid,
           {"from_member": me, "to_member": me, "amount": 5}, expect=400)
    ok("nobody can pay themselves")

    a.call("DELETE", "/api/groups/%d/members/%d" % (gid, priya), expect=400)
    ok("someone with expenses can't be removed, which would rewrite history")

    sam = a.call("POST", "/api/groups/%d/members" % gid, {"name": "Sam"})
    assert sam["username"] is None
    ok("an added person starts unlinked to any account")
    a.call("DELETE", "/api/groups/%d/members/%d" % (gid, sam["id"]))
    ok("a person with nothing attached can be removed")

    # --- a second account
    b = Client(base)
    b.call("POST", "/api/signup", {"username": "priya", "password": "hunter2hunter2"})
    b.call("GET", "/api/groups/%d" % gid, expect=404)
    ok("signing up as 'priya' does NOT open a group containing a 'Priya'")
    b.call("GET", "/api/groups/999999", expect=404)
    ok("guessing a group id gets a 404, not a 403 that confirms it exists")

    preview = b.call("POST", "/api/groups/preview", {"code": detail["invite_code"]})
    assert preview["name"] == "Goa trip"
    ok("an invite code previews who's already in the group")
    b.call("POST", "/api/groups/join", {"code": detail["invite_code"]})
    mine = b.call("GET", "/api/groups/%d" % gid)
    assert mine["my_member_id"] == priya and len(mine["members"]) == 3
    ok("joining by code claims the existing 'Priya' - no duplicate person")

    b.call("POST", "/api/groups/join", {"code": "NOSUCHCD"}, expect=400)
    ok("a wrong invite code gets in nowhere")

    summary = b.call("GET", "/api/summary")
    assert summary["owed_by_me"] > 0 or summary["owed_to_me"] > 0
    ok("the cross-group summary reports what she owes")

    # --- editing and deleting keep the books straight
    rent = a.call("GET", "/api/groups/%d" % gid)["expenses"][0]
    a.call("PATCH", "/api/groups/%d/expenses/%d" % (gid, rent["id"]), {
        "description": rent["description"] + " (fixed)", "amount": rent["amount"] / 100 + 10,
        "paid_by": me, "split_type": "equal", "spent_on": rent["spent_on"],
        "participants": [{"member_id": me}, {"member_id": priya}, {"member_id": ravi}]})
    detail = a.call("GET", "/api/groups/%d" % gid)
    assert sum(m["balance"] for m in detail["members"]) == 0
    ok("editing an expense leaves the group balanced")

    a.call("DELETE", "/api/groups/%d/expenses/%d" % (gid, rent["id"]))
    detail = a.call("GET", "/api/groups/%d" % gid)
    assert sum(m["balance"] for m in detail["members"]) == 0
    ok("deleting an expense leaves the group balanced")

    # --- only the creator can delete the group
    b.call("DELETE", "/api/groups/%d" % gid, expect=403)
    ok("a member who didn't create the group can't delete it")
    a.call("DELETE", "/api/groups/%d" % gid)
    a.call("GET", "/api/groups/%d" % gid, expect=404)
    ok("the creator can delete it, and it's gone")


def test_expense_edits(base, db_path):
    a = Client(base)
    a.call("POST", "/api/signup", {"username": "editcheck", "password": "fixture-password"})
    gid = a.call("POST", "/api/groups", {"name": "Dinner", "members": ["Alex", "Sam"]})["id"]
    group = "/api/groups/%d" % gid
    owner, alex, sam = [m["id"] for m in a.call("GET", group)["members"]]
    inputs = [{"member_id": mid, "value": weight} for mid, weight in [(sam, 1), (alex, 1), (owner, 2)]]
    eid = a.call("POST", group + "/expenses", {
        "amount": 120, "description": "Dinner", "notes": "receipt 123",
        "payers": [{"member_id": owner, "amount": 80}, {"member_id": alex, "amount": 40}],
        "split_type": "shares", "participants": inputs})["id"]
    path = group + "/expenses/%d" % eid

    def read():
        return a.call("GET", group)["expenses"][0]

    before = read()
    a.call("PATCH", path, {"description": "Dinner receipt"})
    assert read() == dict(before, description="Dinner receipt")
    ok("renaming a weighted multi-payer bill preserves every payer, split input and note")
    a.call("PATCH", path, {"amount": 140}, expect=400)
    assert read() == dict(before, description="Dinner receipt")
    ok("an unbalanced multi-payer total is rejected without altering the ledger")
    a.call("PATCH", path, {"amount": 0.02, "paid_by": owner})
    tiny = read()
    assert tiny["participants"] == inputs
    assert {s["member_id"]: s["amount"] for s in tiny["splits"]} == {owner: 1, sam: 1}
    a.call("PATCH", path, {"amount": 120})
    assert read()["splits"] == before["splits"]
    ok("resizing a weighted bill retains zero-cent participants and the original rounding order")

    # Simulate the records present before Tab began storing split inputs.
    with sqlite3.connect(db_path) as db:
        db.execute("UPDATE expenses SET participants_json=NULL WHERE id=?", (eid,))
    legacy = read()
    assert {p["member_id"]: p["value"] for p in legacy["participants"]} == {owner: 2, alex: 1, sam: 1}
    a.call("PATCH", path, {"category": "food", "paid_by": alex})
    assert read()["splits"] == legacy["splits"] and read()["notes"] == "receipt 123"
    a.call("PATCH", path, {"amount": 80})
    assert {s["member_id"]: s["amount"] for s in read()["splits"]} == {owner: 4000, alex: 2000, sam: 2000}
    ok("older bills keep the booked cents on payer edits and reuse their proportions on amount edits")


def test_summary_identity(base):
    owner, friend = Client(base), Client(base)
    for client, name in [(owner, "summaryowner"), (friend, "summaryfriend")]:
        client.call("POST", "/api/signup", {"username": name, "password": "fixture-password"})
    for title, owner_paid in [("Dinner", True), ("Trip", False)]:
        gid = owner.call("POST", "/api/groups", {"name": title, "members": ["Sam"]})["id"]
        group = "/api/groups/%d" % gid
        detail = owner.call("GET", group)
        me, sam = [m["id"] for m in detail["members"]]
        owner.call("POST", group + "/expenses", {"description": "Lunch", "amount": 20,
                   "paid_by": me if owner_paid else sam, "participants": [{"member_id": me}, {"member_id": sam}]})
        gid = owner.call("POST", "/api/groups", {"name": title + " with friend"})["id"]
        group = "/api/groups/%d" % gid
        detail = owner.call("GET", group)
        me = detail["my_member_id"]
        friend.call("POST", "/api/groups/join", {"code": detail["invite_code"]})
        linked = next(m["id"] for m in owner.call("GET", group)["members"] if m["username"] == "summaryfriend")
        owner.call("PATCH", group + "/members/%d" % linked, {"name": "Sam" if owner_paid else "Sammy"})
        owner.call("POST", group + "/expenses", {"description": "Dinner", "amount": 40,
                   "paid_by": me, "participants": [{"member_id": me}, {"member_id": linked}]})
    summary = owner.call("GET", "/api/summary")
    guests = [(p["group_name"], p["amount"]) for p in summary["people"] if p["username"] is None]
    assert sorted(guests) == [("Dinner", 1000), ("Trip", -1000)], guests
    assert (summary["owed_to_me"], summary["owed_by_me"]) == (5000, 1000)
    ok("two same-name guests keep opposite balances in their own groups on the dashboard")
    linked = [p for p in summary["people"] if p["username"] == "summaryfriend"]
    assert len(linked) == 1 and linked[0]["amount"] == 4000, linked
    ok("one linked account aggregates across aliases and stays separate from a namesake guest")


def test_private_routing(base):
    owner, guest, observer = Client(base), Client(base), Client(base)
    users = ("routeowner", "routeguest", "routeobserver")
    for client, name in zip((owner, guest, observer), users):
        client.call("POST", "/api/signup", {"username": name, "password": "fixture-password"})

    def group(title):
        gid = owner.call("POST", "/api/groups", {"name": title, "members": ["Visitor", users[2]]})["id"]
        path = f"/api/groups/{gid}"
        detail = owner.call("GET", path)
        ids = [m["id"] for m in detail["members"]]
        observer.call("POST", "/api/groups/join", {"code": detail["invite_code"], "claim_member_id": ids[2]})
        return path, ids, detail["invite_code"]

    path, (a, b, c), code = group("Route fixture")
    bill = {"description": "Shared taxi", "amount": 10.01, "paid_by": a, "notes": "Test receipt",
            "split_type": "shares", "participants": [{"member_id": b, "value": 1}, {"member_id": a, "value": 1}]}
    result = owner.call("POST", path + "/expenses", dict(bill, expected_route="guest"))
    eid = result["id"]
    assert result["route"] == "guest" and observer.call("GET", path)["expenses"][0]["id"] == eid
    owner.call("POST", path + "/expenses", dict(bill, expected_route="private"), expect=409)
    assert not owner.call("GET", "/api/friends")["friends"]
    owner.call("POST", path + "/settlements", {"from_member": b, "to_member": a, "amount": 2})
    guest.call("POST", "/api/groups/join", {"code": code, "claim_member_id": b})
    assert guest.call("POST", "/api/groups/join", {"code": code})["already"]
    friends = owner.call("GET", "/api/friends")["friends"]
    assert len(friends) == 1 and friends[0]["username"] == users[1] and friends[0]["balance"] == 301
    pair_id = friends[0]["group_id"]
    pair = f"/api/groups/{pair_id}"
    detail = guest.call("GET", pair)
    mine = detail["my_member_id"]
    expense, = detail["expenses"]
    assert expense["id"] == eid and expense["notes"] == "Test receipt" and expense["participants"][0]["member_id"] == mine
    assert expense["amount"] == 1001 and expense["splits"] == [
        {"member_id": m["id"], "amount": 501 if m["id"] == mine else 500} for m in detail["members"]]
    assert detail["balances"][str(mine)] == -301 and len(detail["settlements"]) == 1
    src = observer.call("GET", path)
    assert not src["expenses"] and not src["settlements"] and all(v == 0 for v in src["balances"].values())
    observer.call("GET", pair, expect=404)
    assert not observer.call("GET", "/api/activity")["items"]
    ok("guest claims create one friendship and transfer the exact bill, rounding order and attributable payment")

    third_party = observer.call("POST", path + "/expenses", bill)
    assert third_party["route"] == "private" and third_party["group_id"] is None
    assert len(owner.call("GET", pair)["expenses"]) == 2
    observer.call("PATCH", path + f'/expenses/{third_party["id"]}', {"description": "No access"}, expect=404)
    result = owner.call("POST", path + "/expenses", dict(bill, paid_by=c))
    assert result["route"] == "group"
    result = owner.call("POST", path + "/expenses", dict(bill, amount=0.01, split_type="equal",
                       participants=[{"member_id": x} for x in (a, b, c)]))
    assert result["route"] == "group"
    result = owner.call("POST", path + "/expenses", dict(bill, paid_by=c,
                       participants=[{"member_id": a, "value": 1}]))
    assert result["route"] == "private"
    assert observer.call("GET", "/api/friends")["private_tabs"][0]["group_id"] == result["group_id"]
    assert observer.call("GET", "/api/friends")["friends"] == []
    ok("two linked people get a private tab, a third payer counts, and a zero-cent participant stays included")

    path, (a, b, c), code = group("Mixed payments")
    simple = {"description": "Guest bill", "amount": 12, "paid_by": a, "participants": [{"member_id": b}]}
    pending = owner.call("POST", path + "/expenses", simple)["id"]
    owner.call("POST", path + "/expenses", dict(simple, description="Group dinner",
               participants=[{"member_id": i} for i in (a, b, c)]))
    owner.call("POST", path + "/settlements", {"from_member": b, "to_member": a, "amount": 2})
    guest.call("POST", "/api/groups/join", {"code": code, "claim_member_id": b})
    src = guest.call("GET", path)
    assert pending in [e["id"] for e in src["expenses"]] and len(src["settlements"]) == 1
    assert len(owner.call("GET", "/api/friends")["friends"]) == 1
    ok("a group payment with multiple possible bills stays with its history and cannot charge the guest twice")

    gid = owner.call("POST", "/api/groups", {"name": "Two guests", "members": ["First", "Second"]})["id"]
    path = f"/api/groups/{gid}"
    detail = owner.call("GET", path)
    _, first, second = [m["id"] for m in detail["members"]]
    bill = {"description": "Two contributors", "amount": 10,
            "payers": [{"member_id": first, "amount": 7}, {"member_id": second, "amount": 3}],
            "participants": [{"member_id": first}, {"member_id": second}]}
    eid = owner.call("POST", path + "/expenses", bill)["id"]
    guest.call("POST", "/api/groups/join", {"code": detail["invite_code"], "claim_member_id": first})
    assert owner.call("GET", path)["expenses"][0]["id"] == eid
    observer.call("POST", "/api/groups/join", {"code": detail["invite_code"], "claim_member_id": second})
    assert owner.call("GET", path)["expenses"] == []
    friend = next(f for f in guest.call("GET", "/api/friends")["friends"] if f["username"] == users[2])
    expense, = guest.call("GET", f'/api/groups/{friend["group_id"]}')["expenses"]
    assert expense["id"] == eid and sorted(p["amount"] for p in expense["payers"]) == [300, 700]
    assert friend["balance"] == 200
    ok("two guests become friends only after both claims and retain both original payer credits")


def test_private_history(base, db_file):
    alice, bob, observer = Client(base), Client(base), Client(base)
    for client, user in ((alice, "historyalice"), (bob, "historybob"), (observer, "historythird")):
        client.call("POST", "/api/signup", {"username": user, "password": "fixture-password"})
    gid = alice.call("POST", "/api/groups", {"name": "House history"})["id"]
    group = f"/api/groups/{gid}"
    code = alice.call("GET", group)["invite_code"]
    bob.call("POST", "/api/groups/join", {"code": code})
    members = alice.call("GET", group)["members"]
    a, b = [m["id"] for m in members]
    eid = alice.call("POST", group + "/expenses", {"description": "Old fare", "amount": 10.01,
                     "paid_by": a, "participants": [{"member_id": b}, {"member_id": a}]})["id"]
    observer.call("POST", "/api/groups/join", {"code": code})
    alice.call("POST", "/api/friends/request", {"username": "historybob"})
    pid = bob.call("POST", "/api/friends/respond", {"username": "historyalice", "accept": True})["group_id"]
    pair = f"/api/groups/{pid}"
    target = {m["username"]: m["id"] for m in alice.call("GET", pair)["members"]}
    before = [c.call("GET", "/api/summary") for c in (alice, bob, observer)]
    with sqlite3.connect(db_file) as db:
        mapping = {m["id"]: target[m["username"]] for m in members}
        db.execute("INSERT INTO private_expense_history VALUES (?,?,?)", (eid, pid, json.dumps(mapping)))
    assert [c.call("GET", "/api/summary") for c in (alice, bob, observer)] == before
    assert observer.call("GET", group)["expenses"] == [] and not observer.call("GET", "/api/activity")["items"]
    entry, = bob.call("GET", "/api/activity")["items"]
    assert entry["group_id"] == pid and entry["id"] == eid
    detail = alice.call("GET", pair)
    bill, = detail["expenses"]
    assert bill["settlement_group"] == "House history" and bill["amount"] == 1001
    assert bill["participants"][0]["member_id"] == target["historybob"] and not any(detail["balances"].values())
    for verb in ("PATCH", "DELETE"):
        observer.call(verb, group + f"/expenses/{eid}", {}, expect=404)
    alice.call("PATCH", pair + f"/expenses/{eid}", {"paid_by": target["historybob"], "amount": 12})
    assert alice.call("GET", group)["balances"][str(a)] == -600
    assert not any(alice.call("GET", pair)["balances"].values())
    bob.call("DELETE", pair + f"/expenses/{eid}")
    assert not any(alice.call("GET", group)["balances"].values())
    assert not alice.call("GET", group)["settles_private_history"]
    ok("historical private bills appear once, only to their pair, and edits and payments balance in the original group")


def test_friends(base):
    """Friendship, and the private two-person ledger it creates."""
    a, b, c = Client(base), Client(base), Client(base)
    for name in ("amit", "neha", "rohan"):
        Client(base).call("POST", "/api/signup", {"username": name, "password": "hunter2hunter2"})
    for client, name in ((a, "amit"), (b, "neha"), (c, "rohan")):
        client.call("POST", "/api/login", {"username": name, "password": "hunter2hunter2"})

    a.call("POST", "/api/friends/request", {"username": "ghost"}, expect=400)
    a.call("POST", "/api/friends/request", {"username": "amit"}, expect=400)
    ok("you can't befriend a nonexistent account, or yourself")

    a.call("POST", "/api/friends/request", {"username": "neha"})
    assert a.call("GET", "/api/friends")["outgoing"][0]["username"] == "neha"
    assert b.call("GET", "/api/friends")["incoming"][0]["username"] == "amit"
    assert a.call("GET", "/api/friends")["friends"] == []
    ok("a request shows on both sides and shares nothing until it's accepted")

    a.call("POST", "/api/friends/request", {"username": "neha"}, expect=400)
    a.call("POST", "/api/friends/respond", {"username": "neha", "accept": True}, expect=400)
    ok("asking twice, or accepting your own request, is refused")

    gid = b.call("POST", "/api/friends/respond",
                 {"username": "amit", "accept": True})["group_id"]
    both = [a.call("GET", "/api/friends")["friends"], b.call("GET", "/api/friends")["friends"]]
    assert all(len(f) == 1 and f[0]["group_id"] == gid for f in both)
    ok("accepting creates one shared ledger both of them see")

    assert a.call("GET", "/api/groups")["groups"] == []
    ok("the friend ledger stays out of the group list")

    detail = a.call("GET", "/api/groups/%d" % gid)
    assert detail["kind"] == "pair" and len(detail["members"]) == 2
    mine = [m["id"] for m in detail["members"] if m["username"] == "amit"][0]
    theirs = [m["id"] for m in detail["members"] if m["username"] == "neha"][0]
    a.call("POST", "/api/groups/%d/expenses" % gid, {
        "description": "Lunch", "amount": 800, "paid_by": mine, "split_type": "equal",
        "participants": [{"member_id": mine}, {"member_id": theirs}]})
    assert b.call("GET", "/api/friends")["friends"][0]["balance"] == -40000
    ok("an expense added to a friendship splits and shows on both balances")

    c.call("GET", "/api/groups/%d" % gid, expect=404)
    c.call("POST", "/api/groups/preview", {"code": detail["invite_code"]}, expect=400)
    c.call("POST", "/api/groups/join", {"code": detail["invite_code"]}, expect=400)
    ok("a third party can't read or join a friend ledger, even holding its code")

    a.call("POST", "/api/groups/%d/members" % gid, {"name": "Sam"}, expect=400)
    a.call("DELETE", "/api/groups/%d/members/%d" % (gid, theirs), expect=400)
    a.call("DELETE", "/api/groups/%d" % gid, expect=400)
    ok("a pair ledger can't gain people, lose people, or be deleted")

    a.call("POST", "/api/friends/remove", {"username": "neha"}, expect=400)
    ok("unfriending is refused while the balance isn't zero")

    plan = a.call("GET", "/api/groups/%d" % gid)["settle_up"]
    a.call("POST", "/api/groups/%d/settlements" % gid, {
        "from_member": plan[0]["from"], "to_member": plan[0]["to"],
        "amount": plan[0]["amount"] / 100})
    a.call("POST", "/api/friends/remove", {"username": "neha"})
    assert a.call("GET", "/api/friends")["friends"] == []
    a.call("GET", "/api/groups/%d" % gid)      # archived, not destroyed
    ok("once settled they can be removed, and the history is kept")

    a.call("POST", "/api/friends/request", {"username": "neha"})
    b.call("POST", "/api/friends/respond", {"username": "amit", "accept": True})
    assert a.call("GET", "/api/friends")["friends"][0]["group_id"] == gid
    ok("adding them again brings the same ledger back, not an empty one")

    b.call("POST", "/api/friends/request", {"username": "rohan"})
    assert c.call("POST", "/api/friends/request",
                  {"username": "neha"})["status"] == "accepted"
    ok("asking back someone who already asked you counts as accepting")

    a.call("POST", "/api/friends/request", {"username": "rohan"})
    c.call("POST", "/api/friends/respond", {"username": "amit", "accept": False})
    assert c.call("GET", "/api/friends")["incoming"] == []
    ok("declining clears the request")

    gid2 = a.call("POST", "/api/groups", {"name": "Flat", "currency": "USD"})["id"]
    a.call("POST", "/api/groups/%d/members" % gid2, {"username": "rohan"}, expect=400)
    ok("a non-friend can't be added to a group by account")
    a.call("POST", "/api/groups/%d/members" % gid2, {"username": "neha"})
    assert any(g["id"] == gid2 for g in b.call("GET", "/api/groups")["groups"])
    ok("a friend can be, linked to their account and visible to them at once")


def main():
    tmp = tempfile.mkdtemp(prefix="tab-test-")
    port = free_port()
    env = dict(os.environ, PORT=str(port), TAB_HOST="127.0.0.1",
               TAB_DB=os.path.join(tmp, "test.db"),
               TAB_USERS=os.path.join(tmp, "users.json"),
               # the suite makes more accounts from one address than a person
               # would; the limiter itself is exercised separately
               TAB_SIGNUP_LIMIT="100")
    proc = subprocess.Popen([sys.executable, os.path.join(HERE, "server.py")], env=env,
                            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    base = "http://127.0.0.1:%d" % port
    try:
        for _ in range(100):
            if proc.poll() is not None:
                raise SystemExit("server exited: " + proc.stderr.read().decode())
            try:
                urllib.request.urlopen(base + "/api/me", timeout=1)
            except urllib.error.HTTPError:
                break          # 401 means it's up and answering
            except Exception:
                time.sleep(0.1)
        else:
            raise SystemExit("server never came up")

        print("unit:")
        test_rounding()
        test_simplify()
        test_push_crypto()
        test_push_events()
        print("pwa:")
        test_pwa(base)
        print("theme:")
        test_theme(base)
        test_activity(base)
        print("legal:")
        test_legal(base)
        test_push_api(base)
        test_no_install_button(base)
        print("account:")
        test_delete_account(base)
        print("hostile input:")
        test_hostile_input(base)
        test_pair_archive_consistency(base)
        print("http:")
        test_http(base)
        print("friends:")
        test_friends(base)
        test_private_routing(base)
        test_private_history(base, env["TAB_DB"])
        test_expense_edits(base, env["TAB_DB"])
        test_summary_identity(base)
    finally:
        proc.terminate()
        proc.wait(timeout=5)
    print("\n%d checks passed" % PASSED)


if __name__ == "__main__":
    main()
