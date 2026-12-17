#!/usr/bin/env python3
"""tab - self-hosted shared-expense tracker (standard library only).

A Splitwise alternative. You make a group, add the people in it, log who paid
for what, and tab works out who owes whom. Amounts are split equally, by exact
amount, by percentage or by shares, and a group can be settled up with the
fewest possible payments.

Two kinds of "person" exist here, and the distinction matters:

  * an *account* is a login (username + password), stored in users.json
  * a *member* is a name inside one group, stored in the database

A member may or may not be linked to an account. That split is deliberate: you
should be able to add your flatmate to a group and start splitting rent the
same minute, without waiting for them to sign up. If they do sign up later they
join the group with its invite code and claim their existing member row, which
keeps all the history already logged against that name.

Run:
    python server.py

Configure with environment variables:
    PORT      port to listen on   (default: 8770)
    TAB_HOST  bind address        (default: 127.0.0.1)
    TAB_DB    database file       (default: tab.db next to this file)
    TAB_USERS accounts file       (default: users.json next to this file)

Storage layout (both next to this file):
    users.json   {username: {salt, hash}}  - accounts, same format as wire/glyph
    tab.db       SQLite - groups, members, expenses, settlements
"""

import hashlib
import hmac
import json
import math
import os
import queue
import re
import secrets
import sqlite3
import threading
import time
from collections import Counter
from datetime import date, datetime, timezone
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

import push

HERE = os.path.dirname(os.path.abspath(__file__))
HOST = os.environ.get("TAB_HOST", "127.0.0.1")
PORT = int(os.environ.get("PORT", "8770"))
DB_FILE = os.environ.get("TAB_DB", os.path.join(HERE, "tab.db"))

# --- accounts ---------------------------------------------------------
# Same scheme as the neighbouring apps (wire, glyph): PBKDF2 hashes in a JSON
# file, sessions in memory. Sessions being in memory means a restart logs
# everyone out, which is a fine trade for having no external session store.
USERS_FILE = os.environ.get("TAB_USERS", os.path.join(HERE, "users.json"))
USERS_LOCK = threading.Lock()
USERNAME_RE = re.compile(r"^[a-z0-9_-]{3,20}$")
RESERVED_USERNAMES = {"api", "login", "signup", "static", "index", "assets"}

SESSION_COOKIE = "tab_session"
SESSION_TTL = 60 * 60 * 24 * 30  # 30 days
PBKDF2_ITERATIONS = 200_000
MAX_BODY_SIZE = 1024 * 1024
LOCKOUT_THRESHOLD = 8       # failed logins from one IP before it's locked out
LOCKOUT_SECONDS = 300
# Open signup with no email verification, so this is the main brake on scripted
# mass account creation. Configurable because the test suite legitimately makes
# more accounts than a person ever would from one address.
SIGNUP_MAX_PER_HOUR = int(os.environ.get("TAB_SIGNUP_LIMIT", "5"))

SESSIONS = {}
SESSIONS_LOCK = threading.Lock()
FAILED = {}
FAILED_LOCK = threading.Lock()
SIGNUPS = {}
SIGNUPS_LOCK = threading.Lock()
PUSH_QUEUE = queue.Queue()
DAILY_HOUR_UTC = int(os.environ.get("TAB_DAILY_HOUR_UTC", "9"))

# --- money ------------------------------------------------------------
# Every amount in tab is an integer number of cents.
# Nothing anywhere holds money in a float: 0.1 + 0.2 != 0.3 is funny in a REPL
# and not funny at all when it is six people's rent.
MAX_AMOUNT = 10 ** 11  # ~1 billion major units - a sanity ceiling, not a real limit

# tab is US dollars only. The column and the per-group field stay in the model
# so the wire format and the templates don't have to change shape, but there is
# exactly one currency to pick and no way to pick another one.
CURRENCIES = {"USD": "$"}
DEFAULT_CURRENCY = "USD"

CATEGORIES = [
    "general", "food", "groceries", "rent", "utilities", "transport",
    "travel", "entertainment", "shopping", "health", "gifts",
]

SPLIT_TYPES = {"equal", "exact", "percent", "shares"}


def valid_username(name):
    return bool(USERNAME_RE.match(name or "")) and name not in RESERVED_USERNAMES


def _hash_password(password, salt=None):
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS)
    return salt, digest


def load_users():
    if not os.path.exists(USERS_FILE):
        return {}
    with open(USERS_FILE, encoding="utf-8") as f:
        return json.load(f)


def save_users(users):
    # write-then-rename so a crash mid-write can't truncate the one file holding
    # every account's credentials - os.replace is atomic on POSIX
    tmp = USERS_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(users, f)
    os.replace(tmp, USERS_FILE)


def create_user(username, password):
    """Returns False if the username is already taken."""
    salt, digest = _hash_password(password)
    with USERS_LOCK:
        users = load_users()
        if username in users:
            return False
        users[username] = {"salt": salt.hex(), "hash": digest.hex()}
        save_users(users)
    return True


def check_user_password(username, password):
    entry = load_users().get(username)
    if not entry:
        return False
    _, digest = _hash_password(password, bytes.fromhex(entry["salt"]))
    # compare_digest, not ==, so a wrong guess can't be timed to leak a prefix match
    return hmac.compare_digest(digest.hex(), entry["hash"])


def new_session(username):
    token = secrets.token_hex(32)
    with SESSIONS_LOCK:
        SESSIONS[token] = {"user": username, "expiry": time.time() + SESSION_TTL}
    return token


def session_user(token):
    if not token:
        return None
    with SESSIONS_LOCK:
        entry = SESSIONS.get(token)
        if not entry:
            return None
        if entry["expiry"] < time.time():
            del SESSIONS[token]
            return None
        return entry["user"]


def drop_session(token):
    with SESSIONS_LOCK:
        SESSIONS.pop(token, None)


def drop_user_sessions(username):
    """Every session this account has, not just the one that asked - deleting an
    account on your phone shouldn't leave it logged in on a laptop."""
    with SESSIONS_LOCK:
        for token in [t for t, s in SESSIONS.items() if s["user"] == username]:
            del SESSIONS[token]


def delete_user_record(username):
    with USERS_LOCK:
        users = load_users()
        users.pop(username, None)
        save_users(users)


def note_failure(ip):
    with FAILED_LOCK:
        count, _ = FAILED.get(ip, (0, 0))
        count += 1
        until = time.time() + LOCKOUT_SECONDS if count >= LOCKOUT_THRESHOLD else 0
        FAILED[ip] = (count, until)


def clear_failures(ip):
    with FAILED_LOCK:
        FAILED.pop(ip, None)


def is_locked(ip):
    with FAILED_LOCK:
        count, until = FAILED.get(ip, (0, 0))
        if until and until > time.time():
            return True
        if until:
            FAILED.pop(ip, None)
        return False


def signup_allowed(ip):
    now = time.time()
    with SIGNUPS_LOCK:
        stamps = [t for t in SIGNUPS.get(ip, []) if now - t < 3600]
        if len(stamps) >= SIGNUP_MAX_PER_HOUR:
            SIGNUPS[ip] = stamps
            return False
        stamps.append(now)
        SIGNUPS[ip] = stamps
        return True


# --- database ---------------------------------------------------------
SCHEMA = """
CREATE TABLE IF NOT EXISTS groups (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    name        TEXT    NOT NULL,
    currency    TEXT    NOT NULL DEFAULT 'USD',
    invite_code TEXT    NOT NULL UNIQUE,
    created_by  TEXT    NOT NULL,
    created_at  TEXT    NOT NULL,
    archived    INTEGER NOT NULL DEFAULT 0,
    -- 'group' is one you made and named; 'pair' is the private two-person
    -- ledger behind a friendship. A pair is a real group underneath - same
    -- expenses, same shares, same settle-up maths - it just never appears in
    -- the group list and has no invite code anyone is meant to use. Modelling
    -- it this way means friend-to-friend expenses reuse every line of the
    -- splitting and balance code instead of growing a parallel copy of it.
    kind        TEXT    NOT NULL DEFAULT 'group'
);

CREATE TABLE IF NOT EXISTS analytics_name_categories (
    group_id INTEGER NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    name_key TEXT NOT NULL,
    category TEXT NOT NULL,
    PRIMARY KEY (group_id, name_key)
);

CREATE TABLE IF NOT EXISTS members (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    group_id INTEGER NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    name     TEXT    NOT NULL,
    -- NULL until a real account claims this member. Two members in the same
    -- group can never share an account, hence the partial unique index below.
    username TEXT,
    joined_at TEXT   NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_members_group ON members(group_id);
CREATE INDEX IF NOT EXISTS idx_members_user  ON members(username);
CREATE UNIQUE INDEX IF NOT EXISTS idx_members_group_user
    ON members(group_id, username) WHERE username IS NOT NULL;

CREATE TABLE IF NOT EXISTS expenses (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    group_id    INTEGER NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    description TEXT    NOT NULL,
    amount      INTEGER NOT NULL,          -- minor units, always > 0
    category    TEXT    NOT NULL DEFAULT 'general',
    split_type  TEXT    NOT NULL DEFAULT 'equal',
    participants_json TEXT,                -- ordered split inputs, NULL on older bills
    spent_on    TEXT    NOT NULL,          -- YYYY-MM-DD, the day it happened
    notes       TEXT    NOT NULL DEFAULT '',
    created_by  TEXT    NOT NULL,
    created_at  TEXT    NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_expenses_group ON expenses(group_id, spent_on DESC, id DESC);

-- One row per member per expense. Holding paid and owed side by side (rather
-- than a single payer column) is what lets one expense have several payers -
-- three people chipping in for one dinner bill is one expense, not three.
CREATE TABLE IF NOT EXISTS shares (
    expense_id INTEGER NOT NULL REFERENCES expenses(id) ON DELETE CASCADE,
    member_id  INTEGER NOT NULL REFERENCES members(id) ON DELETE CASCADE,
    paid       INTEGER NOT NULL DEFAULT 0,
    owed       INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (expense_id, member_id)
);

CREATE TABLE IF NOT EXISTS settlements (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    group_id    INTEGER NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    from_member INTEGER NOT NULL REFERENCES members(id) ON DELETE CASCADE,
    to_member   INTEGER NOT NULL REFERENCES members(id) ON DELETE CASCADE,
    amount      INTEGER NOT NULL,
    note        TEXT    NOT NULL DEFAULT '',
    settled_on  TEXT    NOT NULL,
    created_by  TEXT    NOT NULL,
    created_at  TEXT    NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_settlements_group ON settlements(group_id, id DESC);
CREATE TABLE IF NOT EXISTS pending_private_expenses (
    expense_id INTEGER PRIMARY KEY REFERENCES expenses(id) ON DELETE CASCADE,
    first_member INTEGER NOT NULL REFERENCES members(id) ON DELETE CASCADE,
    second_member INTEGER NOT NULL REFERENCES members(id) ON DELETE CASCADE,
    last_settlement INTEGER NOT NULL
);

-- A historical bill can appear in a private tab while its original group
-- continues to settle it. Each expense has exactly one history location.
CREATE TABLE IF NOT EXISTS private_expense_history (
    expense_id INTEGER PRIMARY KEY REFERENCES expenses(id) ON DELETE CASCADE,
    private_group_id INTEGER NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    member_map TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_private_history_group ON private_expense_history(private_group_id);
CREATE VIEW IF NOT EXISTS expense_history AS
    SELECT e.*, COALESCE(h.private_group_id, e.group_id) AS history_group_id,
           h.member_map, CASE WHEN h.expense_id IS NOT NULL THEN g.name END AS settlement_group
    FROM expenses e LEFT JOIN private_expense_history h ON h.expense_id=e.id
    JOIN groups g ON g.id=e.group_id;

-- Direct friend requests need acceptance. Claiming a guest identity with
-- a pending two-person group expense also connects the two accounts.
CREATE TABLE IF NOT EXISTS friendships (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    -- the pair stored in sorted order, so (a,b) and (b,a) are the same row and
    -- the unique index below makes a duplicate or reciprocal request impossible
    user_a       TEXT    NOT NULL,
    user_b       TEXT    NOT NULL,
    requested_by TEXT    NOT NULL,
    status       TEXT    NOT NULL DEFAULT 'pending',   -- pending | accepted
    group_id     INTEGER REFERENCES groups(id),        -- the pair ledger, once accepted
    created_at   TEXT    NOT NULL,
    responded_at TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_friend_pair ON friendships(user_a, user_b);

CREATE TABLE IF NOT EXISTS push_settings (
    name TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS push_subscriptions (
    endpoint TEXT PRIMARY KEY,
    username TEXT NOT NULL,
    p256dh TEXT NOT NULL,
    auth TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_push_user ON push_subscriptions(username);
CREATE TABLE IF NOT EXISTS push_daily_sent (
    endpoint TEXT NOT NULL REFERENCES push_subscriptions(endpoint) ON DELETE CASCADE,
    day TEXT NOT NULL,
    PRIMARY KEY (endpoint, day)
);
"""


def migrate(conn):
    """Bring an existing database up to the current schema.

    tab is already running with real data, so new columns get added in place
    rather than by recreating tables - CREATE TABLE IF NOT EXISTS silently does
    nothing for a table that already exists, which would leave old databases
    missing the column and failing at query time.
    """
    columns = {row["name"] for row in conn.execute("PRAGMA table_info(groups)")}
    if "kind" not in columns:
        conn.execute("ALTER TABLE groups ADD COLUMN kind TEXT NOT NULL DEFAULT 'group'")
    if "participants_json" not in {r["name"] for r in conn.execute("PRAGMA table_info(expenses)")}:
        conn.execute("ALTER TABLE expenses ADD COLUMN participants_json TEXT")

    # tab used to offer fifteen currencies. Groups created back then still carry
    # whatever they were set to, and a code that is no longer in CURRENCIES would
    # be drawn as its own bare code instead of a symbol - so move them all across.
    # Only the label changes: every amount was already stored as minor units and
    # no figure is converted or rescaled here.
    conn.execute("UPDATE groups SET currency = 'USD' WHERE currency != 'USD'")

    if not conn.execute("SELECT 1 FROM push_settings WHERE name = 'vapid_private'").fetchone():
        conn.execute("INSERT INTO push_settings VALUES ('vapid_private', ?)",
                     (push.new_vapid_key(),))


def connect():
    conn = sqlite3.connect(DB_FILE, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db():
    conn = connect()
    with conn:
        # WAL so a reader (someone loading a group) never blocks a writer
        # (someone adding an expense at the same moment)
        conn.execute("PRAGMA journal_mode = WAL")
        conn.executescript(SCHEMA)
        migrate(conn)
    conn.close()


def now_iso():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def queue_push_for_group(conn, group_id, actor, description, amount):
    group = conn.execute("SELECT name FROM groups WHERE id = ?", (group_id,)).fetchone()
    if not group:
        return
    users = [r["username"] for r in conn.execute(
        "SELECT DISTINCT username FROM members WHERE group_id = ? AND username IS NOT NULL AND username != ?",
        (group_id, actor))]
    body = "%s added %s for %s in %s" % (actor, fmt_minor(amount), description, group["name"])
    payload = {"title": "New tab expense", "body": body[:240], "url": "/g/%d" % group_id}
    for user in users:
        for row in conn.execute("SELECT endpoint FROM push_subscriptions WHERE username = ?", (user,)):
            PUSH_QUEUE.put((row["endpoint"], payload, None))


def push_worker():
    while True:
        endpoint, payload, day = PUSH_QUEUE.get()
        try:
            conn = connect()
            try:
                row = conn.execute("SELECT * FROM push_subscriptions WHERE endpoint = ?", (endpoint,)).fetchone()
                if row:
                    key = conn.execute("SELECT value FROM push_settings WHERE name = 'vapid_private'").fetchone()[0]
                    status = push.send(row, payload, key)
                    with conn:
                        if status in (404, 410):
                            conn.execute("DELETE FROM push_subscriptions WHERE endpoint = ?", (endpoint,))
                        elif 200 <= status < 300 and day:
                            conn.execute("INSERT OR IGNORE INTO push_daily_sent VALUES (?, ?)", (endpoint, day))
            finally:
                conn.close()
        except Exception:
            import traceback
            traceback.print_exc()
        finally:
            PUSH_QUEUE.task_done()


def queue_daily_pushes(day):
    conn = connect()
    try:
        for row in conn.execute("""SELECT s.endpoint, s.username FROM push_subscriptions s
            WHERE NOT EXISTS (SELECT 1 FROM push_daily_sent d
                              WHERE d.endpoint = s.endpoint AND d.day = ?)""", (day,)):
            owe = due = 0
            for member in conn.execute("""SELECT m.id, m.group_id FROM members m
                JOIN groups g ON g.id = m.group_id
                WHERE m.username = ? AND g.archived = 0""", (row["username"],)):
                balance = balances_for(conn, member["group_id"])[member["id"]]
                owe += max(0, -balance)
                due += max(0, balance)
            if owe or due:
                payload = {"title": "Your tab today",
                           "body": "You owe %s · Owed to you %s" % (fmt_minor(owe), fmt_minor(due)),
                           "url": "/"}
                PUSH_QUEUE.put((row["endpoint"], payload, day))
    finally:
        conn.close()


def daily_push_loop():
    last_day = None
    while True:
        now = datetime.now(timezone.utc)
        day = now.date().isoformat()
        if now.hour >= DAILY_HOUR_UTC and day != last_day:
            try:
                queue_daily_pushes(day)
                last_day = day
            except Exception:
                import traceback
                traceback.print_exc()
        time.sleep(60)


# --- split maths ------------------------------------------------------
def split_by_weights(total, weights):
    """Split `total` minor units across `weights`, losing nothing to rounding.

    Largest-remainder: give everyone their floor, then hand the leftover units
    out one at a time to whoever was rounded down hardest. The result always
    sums to exactly `total`, which is the whole point - a 100-unit bill split
    three ways has to come out 34/33/33, never 33/33/33 with a unit missing.
    """
    n = len(weights)
    if n == 0:
        return []
    pool = sum(weights)
    if pool <= 0:
        # No usable weights - fall back to an even split so we still balance.
        weights = [1] * n
        pool = n

    sign = -1 if total < 0 else 1
    total = abs(total)

    quotients = [divmod(total * w, pool) for w in weights]
    out = [whole for whole, _ in quotients]
    leftover = total - sum(out)
    # Biggest fractional part first; index as a tiebreak keeps it deterministic.
    order = sorted(range(n), key=lambda i: (-quotients[i][1], i))
    for i in order[:leftover]:
        out[i] += 1
    return [v * sign for v in out]


def compute_owed(total, split_type, participants):
    """Work out what each participant owes for one expense.

    `participants` is a list of {member_id, value}, where value means amount /
    percent / share count depending on split_type (and is ignored for equal).
    Returns {member_id: owed} or raises ApiError.
    """
    if not participants:
        raise ApiError("Pick at least one person to split between")
    ids = [p["member_id"] for p in participants]
    if len(set(ids)) != len(ids):
        raise ApiError("The same person is listed twice in the split")

    if split_type == "equal":
        amounts = split_by_weights(total, [1] * len(ids))
    elif split_type == "exact":
        amounts = [to_minor(p.get("value")) for p in participants]
        if any(a < 0 for a in amounts):
            raise ApiError("Exact amounts can't be negative")
        if sum(amounts) != total:
            raise ApiError(
                "Split amounts add up to %s, but the expense is %s"
                % (fmt_minor(sum(amounts)), fmt_minor(total))
            )
    elif split_type == "percent":
        pct = [round(as_number(p.get("value")) * 100) for p in participants]  # basis points
        if any(v < 0 for v in pct):
            raise ApiError("Percentages can't be negative")
        if sum(pct) != 10000:
            raise ApiError("Percentages add up to %.2f%%, not 100%%" % (sum(pct) / 100))
        amounts = split_by_weights(total, pct)
    elif split_type == "shares":
        shares = [as_number(p.get("value")) for p in participants]
        if any(v < 0 for v in shares):
            raise ApiError("Shares can't be negative")
        if sum(shares) <= 0:
            raise ApiError("Give at least one person a share above zero")
        amounts = split_by_weights(total, [int(round(v * 1000)) for v in shares])
    else:
        raise ApiError("Unknown split type %r" % split_type)

    return dict(zip(ids, amounts))


def balances_for(conn, group_id):
    """Net position of every member: positive = owed money, negative = owes.

    Expenses move money by (what you paid - what you owed). A settlement is the
    money actually changing hands afterwards, so paying someone pushes your own
    balance up toward zero and theirs down.
    """
    net = {}
    for row in conn.execute(
        "SELECT m.id FROM members m WHERE m.group_id = ?", (group_id,)
    ):
        net[row["id"]] = 0

    for row in conn.execute(
        """SELECT s.member_id, SUM(s.paid) AS paid, SUM(s.owed) AS owed
             FROM shares s JOIN expenses e ON e.id = s.expense_id
            WHERE e.group_id = ? GROUP BY s.member_id""",
        (group_id,),
    ):
        if row["member_id"] in net:
            net[row["member_id"]] += (row["paid"] or 0) - (row["owed"] or 0)

    for row in conn.execute(
        "SELECT from_member, to_member, amount FROM settlements WHERE group_id = ?",
        (group_id,),
    ):
        if row["from_member"] in net:
            net[row["from_member"]] += row["amount"]
        if row["to_member"] in net:
            net[row["to_member"]] -= row["amount"]
    return net


def simplify(net):
    """Turn a set of balances into the shortest list of payments that clears it.

    Greedy: the person owing most pays the person owed most, repeat. With n
    people involved this always lands in at most n-1 payments - so a group of
    five settles in four transfers instead of everyone paying everyone.
    """
    debtors = sorted(((-v, k) for k, v in net.items() if v < 0), reverse=True)
    creditors = sorted(((v, k) for k, v in net.items() if v > 0), reverse=True)
    payments = []
    i = j = 0
    while i < len(debtors) and j < len(creditors):
        owe, debtor = debtors[i]
        due, creditor = creditors[j]
        amount = min(owe, due)
        if amount > 0:
            payments.append({"from": debtor, "to": creditor, "amount": amount})
        owe -= amount
        due -= amount
        if owe == 0:
            i += 1
        else:
            debtors[i] = (owe, debtor)
        if due == 0:
            j += 1
        else:
            creditors[j] = (due, creditor)
    return payments


# --- input helpers ----------------------------------------------------
class ApiError(Exception):
    """Something the caller got wrong - turns into a 400 with this message."""

    def __init__(self, message, status=400):
        super().__init__(message)
        self.message = message
        self.status = status


def as_number(value):
    if isinstance(value, bool) or not isinstance(value, (int, float, str)):
        raise ApiError("Expected a number, got %r" % (value,))
    try:
        n = float(value)
    except (TypeError, ValueError):
        raise ApiError("%r isn't a number" % (value,))
    if n != n or n in (float("inf"), float("-inf")):
        raise ApiError("That isn't a usable number")
    return n


def to_minor(value):
    """Major units in (12.34), minor units out (1234)."""
    n = as_number(value)
    if abs(n) > MAX_AMOUNT / 100:
        raise ApiError("That amount is too large")
    return int(round(n * 100))


def fmt_minor(cents):
    sign = "-" if cents < 0 else ""
    whole, fraction = divmod(abs(cents), 100)
    return "%s%d.%02d" % (sign, whole, fraction)


def want_str(data, key, max_len=200, required=True, default=""):
    value = data.get(key, default)
    if value is None:
        value = default
    if not isinstance(value, str):
        raise ApiError("%s must be text" % key)
    value = value.strip()
    if required and not value:
        raise ApiError("%s can't be empty" % key)
    if len(value) > max_len:
        raise ApiError("%s is too long (max %d characters)" % (key, max_len))
    # A lone surrogate (\ud800) survives JSON parsing but can't be encoded to
    # UTF-8, so SQLite raises halfway through the INSERT and a bad request comes
    # back as a 500. Catch it here, where it's still just invalid input.
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        raise ApiError("%s contains characters that aren't valid text" % key)
    # Control characters have no business in a name or a description, and a
    # stray NUL in particular truncates strings in anything downstream that
    # goes through C.
    if any(ch < " " and ch not in "\n\t" or ch == "\x7f" for ch in value):
        raise ApiError("%s contains control characters" % key)
    return value


def want_obj(item, what):
    """One element of a list that has to be a JSON object.

    Without this, `participants: [null]` or `[[]]` reaches .get() and raises
    AttributeError - a 500 for what is plainly a malformed request.
    """
    if not isinstance(item, dict):
        raise ApiError("Each %s has to be an object" % what)
    return item


def want_date(data, key):
    value = (data.get(key) or "").strip() if isinstance(data.get(key), str) else ""
    if not value:
        return date.today().isoformat()
    try:
        return date.fromisoformat(value).isoformat()
    except ValueError:
        raise ApiError("%s must be a date like 2026-07-28" % key)


def want_int_id(data, key):
    value = data.get(key)
    if isinstance(value, bool) or not isinstance(value, (int, str)):
        raise ApiError("%s is missing" % key)
    try:
        return int(value)
    except (TypeError, ValueError):
        raise ApiError("%s must be an id" % key)


# --- group access -----------------------------------------------------
def group_for_user(conn, group_id, username):
    """The group row, but only if this account is a member of it.

    Every group endpoint goes through here. Group ids are sequential, so
    without this check anyone logged in could read anyone else's group by
    guessing a number.
    """
    row = conn.execute("SELECT * FROM groups WHERE id = ?", (group_id,)).fetchone()
    if not row:
        raise ApiError("Group not found", 404)
    member = conn.execute(
        "SELECT id FROM members WHERE group_id = ? AND username = ?", (group_id, username)
    ).fetchone()
    if not member:
        raise ApiError("Group not found", 404)  # not 403: don't confirm it exists
    return row, member["id"]


def member_ids_in(conn, group_id):
    return {r["id"] for r in conn.execute(
        "SELECT id FROM members WHERE group_id = ?", (group_id,))}


def new_invite_code():
    # Unambiguous alphabet: no O/0, no I/1/L, so a code read aloud or copied off
    # a screen doesn't come back wrong.
    alphabet = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"
    return "".join(secrets.choice(alphabet) for _ in range(8))


# --- friends ----------------------------------------------------------
def pair_key(one, other):
    """The two usernames in sorted order - the canonical form of a friendship."""
    return tuple(sorted([one, other]))


def friendship_between(conn, one, other):
    a, b = pair_key(one, other)
    return conn.execute(
        "SELECT * FROM friendships WHERE user_a = ? AND user_b = ?", (a, b)).fetchone()


def are_friends(conn, one, other):
    row = friendship_between(conn, one, other)
    return bool(row and row["status"] == "accepted")


def friend_names(conn, username):
    """Everyone this account is actually friends with."""
    out = set()
    for row in conn.execute(
        "SELECT user_a, user_b FROM friendships WHERE status = 'accepted' "
        "AND (user_a = ? OR user_b = ?)", (username, username)):
        out.add(row["user_b"] if row["user_a"] == username else row["user_a"])
    return out


def ensure_pair_group(conn, one, other):
    """The two-person ledger for a friendship, made on demand.

    Created when the friendship is accepted rather than when the first expense
    is added, so both sides see the same ledger from the same moment. If they
    unfriend and later make up, the old (archived) ledger is reused so the
    history they already had together comes back with it.
    """
    row = friendship_between(conn, one, other)
    if row and row["group_id"]:
        conn.execute("UPDATE groups SET archived = 0 WHERE id = ?", (row["group_id"],))
        return row["group_id"]

    a, b = pair_key(one, other)
    # Unfriending deletes the friendship row, so after a fall-out and make-up
    # there's no group_id left to follow back. Look the ledger up by who is in
    # it instead - that survives the row going away, and is what makes "your
    # history comes back" true rather than just intended.
    old = conn.execute(
        """SELECT g.id FROM groups g
            WHERE g.kind = 'pair'
              AND (SELECT COUNT(*) FROM members m WHERE m.group_id = g.id) = 2
              AND EXISTS (SELECT 1 FROM members m WHERE m.group_id = g.id AND m.username = ?)
              AND EXISTS (SELECT 1 FROM members m WHERE m.group_id = g.id AND m.username = ?)
            LIMIT 1""",
        (a, b)).fetchone()
    if old:
        conn.execute("UPDATE groups SET archived = 0 WHERE id = ?", (old["id"],))
        return old["id"]

    for _ in range(5):
        code = new_invite_code()
        try:
            cur = conn.execute(
                """INSERT INTO groups (name, currency, invite_code, created_by, created_at, kind)
                   VALUES (?,?,?,?,?,'pair')""",
                ("%s & %s" % (a, b), DEFAULT_CURRENCY, code, a, now_iso()))
            break
        except sqlite3.IntegrityError:
            continue
    else:
        raise ApiError("Couldn't start that ledger, try again", 500)

    group_id = cur.lastrowid
    for name in (a, b):
        conn.execute(
            "INSERT INTO members (group_id, name, username, joined_at) VALUES (?,?,?,?)",
            (group_id, name, name, now_iso()))
    return group_id


def serialize_group(conn, row, my_member_id):
    members = [dict(m) for m in conn.execute(
        "SELECT id, name, username FROM members WHERE group_id = ? ORDER BY id", (row["id"],))]
    net = balances_for(conn, row["id"])
    return {
        "id": row["id"],
        "name": row["name"],
        "currency": row["currency"],
        "symbol": CURRENCIES.get(row["currency"], row["currency"]),
        "invite_code": row["invite_code"],
        "created_by": row["created_by"],
        "created_at": row["created_at"],
        "archived": bool(row["archived"]),
        "kind": row["kind"],
        "my_member_id": my_member_id,
        "members": [dict(m, balance=net.get(m["id"], 0)) for m in members],
        "balances": {str(k): v for k, v in net.items()},
        "settle_up": simplify(net),
    }


def expense_participants(expense, shares):
    if expense["participants_json"] is not None:
        return json.loads(expense["participants_json"])

    # Older bills only stored final cents. Use those proportions when someone
    # edits the split or total. Metadata and payer edits keep the booked cents.
    included = [s for s in shares if s["owed"]]
    cents = [s["owed"] for s in included]
    mode = expense["split_type"]
    if mode == "shares":
        divisor = math.gcd(*cents)
        values = [v // divisor for v in cents]
    elif mode == "percent":
        values = [v / 100 for v in split_by_weights(10000, cents)]
    elif mode == "exact":
        values = [v / 100 for v in cents]
    else:
        values = [0] * len(cents)
    return [{"member_id": s["member_id"], "value": v} for s, v in zip(included, values)]


def serialize_expenses(conn, group_id):
    shares = {}
    for row in conn.execute(
        """SELECT s.expense_id, s.member_id, s.paid, s.owed
             FROM shares s JOIN expense_history e ON e.id = s.expense_id
            WHERE e.history_group_id = ? ORDER BY s.expense_id, s.member_id""",
        (group_id,),
    ):
        shares.setdefault(row["expense_id"], []).append(
            {"member_id": row["member_id"], "paid": row["paid"], "owed": row["owed"]})

    out = []
    for row in conn.execute(
        """SELECT * FROM expense_history WHERE history_group_id = ?
            ORDER BY spent_on DESC, id DESC""",
        (group_id,),
    ):
        rows = shares.get(row["id"], [])
        participants = expense_participants(row, rows)
        if row["member_map"]:
            mapping = json.loads(row["member_map"])
            rows = [dict(s, member_id=mapping[str(s["member_id"])]) for s in rows if str(s["member_id"]) in mapping]
            participants = [dict(p, member_id=mapping[str(p["member_id"])]) for p in participants
                            if str(p["member_id"]) in mapping]
        out.append({
            "id": row["id"],
            "description": row["description"],
            "amount": row["amount"],
            "category": row["category"],
            "split_type": row["split_type"],
            "participants": participants,
            **({"settlement_group": row["settlement_group"]} if row["member_map"] else {}),
            "spent_on": row["spent_on"],
            "notes": row["notes"],
            "created_by": row["created_by"],
            "created_at": row["created_at"],
            "payers": [{"member_id": s["member_id"], "amount": s["paid"]}
                       for s in rows if s["paid"]],
            "splits": [{"member_id": s["member_id"], "amount": s["owed"]}
                       for s in rows if s["owed"]],
        })
    return out


def serialize_settlements(conn, group_id):
    return [{
        "id": r["id"],
        "from_member": r["from_member"],
        "to_member": r["to_member"],
        "amount": r["amount"],
        "note": r["note"],
        "settled_on": r["settled_on"],
        "created_by": r["created_by"],
        "created_at": r["created_at"],
    } for r in conn.execute(
        "SELECT * FROM settlements WHERE group_id = ? ORDER BY settled_on DESC, id DESC",
        (group_id,))]


def write_expense(conn, group_id, current, data, username):
    """Validate and persist one expense. Used by both create and update."""
    metadata = dict(current) | data if current else data
    description = want_str(metadata, "description", 200)
    category = want_str(metadata, "category", 40, required=False, default="general") or "general"
    if category not in CATEGORIES:
        category = "general"
    spent_on = want_date(metadata, "spent_on")
    notes = want_str(metadata, "notes", 1000, required=False)
    if current and data.keys().isdisjoint({"amount", "split_type", "participants", "payers", "paid_by"}):
        conn.execute("UPDATE expenses SET description=?, category=?, spent_on=?, notes=? WHERE id=?",
                     (description, category, spent_on, notes, current["id"]))
        return current["id"]

    total = current["amount"] if current and "amount" not in data else to_minor(data.get("amount"))
    if total <= 0:
        raise ApiError("Amount has to be more than zero")
    split_type = metadata.get("split_type") or "equal"
    # `in` against a set raises TypeError on an unhashable value, so a list or
    # dict here would crash rather than be rejected.
    if not isinstance(split_type, str) or split_type not in SPLIT_TYPES:
        raise ApiError("Unknown split type")
    valid = member_ids_in(conn, group_id)
    stored = []
    if current:
        stored = conn.execute("SELECT member_id, paid, owed FROM shares WHERE expense_id=? ORDER BY member_id",
                              (current["id"],)).fetchall()

    # Payers: either the simple {paid_by: id} form or an explicit list, so the
    # common single-payer case stays a one-liner for callers.
    payers = data.get("payers")
    if current and "payers" not in data and "paid_by" not in data:
        payers = [{"member_id": s["member_id"], "amount": s["paid"]} for s in stored if s["paid"]]
        if len(payers) == 1:
            payers[0]["amount"] = total
    elif not payers:
        payers = [{"member_id": want_int_id(data, "paid_by"), "amount": total}]
    else:
        if not isinstance(payers, list):
            raise ApiError("payers must be a list")
        payers = [{"member_id": want_int_id(want_obj(p, "payer"), "member_id"),
                   "amount": to_minor(p.get("amount"))} for p in payers]
    paid_ids = [p["member_id"] for p in payers]
    if len(set(paid_ids)) != len(paid_ids):
        raise ApiError("The same payer is listed twice")
    if any(p["amount"] < 0 for p in payers):
        raise ApiError("A payment can't be negative")
    if sum(p["amount"] for p in payers) != total:
        raise ApiError("Payments add up to %s, but the expense is %s"
                       % (fmt_minor(sum(p["amount"] for p in payers)), fmt_minor(total)))

    participants = data.get("participants")
    if current and "participants" not in data and split_type == current["split_type"]:
        participants = expense_participants(current, stored)
    if not isinstance(participants, list) or not participants:
        raise ApiError("Pick at least one person to split between")
    participants = [{"member_id": want_int_id(want_obj(p, "person"), "member_id"),
                     "value": 0 if split_type == "equal" else as_number(p.get("value"))}
                    for p in participants]

    participant_ids = {p["member_id"] for p in participants}
    unknown = (participant_ids | set(paid_ids)) - valid
    if unknown:
        raise ApiError("That person isn't in this group")

    if current and "participants" not in data and total == current["amount"] and split_type == current["split_type"]:
        owed = {s["member_id"]: s["owed"] for s in stored if s["member_id"] in participant_ids}
        inputs = current["participants_json"]
    else:
        owed = compute_owed(total, split_type, participants)
        inputs = json.dumps(participants, separators=(",", ":"))

    if current is None:
        cur = conn.execute(
            """INSERT INTO expenses (group_id, description, amount, category, split_type,
                                     spent_on, notes, participants_json, created_by, created_at)
               VALUES (?,?,?,?,?,?,?,?,?,?)""",
            (group_id, description, total, category, split_type, spent_on, notes, inputs,
             username, now_iso()))
        expense_id = cur.lastrowid
    else:
        expense_id = current["id"]
        conn.execute(
            """UPDATE expenses SET description=?, amount=?, category=?, split_type=?,
                                   spent_on=?, notes=?, participants_json=? WHERE id=?""",
            (description, total, category, split_type, spent_on, notes, inputs, expense_id))
        conn.execute("DELETE FROM shares WHERE expense_id = ?", (expense_id,))

    combined = {}
    for p in payers:
        combined.setdefault(p["member_id"], [0, 0])[0] = p["amount"]
    for member_id, amount in owed.items():
        combined.setdefault(member_id, [0, 0])[1] = amount
    conn.executemany(
        "INSERT INTO shares (expense_id, member_id, paid, owed) VALUES (?,?,?,?)",
        [(expense_id, m, v[0], v[1]) for m, v in combined.items() if v[0] or m in owed])
    return expense_id


# --- API --------------------------------------------------------------
def api_signup(handler, data):
    ip = handler.client_ip()
    username = (data.get("username") or "").strip().lower()
    password = data.get("password") or ""
    if not valid_username(username):
        raise ApiError("Username must be 3-20 characters: lowercase letters, numbers, - or _")
    if len(password) < 8:
        raise ApiError("Password must be at least 8 characters")
    if not signup_allowed(ip):
        raise ApiError("Too many accounts made from here. Try again later.", 429)
    if not create_user(username, password):
        raise ApiError("That username is taken")
    # Note there is deliberately no "claim every member row named priya" step
    # here. Names are not proof of anything: if signing up as `priya` pulled in
    # every group where someone typed "Priya", you could harvest strangers'
    # groups by squatting common names. An invite code is the only way into a
    # group - see api_join_group, which claims a matching name only once the
    # caller has produced the code.
    handler.set_session(username)
    return {"username": username}


def api_login(handler, data):
    ip = handler.client_ip()
    if is_locked(ip):
        raise ApiError("Too many failed attempts. Try again in a few minutes.", 429)
    username = (data.get("username") or "").strip().lower()
    password = data.get("password") or ""
    if not check_user_password(username, password):
        note_failure(ip)
        raise ApiError("Wrong username or password", 401)
    clear_failures(ip)
    handler.set_session(username)
    return {"username": username}


def api_logout(handler, data):
    drop_session(handler.token)
    handler.clear_session()
    return {"ok": True}


def api_me(handler, data):
    return {"username": handler.user, "categories": CATEGORIES,
            "shared_account": False}


def api_push_settings(handler, data):
    conn = handler.conn
    private = conn.execute("SELECT value FROM push_settings WHERE name = 'vapid_private'").fetchone()[0]
    return {"public_key": push.b64(push.public_bytes(push.vapid_key(private))),
            "endpoints": [r["endpoint"] for r in conn.execute(
                "SELECT endpoint FROM push_subscriptions WHERE username = ?", (handler.user,))]}


def api_push_subscribe(handler, data):
    subscription = data.get("subscription")
    if not isinstance(subscription, dict):
        raise ApiError("Invalid push subscription")
    endpoint = subscription.get("endpoint")
    keys = subscription.get("keys")
    if not push.valid_endpoint(endpoint) or not isinstance(keys, dict):
        raise ApiError("Invalid push subscription")
    try:
        p256dh, auth = keys["p256dh"], keys["auth"]
        if not isinstance(p256dh, str) or not isinstance(auth, str):
            raise ValueError()
        if len(push.unb64(p256dh)) != 65 or len(push.unb64(auth)) != 16:
            raise ValueError()
        push.encrypted_body({"test": True}, p256dh, auth)
    except (KeyError, ValueError, TypeError):
        raise ApiError("Invalid push keys")
    conn = handler.conn
    count = conn.execute("SELECT COUNT(*) FROM push_subscriptions WHERE username = ?", (handler.user,)).fetchone()[0]
    owner = conn.execute("SELECT username FROM push_subscriptions WHERE endpoint = ?",
                         (endpoint,)).fetchone()
    if owner and owner["username"] != handler.user:
        raise ApiError("This device is already subscribed to another account")
    exists = bool(owner)
    if count >= 8 and not exists:
        raise ApiError("Too many notification devices")
    with conn:
        conn.execute("""INSERT INTO push_subscriptions (endpoint, username, p256dh, auth)
            VALUES (?, ?, ?, ?) ON CONFLICT(endpoint) DO UPDATE SET
            username=excluded.username, p256dh=excluded.p256dh, auth=excluded.auth""",
            (endpoint, handler.user, p256dh, auth))
    return {"ok": True}


def api_push_unsubscribe(handler, data):
    endpoint = data.get("endpoint")
    if not isinstance(endpoint, str):
        raise ApiError("Invalid push endpoint")
    with handler.conn:
        handler.conn.execute("DELETE FROM push_subscriptions WHERE username = ? AND endpoint = ?",
                             (handler.user, endpoint))
    return {"ok": True}


def api_list_groups(handler, data):
    conn = handler.conn
    out = []
    for row in conn.execute(
        # kind='pair' ledgers belong to the friends list, not here
        """SELECT g.* FROM groups g JOIN members m ON m.group_id = g.id
            WHERE m.username = ? AND g.kind = 'group'
            ORDER BY g.archived, g.id DESC""",
        (handler.user,),
    ):
        me = conn.execute(
            "SELECT id FROM members WHERE group_id = ? AND username = ?",
            (row["id"], handler.user)).fetchone()
        net = balances_for(conn, row["id"])
        members = conn.execute(
            "SELECT id, name FROM members WHERE group_id = ? ORDER BY id", (row["id"],)).fetchall()
        out.append({
            "id": row["id"],
            "name": row["name"],
            "currency": row["currency"],
            "symbol": CURRENCIES.get(row["currency"], row["currency"]),
            "archived": bool(row["archived"]),
            "member_count": len(members),
            "member_names": [m["name"] for m in members],
            "my_balance": net.get(me["id"], 0),
        })
    return {"groups": out}


def api_create_group(handler, data):
    name = want_str(data, "name", 80)
    currency = DEFAULT_CURRENCY
    conn = handler.conn
    with conn:
        for _ in range(5):  # retry on the vanishingly unlikely code collision
            code = new_invite_code()
            try:
                cur = conn.execute(
                    """INSERT INTO groups (name, currency, invite_code, created_by, created_at)
                       VALUES (?,?,?,?,?)""",
                    (name, currency, code, handler.user, now_iso()))
                break
            except sqlite3.IntegrityError:
                continue
        else:
            raise ApiError("Couldn't create the group, try again", 500)
        group_id = cur.lastrowid
        conn.execute(
            "INSERT INTO members (group_id, name, username, joined_at) VALUES (?,?,?,?)",
            (group_id, handler.user, handler.user, now_iso()))
        for raw in (data.get("members") or [])[:50]:
            member_name = (raw or "").strip()[:60]
            if member_name and member_name.lower() != handler.user:
                conn.execute(
                    "INSERT INTO members (group_id, name, username, joined_at) VALUES (?,?,?,?)",
                    (group_id, member_name, None, now_iso()))
    return {"id": group_id}


def api_join_group(handler, data):
    code = want_str(data, "code", 20).upper()
    conn = handler.conn
    # kind='group' matters: a pair ledger has an invite code too (the column is
    # NOT NULL), and without this filter guessing one would drop a stranger into
    # two people's private friend ledger.
    row = conn.execute(
        "SELECT * FROM groups WHERE invite_code = ? AND kind = 'group'", (code,)).fetchone()
    if not row:
        raise ApiError("No group with that code")
    with conn:
        conn.execute("BEGIN IMMEDIATE")
        if conn.execute("SELECT 1 FROM members WHERE group_id=? AND username=?",
                        (row["id"], handler.user)).fetchone():
            return {"id": row["id"], "already": True}
        # Prefer claiming an unclaimed member whose name matches, so history
        # logged against that name stays attached to it.
        claim = conn.execute(
            """SELECT id FROM members WHERE group_id = ? AND username IS NULL
                AND lower(name) = ? LIMIT 1""",
            (row["id"], handler.user)).fetchone()
        claim_id = want_int_id(data, "claim_member_id") if data.get("claim_member_id") else None
        if claim_id or (claim and "claim_member_id" not in data):
            claim_id = claim_id or claim["id"]
            target = conn.execute(
                "SELECT id FROM members WHERE id = ? AND group_id = ? AND username IS NULL",
                (claim_id, row["id"])).fetchone()
            if not target:
                raise ApiError("That person has already been claimed")
            conn.execute("UPDATE members SET username = ? WHERE id = ?", (handler.user, claim_id))
            pending = conn.execute("SELECT expense_id FROM pending_private_expenses "
                                   "WHERE first_member=? OR second_member=?", (claim_id, claim_id)).fetchall()
            for bill in pending:
                route_private_expense(conn, row["id"], bill["expense_id"], claiming=handler.user)
        else:
            conn.execute(
                "INSERT INTO members (group_id, name, username, joined_at) VALUES (?,?,?,?)",
                (row["id"], handler.user, handler.user, now_iso()))
    return {"id": row["id"]}


def api_preview_join(handler, data):
    """What a code points at, before committing to join - lets the UI ask
    'which one of these people are you?'."""
    code = want_str(data, "code", 20).upper()
    row = handler.conn.execute(
        "SELECT * FROM groups WHERE invite_code = ? AND kind = 'group'", (code,)).fetchone()
    if not row:
        raise ApiError("No group with that code")
    unclaimed = handler.conn.execute(
        "SELECT id, name FROM members WHERE group_id = ? AND username IS NULL ORDER BY id",
        (row["id"],)).fetchall()
    return {
        "name": row["name"],
        "unclaimed": [dict(m) for m in unclaimed],
    }


def api_group_detail(handler, data, group_id):
    conn = handler.conn
    row, my_member_id = group_for_user(conn, group_id, handler.user)
    payload = serialize_group(conn, row, my_member_id)
    if row["kind"] == "pair":
        other = next(m for m in payload["members"] if m["id"] != my_member_id)
        payload["is_friend"] = bool(other["username"] and are_friends(conn, handler.user, other["username"]))
    payload["expenses"] = serialize_expenses(conn, group_id)
    payload["settlements"] = serialize_settlements(conn, group_id)
    if row["kind"] == "group":
        payload["analytics_name_categories"] = dict(conn.execute(
            "SELECT name_key, category FROM analytics_name_categories WHERE group_id=?", (group_id,)))
        payload["settles_private_history"] = bool(conn.execute(
            "SELECT 1 FROM expenses e JOIN private_expense_history h ON h.expense_id=e.id "
            "WHERE e.group_id=? LIMIT 1", (group_id,)).fetchone())
    return payload


def api_update_group(handler, data, group_id):
    conn = handler.conn
    row, _ = group_for_user(conn, group_id, handler.user)
    name = want_str(data, "name", 80, required=False) or row["name"]
    if row["kind"] == "pair":
        # Archiving is how unfriending and account deletion put a pair ledger
        # away - it isn't a switch the owner gets to flip. Allowing it here made
        # two views disagree: the dashboard totals skip archived groups, but the
        # friends list doesn't, so the same debt showed as 0 above and its real
        # value below. Pin it to whatever it already is.
        archived = row["archived"]
    else:
        archived = 1 if data.get("archived") else 0
    with conn:
        conn.execute("UPDATE groups SET name=?, archived=? WHERE id=?",
                     (name, archived, group_id))
    return {"ok": True}


def api_delete_group(handler, data, group_id):
    conn = handler.conn
    row, _ = group_for_user(conn, group_id, handler.user)
    if row["kind"] == "pair":
        raise ApiError("Remove the friend instead - that's what closes this ledger")
    if row["created_by"] != handler.user:
        raise ApiError("Only whoever created the group can delete it", 403)
    with conn:
        conn.execute("DELETE FROM shares WHERE expense_id IN "
                     "(SELECT id FROM expenses WHERE group_id = ?)", (group_id,))
        conn.execute("DELETE FROM expenses WHERE group_id = ?", (group_id,))
        conn.execute("DELETE FROM settlements WHERE group_id = ?", (group_id,))
        conn.execute("DELETE FROM members WHERE group_id = ?", (group_id,))
        conn.execute("DELETE FROM groups WHERE id = ?", (group_id,))
    return {"ok": True}


def api_add_member(handler, data, group_id):
    conn = handler.conn
    row, _ = group_for_user(conn, group_id, handler.user)
    if row["kind"] == "pair":
        raise ApiError("A friend ledger is just the two of you - "
                       "make a group if you want to add more people")

    # Two ways to add someone. By `username` links a real account immediately,
    # but only if they're already a friend: friendship is mutual consent, which
    # is the proof a bare name can never be. By `name` makes a placeholder that
    # stays unlinked until someone claims it with the invite code.
    username = (data.get("username") or "").strip().lower()
    if username:
        if not are_friends(conn, handler.user, username):
            raise ApiError("You can only add friends by account - send %s a friend request first"
                           % username)
        if conn.execute("SELECT id FROM members WHERE group_id = ? AND username = ?",
                        (group_id, username)).fetchone():
            raise ApiError("%s is already in this group" % username)
        name = username
    else:
        name = want_str(data, "name", 60)

    existing = conn.execute(
        "SELECT id FROM members WHERE group_id = ? AND lower(name) = ?",
        (group_id, name.lower())).fetchone()
    if existing:
        raise ApiError("%s is already in this group" % name)
    with conn:
        cur = conn.execute(
            "INSERT INTO members (group_id, name, username, joined_at) VALUES (?,?,?,?)",
            (group_id, name, username or None, now_iso()))
    return {"id": cur.lastrowid, "name": name, "username": username or None}


def api_remove_member(handler, data, group_id, member_id):
    conn = handler.conn
    group, _ = group_for_user(conn, group_id, handler.user)
    if group["kind"] == "pair":
        raise ApiError("A friend ledger always has exactly the two of you in it")
    row = conn.execute("SELECT * FROM members WHERE id = ? AND group_id = ?",
                       (member_id, group_id)).fetchone()
    if not row:
        raise ApiError("Person not found", 404)
    # Removing someone mid-history would silently rewrite past splits, so the
    # only safe time to do it is while they have nothing attached.
    used = conn.execute("SELECT 1 FROM shares WHERE member_id = ? LIMIT 1", (member_id,)).fetchone()
    settled = conn.execute(
        "SELECT 1 FROM settlements WHERE from_member = ? OR to_member = ? LIMIT 1",
        (member_id, member_id)).fetchone()
    if used or settled:
        raise ApiError("%s is part of expenses already - settle up and delete those first"
                       % row["name"])
    count = conn.execute("SELECT COUNT(*) c FROM members WHERE group_id = ?",
                         (group_id,)).fetchone()["c"]
    if count <= 1:
        raise ApiError("A group needs at least one person in it")
    with conn:
        conn.execute("DELETE FROM members WHERE id = ?", (member_id,))
    return {"ok": True}


def api_rename_member(handler, data, group_id, member_id):
    conn = handler.conn
    group_for_user(conn, group_id, handler.user)
    name = want_str(data, "name", 60)
    row = conn.execute("SELECT id FROM members WHERE id = ? AND group_id = ?",
                       (member_id, group_id)).fetchone()
    if not row:
        raise ApiError("Person not found", 404)
    clash = conn.execute(
        "SELECT id FROM members WHERE group_id = ? AND lower(name) = ? AND id != ?",
        (group_id, name.lower(), member_id)).fetchone()
    if clash:
        raise ApiError("Someone in this group already goes by that name")
    with conn:
        conn.execute("UPDATE members SET name = ? WHERE id = ?", (name, member_id))
    return {"ok": True}


def filing_changes_debts(conn, group_id, destination, mapping, shares):
    """Compare who pays whom across the two ledgers, including opposing debts."""
    members = {r["id"]: r["username"] or r["id"] for r in conn.execute(
        "SELECT id,username FROM members WHERE group_id IN (?,?)", (group_id, destination))}
    source = balances_for(conn, group_id)
    target = balances_for(conn, destination)

    def payments():
        result = Counter()
        for net in (source, target):
            for p in simplify(net):
                result[members[p["from"]], members[p["to"]]] += p["amount"]
        return result

    before = payments()
    for s in shares:
        delta = s["paid"] - s["owed"]
        if delta:
            source[s["member_id"]] -= delta
            target[mapping[s["member_id"]]] += delta
    return before != payments()


def route_private_expense(conn, group_id, expense_id, claiming=None, editing=False):
    """Route a validated, booked expense within its caller's write transaction."""
    bill = conn.execute("SELECT split_type, participants_json FROM expenses WHERE id=?", (expense_id,)).fetchone()
    shares = conn.execute("SELECT member_id, paid, owed FROM shares WHERE expense_id=? ORDER BY member_id",
                          (expense_id,)).fetchall()
    participants = expense_participants(bill, shares)
    involved = {s["member_id"] for s in shares if s["paid"] or s["owed"]}
    involved.update(p["member_id"] for p in participants if bill["split_type"] == "equal" or p["value"] > 0)
    pending = conn.execute("SELECT * FROM pending_private_expenses WHERE expense_id=?", (expense_id,)).fetchone()
    if len(involved) != 2:
        if pending:
            conn.execute("DELETE FROM pending_private_expenses WHERE expense_id=?", (expense_id,))
        return "group", group_id
    members = conn.execute("SELECT id, username FROM members WHERE group_id=?", (group_id,)).fetchall()
    if len(members) <= 2 and not pending:
        return "group", group_id
    pair = [m for m in members if m["id"] in involved]
    a, b = sorted(involved)
    if any(m["username"] is None for m in pair):
        if not pending or (a, b) != (pending["first_member"], pending["second_member"]):
            conn.execute("INSERT OR REPLACE INTO pending_private_expenses VALUES (?,?,?,"
                         "(SELECT COALESCE(MAX(id),0) FROM settlements WHERE group_id=?))",
                         (expense_id, a, b, group_id))
        return "guest", group_id

    one, two = pair_key(*(m["username"] for m in pair))
    destination = ensure_pair_group(conn, one, two)
    target = {m["username"]: m["id"] for m in conn.execute("SELECT id,username FROM members WHERE group_id=?",
                                                           (destination,))}
    mapping = {m["id"]: target[m["username"]] for m in pair}
    if editing:
        if pending:
            conn.execute("DELETE FROM pending_private_expenses WHERE expense_id=?", (expense_id,))
            pending = None
        if filing_changes_debts(conn, group_id, destination, mapping, shares):
            conn.execute("INSERT INTO private_expense_history VALUES (?,?,?)",
                         (expense_id, destination, json.dumps(mapping)))
            return "private", destination
    if claiming:
        now = now_iso()
        conn.execute("""INSERT INTO friendships (user_a,user_b,requested_by,status,group_id,created_at,responded_at)
                        VALUES (?,?,?,'accepted',?,?,?) ON CONFLICT(user_a,user_b) DO UPDATE SET
                        status='accepted',group_id=excluded.group_id,responded_at=COALESCE(friendships.responded_at,excluded.responded_at)""",
                     (one, two, claiming, destination, now, now))
    payments = []
    if pending:
        conn.execute("DELETE FROM pending_private_expenses WHERE expense_id=?", (expense_id,))
        payments = conn.execute("SELECT id,from_member,to_member FROM settlements WHERE group_id=? AND "
                                "(from_member IN (?,?) OR to_member IN (?,?))",
                                (group_id, a, b, a, b)).fetchall()
        if any(s["id"] > pending["last_settlement"] for s in payments):
            # Group payments have no bill ID. Transfer them only when this
            # bill is the only possible debt and each payment is between its pair.
            other_bill = conn.execute("SELECT 1 FROM shares s JOIN expenses e ON e.id=s.expense_id "
                                      "WHERE e.group_id=? AND e.id<>? AND s.member_id IN (?,?) "
                                      "AND s.paid<>s.owed LIMIT 1", (group_id, expense_id, a, b)).fetchone()
            if other_bill or any(s["id"] <= pending["last_settlement"] or
                                 {s["from_member"], s["to_member"]} != involved for s in payments):
                return "group", group_id
        else:
            payments = []
    conn.executemany("UPDATE settlements SET group_id=?,from_member=?,to_member=? WHERE id=?",
                     [(destination, mapping[s["from_member"]], mapping[s["to_member"]], s["id"]) for s in payments])
    inputs = [dict(p, member_id=mapping[p["member_id"]]) for p in participants if p["member_id"] in mapping]
    conn.execute("UPDATE expenses SET group_id=?,participants_json=? WHERE id=?",
                 (destination, json.dumps(inputs, separators=(",", ":")), expense_id))
    conn.execute("DELETE FROM shares WHERE expense_id=?", (expense_id,))
    conn.executemany("INSERT INTO shares (expense_id,member_id,paid,owed) VALUES (?,?,?,?)",
                     [(expense_id, mapping[s["member_id"]], s["paid"], s["owed"])
                      for s in shares if s["member_id"] in mapping])
    return "private", destination


def api_add_expense(handler, data, group_id):
    conn = handler.conn
    with conn:
        conn.execute("BEGIN IMMEDIATE")
        group, _ = group_for_user(conn, group_id, handler.user)
        expense_id = write_expense(conn, group_id, None, data, handler.user)
        route, destination = "group", group_id
        if group["kind"] == "group":
            route, destination = route_private_expense(conn, group_id, expense_id)
        if "expected_route" in data and data["expected_route"] != route:
            raise ApiError("Group membership changed. Reopen the form to check who will see this expense.", 409)
        row = conn.execute("SELECT description, amount FROM expenses WHERE id=?", (expense_id,)).fetchone()
        visible = conn.execute("SELECT 1 FROM members WHERE group_id=? AND username=?",
                               (destination, handler.user)).fetchone()
    queue_push_for_group(conn, destination, handler.user, row["description"], row["amount"])
    return {"id": expense_id, "route": route, "group_id": destination if visible else None}


def api_update_expense(handler, data, group_id, expense_id):
    conn = handler.conn
    with conn:
        conn.execute("BEGIN IMMEDIATE")
        group, _ = group_for_user(conn, group_id, handler.user)
        row = conn.execute("SELECT * FROM expense_history WHERE id = ? AND history_group_id = ?",
                           (expense_id, group_id)).fetchone()
        if not row:
            raise ApiError("Expense not found", 404)
        if row["member_map"]:
            # Editors see private-tab member IDs. Translate only the two
            # mapped members before validating the edit in its accounting group.
            reverse = {v: int(k) for k, v in json.loads(row["member_map"]).items()}
            def source_id(obj, key):
                mid = want_int_id(obj, key)
                if mid not in reverse:
                    raise ApiError("That person isn't on this private tab")
                return reverse[mid]
            data = data.copy()
            if "paid_by" in data:
                data["paid_by"] = source_id(data, "paid_by")
            for key in ("participants", "payers"):
                if isinstance(data.get(key), list):
                    data[key] = [dict(p, member_id=source_id(want_obj(p, "person"), "member_id"))
                                 for p in data[key]]
        write_expense(conn, row["group_id"], row, data, handler.user)
        route, destination = "group", group_id
        if group["kind"] == "group" and not data.keys().isdisjoint({"participants", "payers", "paid_by", "split_type"}):
            route, destination = route_private_expense(conn, group_id, expense_id, editing=True)
            if "expected_route" in data and data["expected_route"] != route:
                raise ApiError("Group membership changed. Reopen the form to check who will see this expense.", 409)
        visible = conn.execute("SELECT 1 FROM members WHERE group_id=? AND username=?",
                               (destination, handler.user)).fetchone()
    return {"ok": True, "route": route, "group_id": destination if visible else None}


def api_delete_expense(handler, data, group_id, expense_id):
    conn = handler.conn
    group_for_user(conn, group_id, handler.user)
    with conn:
        cur = conn.execute("DELETE FROM expenses WHERE id IN "
                           "(SELECT id FROM expense_history WHERE id=? AND history_group_id=?)",
                           (expense_id, group_id))
    if not cur.rowcount:
        raise ApiError("Expense not found", 404)
    return {"ok": True}


def api_settle(handler, data, group_id):
    conn = handler.conn
    group_for_user(conn, group_id, handler.user)
    from_member = want_int_id(data, "from_member")
    to_member = want_int_id(data, "to_member")
    if from_member == to_member:
        raise ApiError("Someone can't pay themselves")
    valid = member_ids_in(conn, group_id)
    if from_member not in valid or to_member not in valid:
        raise ApiError("That person isn't in this group")
    amount = to_minor(data.get("amount"))
    if amount <= 0:
        raise ApiError("Amount has to be more than zero")
    note = want_str(data, "note", 200, required=False)
    settled_on = want_date(data, "settled_on")
    with conn:
        cur = conn.execute(
            """INSERT INTO settlements (group_id, from_member, to_member, amount, note,
                                        settled_on, created_by, created_at)
               VALUES (?,?,?,?,?,?,?,?)""",
            (group_id, from_member, to_member, amount, note, settled_on,
             handler.user, now_iso()))
    return {"id": cur.lastrowid}


def api_delete_settlement(handler, data, group_id, settlement_id):
    conn = handler.conn
    group_for_user(conn, group_id, handler.user)
    with conn:
        cur = conn.execute("DELETE FROM settlements WHERE id = ? AND group_id = ?",
                           (settlement_id, group_id))
    if not cur.rowcount:
        raise ApiError("Settlement not found", 404)
    return {"ok": True}


def api_friends(handler, data):
    """This account's friends, plus requests waiting in either direction."""
    conn = handler.conn
    me = handler.user
    friends, incoming, outgoing = [], [], []

    for row in conn.execute(
        "SELECT * FROM friendships WHERE user_a = ? OR user_b = ? ORDER BY id DESC",
        (me, me),
    ):
        other = row["user_b"] if row["user_a"] == me else row["user_a"]
        if row["status"] == "pending":
            entry = {"username": other, "since": row["created_at"]}
            (outgoing if row["requested_by"] == me else incoming).append(entry)
            continue

        balance, currency = 0, DEFAULT_CURRENCY
        if row["group_id"]:
            group = conn.execute(
                "SELECT currency FROM groups WHERE id = ?", (row["group_id"],)).fetchone()
            mine = conn.execute(
                "SELECT id FROM members WHERE group_id = ? AND username = ?",
                (row["group_id"], me)).fetchone()
            if group and mine:
                currency = group["currency"]
                balance = balances_for(conn, row["group_id"]).get(mine["id"], 0)
        friends.append({
            "username": other,
            "group_id": row["group_id"],
            "balance": balance,
            "currency": currency,
            "symbol": CURRENCIES.get(currency, currency),
            "since": row["responded_at"] or row["created_at"],
        })

    friends.sort(key=lambda f: (-abs(f["balance"]), f["username"]))
    private_tabs = []
    for ledger in conn.execute("""SELECT g.id, g.currency, mine.id AS mine, peer.username
        FROM groups g JOIN members mine ON mine.group_id=g.id JOIN members peer ON peer.group_id=g.id
        WHERE g.kind='pair' AND g.archived=0 AND mine.username=? AND peer.id<>mine.id
        AND peer.username IS NOT NULL AND NOT EXISTS
        (SELECT 1 FROM friendships f WHERE f.group_id=g.id AND f.status='accepted')
        ORDER BY peer.username""", (me,)):
        private_tabs.append({"group_id": ledger["id"], "username": ledger["username"],
                             "symbol": CURRENCIES[ledger["currency"]],
                             "balance": balances_for(conn, ledger["id"])[ledger["mine"]]})
    return {"friends": friends, "private_tabs": private_tabs, "incoming": incoming, "outgoing": outgoing}


def api_friend_request(handler, data):
    conn = handler.conn
    me = handler.user
    other = want_str(data, "username", 20).lower()
    if other == me:
        raise ApiError("You can't add yourself")
    if other not in load_users():
        raise ApiError("No account called %s" % other)

    existing = friendship_between(conn, me, other)
    if existing:
        if existing["status"] == "accepted":
            raise ApiError("You're already friends with %s" % other)
        if existing["requested_by"] == me:
            raise ApiError("You've already asked %s" % other)
        # They asked us first - treat asking back as accepting, which is what
        # the person clicking clearly means.
        return api_friend_respond(handler, {"username": other, "accept": True})

    a, b = pair_key(me, other)
    with conn:
        conn.execute(
            """INSERT INTO friendships (user_a, user_b, requested_by, status, created_at)
               VALUES (?,?,?,'pending',?)""",
            (a, b, me, now_iso()))
    return {"status": "pending", "username": other}


def api_friend_respond(handler, data):
    conn = handler.conn
    me = handler.user
    other = want_str(data, "username", 20).lower()
    row = friendship_between(conn, me, other)
    if not row or row["status"] != "pending":
        raise ApiError("No request from %s" % other)
    if row["requested_by"] == me:
        raise ApiError("That's your own request - %s has to accept it" % other)

    if not data.get("accept"):
        with conn:
            conn.execute("DELETE FROM friendships WHERE id = ?", (row["id"],))
        return {"status": "declined"}

    with conn:
        conn.execute("BEGIN IMMEDIATE")
        group_id = ensure_pair_group(conn, me, other)
        conn.execute(
            "UPDATE friendships SET status='accepted', responded_at=?, group_id=? WHERE id=?",
            (now_iso(), group_id, row["id"]))
    return {"status": "accepted", "username": other, "group_id": group_id}


def api_friend_remove(handler, data):
    conn = handler.conn
    me = handler.user
    other = want_str(data, "username", 20).lower()
    with conn:
        conn.execute("BEGIN IMMEDIATE")
        row = friendship_between(conn, me, other)
        if not row:
            raise ApiError("You aren't friends with %s" % other)
        if row["group_id"]:
            mine = conn.execute("SELECT id FROM members WHERE group_id=? AND username=?",
                                (row["group_id"], me)).fetchone()
            if mine and balances_for(conn, row["group_id"]).get(mine["id"], 0):
                raise ApiError("Settle up with %s first - the balance isn't zero" % other)
        # The ledger is archived, not deleted: a settled history is still a
        # record both people might want, and re-adding them brings it back.
        if row["group_id"]:
            conn.execute("UPDATE groups SET archived = 1 WHERE id = ?", (row["group_id"],))
        conn.execute("DELETE FROM friendships WHERE id = ?", (row["id"],))
    return {"ok": True}


def api_delete_account(handler, data):
    """Delete Tab data and sign out of this installation.

    The hard part is that a shared expense isn't only yours. If deleting your
    account erased your share of a dinner, everyone else's balance would
    silently change to cover it - other people would end up owing different
    amounts because you left. So the *login* is destroyed, and the *member row*
    in each shared group stays behind as an ordinary unclaimed name, exactly as
    if you'd been added by someone typing it. The group's books still balance
    and nobody else's number moves.

    Deliberately not blocked by an outstanding balance: an account is yours to
    delete, and holding it hostage over a debt would be the wrong trade. The
    debt survives against the name, which is where it actually belongs.
    """
    me = handler.user
    # Re-checked here even though there's a valid session: this is the one
    # irreversible action in the app, and a borrowed unlocked phone shouldn't
    # be enough to do it.
    if not check_user_password(me, data.get("password") or ""):
        raise ApiError("That password isn't right", 401)

    conn = handler.conn
    with conn:
        mine = conn.execute(
            """SELECT m.group_id, g.kind,
                      (SELECT COUNT(*) FROM members x WHERE x.group_id = m.group_id) AS people
                 FROM members m JOIN groups g ON g.id = m.group_id
                WHERE m.username = ?""",
            (me,)).fetchall()

        for row in mine:
            group_id = row["group_id"]
            if row["people"] <= 1:
                # Nobody else was ever in it, so there's no shared history to
                # preserve - take the whole thing with the account.
                conn.execute("DELETE FROM shares WHERE expense_id IN "
                             "(SELECT id FROM expenses WHERE group_id = ?)", (group_id,))
                conn.execute("DELETE FROM expenses WHERE group_id = ?", (group_id,))
                conn.execute("DELETE FROM settlements WHERE group_id = ?", (group_id,))
                conn.execute("DELETE FROM members WHERE group_id = ?", (group_id,))
                conn.execute("DELETE FROM groups WHERE id = ?", (group_id,))
            elif row["kind"] == "pair":
                # A friend ledger with nobody on one side of it - archive rather
                # than delete, so the other person keeps the record.
                conn.execute("UPDATE groups SET archived = 1 WHERE id = ?", (group_id,))

        conn.execute("DELETE FROM friendships WHERE user_a = ? OR user_b = ?", (me, me))
        conn.execute("DELETE FROM push_subscriptions WHERE username = ?", (me,))
        # Whatever is left: keep the person, drop the account behind them.
        conn.execute("UPDATE members SET username = NULL WHERE username = ?", (me,))

    delete_user_record(me)
    drop_user_sessions(me)
    handler.clear_session()
    return {"ok": True}


def api_activity(handler, data):
    """Recent expenses and payments from ledgers visible to this account."""
    rows = handler.conn.execute("""
        WITH mine AS (
            SELECT g.id, CASE WHEN g.kind = 'pair' THEN COALESCE(
                (SELECT name FROM members WHERE group_id = g.id AND id <> me.id LIMIT 1), g.name)
                ELSE g.name END AS ledger
            FROM groups g JOIN members me ON me.group_id = g.id WHERE me.username = ?
        )
        SELECT 'expense' AS kind, e.id AS id, e.history_group_id AS group_id, m.ledger, e.description AS title,
               e.amount, e.spent_on AS day, e.created_at AS recorded
        FROM mine m JOIN expense_history e ON e.history_group_id = m.id
        UNION ALL
        SELECT 'settlement', s.id, s.group_id, m.ledger, payer.name || ' paid ' || recipient.name,
               s.amount, s.settled_on, s.created_at
        FROM mine m JOIN settlements s ON s.group_id = m.id
        JOIN members payer ON payer.id = s.from_member JOIN members recipient ON recipient.id = s.to_member
        ORDER BY recorded DESC, id DESC, kind LIMIT 50
    """, (handler.user,))
    return {"items": [dict(row) for row in rows]}


def api_summary(handler, data):
    """Everything owed to and by this account, across every group.

    Deliberately not one net number: owing Ravi 500 and being owed 500 by Sam
    is not the same as being square, and showing "0" would imply it is.
    """
    conn = handler.conn
    owed_to_me = owed_by_me = 0
    per_person = {}
    for row in conn.execute(
        """SELECT g.*, m.id AS my_member_id FROM groups g
             JOIN members m ON m.group_id = g.id
            WHERE m.username = ? AND g.archived = 0""",
        (handler.user,),
    ):
        net = balances_for(conn, row["id"])
        for payment in simplify(net):
            if payment["from"] == row["my_member_id"]:
                owed_by_me += payment["amount"]
                key = payment["to"]
                delta = -payment["amount"]
            elif payment["to"] == row["my_member_id"]:
                owed_to_me += payment["amount"]
                key = payment["from"]
                delta = payment["amount"]
            else:
                continue
            member = conn.execute("SELECT name, username FROM members WHERE id = ?", (key,)).fetchone()
            entry = per_person.setdefault(
                (member["username"] or key, row["currency"]),
                {"name": member["name"], "username": member["username"],
                 "group_name": None if member["username"] else row["name"], "currency": row["currency"],
                 "symbol": CURRENCIES.get(row["currency"], row["currency"]), "amount": 0})
            entry["amount"] += delta
    return {
        "owed_to_me": owed_to_me,
        "owed_by_me": owed_by_me,
        "people": sorted((p for p in per_person.values() if p["amount"]),
                         key=lambda p: -abs(p["amount"])),
    }


# Routes are matched in order. `<int>` captures a path segment as an integer and
# passes it to the handler after the request body.
ROUTES = [
    ("POST", r"^/api/signup$", api_signup, False),
    ("POST", r"^/api/login$", api_login, False),
    ("POST", r"^/api/logout$", api_logout, False),
    ("GET", r"^/api/me$", api_me, True),
    ("GET", r"^/api/push$", api_push_settings, True),
    ("POST", r"^/api/push$", api_push_subscribe, True),
    ("POST", r"^/api/push/unsubscribe$", api_push_unsubscribe, True),
    ("GET", r"^/api/summary$", api_summary, True),
    ("GET", r"^/api/activity$", api_activity, True),
    ("GET", r"^/api/friends$", api_friends, True),
    ("POST", r"^/api/friends/request$", api_friend_request, True),
    ("POST", r"^/api/friends/respond$", api_friend_respond, True),
    ("POST", r"^/api/friends/remove$", api_friend_remove, True),
    ("POST", r"^/api/account/delete$", api_delete_account, True),
    ("GET", r"^/api/groups$", api_list_groups, True),
    ("POST", r"^/api/groups$", api_create_group, True),
    ("POST", r"^/api/groups/join$", api_join_group, True),
    ("POST", r"^/api/groups/preview$", api_preview_join, True),
    ("GET", r"^/api/groups/(\d+)$", api_group_detail, True),
    ("PATCH", r"^/api/groups/(\d+)$", api_update_group, True),
    ("DELETE", r"^/api/groups/(\d+)$", api_delete_group, True),
    ("POST", r"^/api/groups/(\d+)/members$", api_add_member, True),
    ("PATCH", r"^/api/groups/(\d+)/members/(\d+)$", api_rename_member, True),
    ("DELETE", r"^/api/groups/(\d+)/members/(\d+)$", api_remove_member, True),
    ("POST", r"^/api/groups/(\d+)/expenses$", api_add_expense, True),
    ("PATCH", r"^/api/groups/(\d+)/expenses/(\d+)$", api_update_expense, True),
    ("DELETE", r"^/api/groups/(\d+)/expenses/(\d+)$", api_delete_expense, True),
    ("POST", r"^/api/groups/(\d+)/settlements$", api_settle, True),
    ("DELETE", r"^/api/groups/(\d+)/settlements/(\d+)$", api_delete_settlement, True),
]
ROUTES = [(m, re.compile(p), fn, auth) for m, p, fn, auth in ROUTES]

STATIC = {
    "/tab.css": ("tab.css", "text/css; charset=utf-8"),
    "/dashboard.js": ("dashboard.js", "application/javascript"),
    "/analytics.js": ("analytics.js", "application/javascript"),
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/login": ("login.html", "text/html; charset=utf-8"),
    "/login.html": ("login.html", "text/html; charset=utf-8"),
    "/manifest.json": ("manifest.json", "application/json"),
    "/sw.js": ("sw.js", "application/javascript"),
    # Public on purpose: the login page links to these, so they have to be
    # readable before anyone has an account. Three names for one page because
    # people look for it under all three.
    "/legal": ("legal.html", "text/html; charset=utf-8"),
    "/privacy": ("legal.html", "text/html; charset=utf-8"),
    "/terms": ("legal.html", "text/html; charset=utf-8"),
}


class Handler(BaseHTTPRequestHandler):
    server_version = "tab"
    protocol_version = "HTTP/1.1"

    # set per request
    user = None
    token = None
    conn = None
    _extra_headers = ()

    def client_ip(self):
        # Behind a reverse proxy the socket address is always the proxy, so the
        # forwarded header is the only thing that distinguishes callers for
        # rate-limiting. It's spoofable by anyone talking to this port directly,
        # which is why lockouts are a speed bump and not the security boundary.
        forwarded = self.headers.get("X-Forwarded-For", "")
        if forwarded:
            return forwarded.split(",")[0].strip()
        return self.client_address[0]

    def set_session(self, username):
        token = new_session(username)
        self._extra_headers = [
            ("Set-Cookie", "%s=%s; Path=/; HttpOnly; SameSite=Lax; Max-Age=%d"
             % (SESSION_COOKIE, token, SESSION_TTL)),
        ]

    def clear_session(self):
        self._extra_headers = [
            ("Set-Cookie", "%s=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0" % SESSION_COOKIE),
        ]

    def read_session(self):
        cookie = SimpleCookie(self.headers.get("Cookie", ""))
        morsel = cookie.get(SESSION_COOKIE)
        self.token = morsel.value if morsel else None
        self.user = session_user(self.token)

    def send_json(self, payload, status=200):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for key, value in self._extra_headers:
            self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def send_file(self, filename, content_type):
        path = os.path.join(HERE, filename)
        try:
            with open(path, "rb") as f:
                body = f.read()
        except OSError:
            self.send_error_page(404, "Not found")
            return
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-cache")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def send_error_page(self, status, message):
        body = ("<!doctype html><meta charset=utf-8><title>%d</title>"
                "<style>body{background:#16161d;color:#dcd7ba;font-family:ui-monospace,monospace;"
                "display:grid;place-items:center;height:100vh;margin:0}</style><p>%s</p>"
                % (status, message)).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def read_body(self):
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0:
            return {}
        if length > MAX_BODY_SIZE:
            raise ApiError("That request is too large", 413)
        raw = self.rfile.read(length)
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise ApiError("Body wasn't valid JSON")
        if not isinstance(data, dict):
            raise ApiError("Body must be a JSON object")
        return data

    def handle_request(self, method):
        self._extra_headers = ()
        path = urlparse(self.path).path
        self.read_session()

        if path.startswith("/api/"):
            self.handle_api(method, path)
            return

        if method != "GET":
            self.send_error_page(405, "Method not allowed")
            return

        # Everything that isn't the API is the app shell. Unauthenticated
        # visitors get the login page instead, so no group data is ever part of
        # a response we hand to a stranger.
        if path in STATIC:
            filename, content_type = STATIC[path]
            if filename == "index.html" and not self.user:
                filename, content_type = "login.html", "text/html; charset=utf-8"
            self.send_file(filename, content_type)
            return
        # Icons are public on purpose: the manifest and home-screen icon have to
        # load on /login too, before anyone has a session. The pattern requires a
        # word character before ".png", so "/icons/.." can't name a directory to
        # walk out of - the only reachable things are the icon files themselves.
        if re.fullmatch(r"/icons/\w[\w-]*\.png", path):
            self.send_file(os.path.join("icons", os.path.basename(path)), "image/png")
            return
        # Client-side routes (/g/12, /join/ABC...) are the shell too.
        if re.fullmatch(r"/(g|join)/[\w-]*", path):
            self.send_file("index.html" if self.user else "login.html",
                           "text/html; charset=utf-8")
            return
        self.send_error_page(404, "Not found")

    def handle_api(self, method, path):
        for route_method, pattern, fn, needs_auth in ROUTES:
            match = pattern.match(path)
            if not match:
                continue
            if route_method != method:
                continue
            try:
                if needs_auth and not self.user:
                    raise ApiError("Please log in", 401)
                data = self.read_body() if method in ("POST", "PATCH", "PUT") else {}
                self.conn = connect()
                try:
                    args = [int(g) for g in match.groups()]
                    result = fn(self, data, *args)
                finally:
                    self.conn.close()
                    self.conn = None
                self.send_json(result)
            except ApiError as exc:
                self.send_json({"error": exc.message}, exc.status)
            except Exception as exc:  # noqa: BLE001 - never leak a traceback to the client
                import traceback
                traceback.print_exc()
                self.send_json({"error": "Something went wrong: %s" % type(exc).__name__}, 500)
            return
        self.send_json({"error": "Not found"}, 404)

    def do_HEAD(self):
        if self.path.partition("?")[0] not in ('/', '/index.html', '/login'):
            self.send_error(501, "HEAD is supported on entry routes only")
            return
        self.do_GET()

    def do_GET(self):
        self.handle_request("GET")

    def do_POST(self):
        self.handle_request("POST")

    def do_PATCH(self):
        self.handle_request("PATCH")

    def do_DELETE(self):
        self.handle_request("DELETE")

    def log_message(self, *args):
        pass


def main():
    init_db()
    if not 0 <= DAILY_HOUR_UTC <= 23:
        raise ValueError("TAB_DAILY_HOUR_UTC must be 0-23")
    threading.Thread(target=push_worker, daemon=True, name="tab-push").start()
    threading.Thread(target=daily_push_loop, daemon=True, name="tab-daily-push").start()
    print("tab listening on http://%s:%d" % (HOST, PORT))
    ThreadingHTTPServer((HOST, PORT), Handler).serve_forever()


if __name__ == "__main__":
    main()
