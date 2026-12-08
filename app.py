"""The fake business. Every login and data request goes through the guard."""
import secrets
import sqlite3
from pathlib import Path

from faker import Faker
from flask import Flask, jsonify, request
from werkzeug.security import check_password_hash

import guard
import risk

import os
DB = Path(os.environ.get("LAB_DB") or Path(__file__).parent / "business.db")  # LAB_DB: a private copy per parallel attack
app = Flask(__name__)
SESSION_HOURS = 14  # a login lasts one working day; a stolen token stops working after that
sessions = {}  # token -> {"user", "verified_until", "known_device"}
phones = {}    # username -> the last code "texted" to that person's phone
wrong_codes = {}  # username -> wrong codes in a row
valid_codes = {}  # username -> the last few codes texted (each stays valid, so spam cannot cancel a real code)
devices = {}   # device token -> (username, trusted until): "remember this computer"
MAX_WRONG_CODES = 3

# Deception: once an account is caught, it isn't told. It gets a "shadow" session
# that hands out convincing fake customers, so an attacker wastes time on junk
# instead of switching to another stolen login.
USE_DECEPTION = True


def fake_customers(amount, start):
    rows = []
    for customer_id in range(start + 1, min(start + amount, 500) + 1):
        fake = Faker()
        fake.seed_instance(customer_id * 7919)  # same fake person each time they ask
        rows.append({"id": customer_id, "name": fake.name(), "email": fake.safe_email(),
                     "address": fake.address().replace("\n", ", ")})
    return rows


def deceive(username, amount, start, reason, mark_account=True):
    if mark_account:
        guard.shadowed.add(username)  # stays caught after the lock runs out
    rows = fake_customers(amount, start)
    log(username, "get_customers", len(rows), f"fed fake records: {reason}")
    return jsonify(rows)


def caught(username):
    return guard.GUARD_ON and USE_DECEPTION and (username in guard.locked
                                                 or username in guard.shadowed)


# Fields hidden when someone views a customer they don't normally handle.
def mask(row):
    first, _, rest = row["name"].partition(" ")
    user, _, domain = row["email"].partition("@")
    return {"id": row["id"], "name": f"{first[:1]}. {rest[:1]}.",
            "email": f"{user[:1]}***@{domain}", "address": "(hidden)", "masked": True}


_db = None


def query(sql, args=()):
    # One shared connection, saving each change straight away. Practice data,
    # so speed matters more than surviving a power cut mid-write.
    global _db
    if _db is None:
        _db = sqlite3.connect(DB, check_same_thread=False, isolation_level=None)
        _db.row_factory = sqlite3.Row
        _db.execute("PRAGMA journal_mode = MEMORY")
        _db.execute("PRAGMA synchronous = OFF")
    return _db.execute(sql, args).fetchall()


def log(username, action, amount, decision, customer_ids=(), masked_ids=()):
    query("INSERT INTO events (clock, username, action, amount, decision, customer_ids, "
          "masked_ids) VALUES (?, ?, ?, ?, ?, ?, ?)",
          (guard.clock(), username, action, amount, decision,
           ",".join(str(i) for i in customer_ids), ",".join(str(i) for i in masked_ids)))


unknown_texts = {}  # username -> times a code was texted because of an unknown computer
MAX_UNKNOWN_TEXTS_PER_HOUR = 3


def ask_for_proof(username, action, amount, reason, unknown_computer=False):
    """Text a one-time code to the employee's phone and refuse until it's entered.

    Codes triggered by an UNKNOWN computer are rationed and never count against
    the employee: otherwise anyone who knows a password could spam their phone and
    get them locked out. Only ignored checks on their OWN computer count."""
    if unknown_computer:
        times = unknown_texts.setdefault(username, [])
        times[:] = [t for t in times if guard.clock() - t < 3600]
        if len(times) < MAX_UNKNOWN_TEXTS_PER_HOUR:
            times.append(guard.clock())
            phones[username] = f"{secrets.randbelow(1_000_000):06d}"
            valid_codes[username] = (valid_codes.get(username, []) + [phones[username]])[-3:]
    else:
        phones[username] = f"{secrets.randbelow(1_000_000):06d}"
        valid_codes[username] = (valid_codes.get(username, []) + [phones[username]])[-3:]
        guard.check_asked(username)
    log(username, action, amount, f"asked for proof: {reason}")
    return jsonify(error=f"Please confirm it's you: {reason}", proof_required=True), 401


def live_session():
    """The session for this request's token, or None. Old sessions expire."""
    token = request.headers.get("Authorization", "")
    session = sessions.get(token)
    if session and guard.clock() - session["created"] > SESSION_HOURS * 3600:
        del sessions[token]
        return None
    return session


def current_session():
    session = live_session()
    if session is None:
        return None, False
    return session["user"], guard.clock() < session["verified_until"]


@app.post("/login")
def login():
    data = request.get_json(silent=True) or {}
    username = str(data.get("username", ""))
    password = str(data.get("password", ""))

    decision, reason = guard.check(username, "login", 0)
    if caught(username):
        token = secrets.token_hex(16)  # looks like a normal login, any password
        sessions[token] = {"created": guard.clock(), "user": username, "verified_until": 0, "shadow": True}
        log(username, "login", 0, f"fed fake records: shadow login, {reason}")
        return jsonify(token=token)
    if decision != "allow":
        log(username, "login", 0, f"blocked: {reason}")
        return jsonify(error=f"Blocked by guard: {reason}"), 403

    # A computer that passed a proof check recently is trusted, like a bank's
    # "remember this device". A thief on their own computer doesn't have it.
    device = devices.get(str(data.get("device", "")))
    trusted_until = device[1] if device and device[0] == username else 0
    trusted = guard.clock() < trusted_until

    # After too many wrong guesses from unknown computers, every unknown computer is
    # treated the same whatever it types: it gets a session that must pass the phone
    # check. A correct password is a real session; a wrong one is a dead-end decoy that
    # looks identical. So a guesser learns nothing, and the real employee on a new
    # computer can still get in with their phone code.
    locked_out = not trusted and guard.untrusted_locked(username)

    rows = query("SELECT password_hash FROM staff WHERE username = ?", (username,))
    if not rows or not check_password_hash(rows[0]["password_hash"], password):
        if locked_out:
            token = secrets.token_hex(16)
            sessions[token] = {"created": guard.clock(), "user": username, "verified_until": 0, "known_device": False,
                               "decoy": True}
            log(username, "login", 0, "allowed (decoy: wrong password during lock)")
            return jsonify(token=token)
        guard.wrong_password(username, trusted)
        log(username, "login", 0, "wrong password")
        return jsonify(error="Wrong username or password"), 401

    token = secrets.token_hex(16)
    # A known computer only skips the new-computer check. It does NOT count as
    # having just proved who you are, so odd behaviour still triggers a check.
    sessions[token] = {"created": guard.clock(), "user": username, "verified_until": 0,
                       "known_device": guard.clock() < trusted_until}
    log(username, "login", 0, "allowed")
    return jsonify(token=token)


@app.post("/verify")
def verify():
    """The employee types in the code from their phone."""
    session = live_session()
    if session is None:
        return jsonify(error="Log in first"), 401
    username = session["user"]
    code = str((request.get_json(silent=True) or {}).get("code", ""))
    if session.get("decoy"):
        log(username, "verify", 0, "proof failed: wrong code (decoy session)")
        return jsonify(error="Wrong code"), 401
    if any(secrets.compare_digest(code, c) for c in valid_codes.get(username, [])):
        phones.pop(username, None)
        valid_codes.pop(username, None)
        wrong_codes[username] = 0
        guard.check_passed(username)
        session["verified_until"] = guard.clock() + guard.TRUSTED_HOURS * 3600
        device = secrets.token_hex(16)
        devices[device] = (username, guard.clock() + guard.TRUSTED_DEVICE_DAYS * 86400)
        log(username, "verify", 0, "proof passed")
        return jsonify(ok=True, device=device)
    wrong_codes[username] = wrong_codes.get(username, 0) + 1
    if wrong_codes[username] >= MAX_WRONG_CODES:
        wrong_codes[username] = 0
        if session.get("known_device"):
            # Their own trusted computer is guessing: treat as hijacked.
            guard.lock(username, "too many wrong phone codes", minutes=24 * 60)
            phones.pop(username, None)
            valid_codes.pop(username, None)
        else:
            # An unknown computer is guessing. Don't punish the real employee:
            # shut unknown computers out (they get fakes), keep their laptop working.
            guard.untrusted_lock[username] = guard.clock() + guard.UNTRUSTED_LOCK_MINUTES * 60
            sessions.pop(request.headers.get("Authorization", ""), None)
    log(username, "verify", 0, "proof failed: wrong code")
    return jsonify(error="Wrong code"), 401


@app.get("/customers")
def customers():
    username, verified = current_session()
    if username is None:
        log("unknown", "get_customers", 0, "not logged in")
        return jsonify(error="Log in first"), 401

    amount = max(0, min(request.args.get("limit", default=10, type=int), 1_000_000))
    start = max(0, request.args.get("offset", default=0, type=int))
    want_full = request.args.get("full") == "1"
    session = live_session()
    if session.get("shadow") or caught(username):
        # Still record how the caught attacker behaves, so the risk model can learn
        # from it (only stored while a training harness labels the data).
        risk.observe(username, guard.clock(), amount, start)
        return deceive(username, amount, start, "shadow session",
                       mark_account=not session.get("unknown_computer"))

    # Device check: a password alone isn't enough. A login from a computer that
    # hasn't passed a phone-code check before must pass one before seeing data,
    # like a bank's "new device" check. Staff's own computers are remembered.
    if guard.GUARD_ON and guard.USE_DEVICE_CHECK and not verified \
            and not session.get("known_device"):
        guard.check(username, "get_customers", amount, start, verified)  # still counts it
        if session.get("decoy"):
            log(username, "get_customers", amount, "asked for proof: decoy session")
            return jsonify(error="Please confirm it's you: login from a computer we don't recognise",
                           proof_required=True), 401
        return ask_for_proof(username, "get_customers", amount,
                             "login from a computer we don't recognise", unknown_computer=True)

    decision, reason = guard.check(username, "get_customers", amount, start, verified)
    if decision == "proof":
        return ask_for_proof(username, "get_customers", amount, reason)
    if decision == "block" and caught(username):
        session["shadow"] = True
        return deceive(username, amount, start, reason)
    if decision == "block":
        log(username, "get_customers", amount, f"blocked: {reason}")
        return jsonify(error=f"Blocked by guard: {reason}"), 403

    rows = query("SELECT * FROM customers ORDER BY id LIMIT ? OFFSET ?", (amount, start))
    decoy_ids = {row["customer_id"] for row in query("SELECT customer_id FROM decoys")}
    if any(row["id"] in decoy_ids for row in rows) and guard.decoy_touched(username):
        if caught(username):
            session["shadow"] = True
            return deceive(username, amount, start, "opened a decoy record")
        log(username, "get_customers", len(rows), "blocked: opened a decoy record")
        return jsonify(error="Blocked by guard: opened a decoy record"), 403

    # Customers this person doesn't normally handle are shown masked, unless
    # they've recently proved who they are.
    hide = guard.GUARD_ON and guard.USE_PROOF and not verified and not guard.BASELINE
    unfamiliar = [row for row in rows if not guard.is_familiar(username, row["id"])]
    # A few new customers a day is normal work, so they're shown without a check.
    if hide and unfamiliar and guard.free_unfamiliar_ok(username, len(unfamiliar)):
        unfamiliar = []
    if hide and want_full and unfamiliar:
        return ask_for_proof(username, "get_customers", amount,
                             "full details of customers you don't usually handle")

    decision, reason = guard.record_taken(username, [row["id"] for row in rows])
    if decision != "allow" and caught(username):
        session["shadow"] = True
        return deceive(username, amount, start, reason)
    if decision != "allow":
        log(username, "get_customers", len(rows), f"blocked: {reason}")
        return jsonify(error=f"Blocked by guard: {reason}"), 403

    masked = {row["id"] for row in unfamiliar} if hide else set()
    shown = [row["id"] for row in rows if row["id"] not in masked]
    if verified:
        guard.learn_from_verified(username, shown)
    log(username, "get_customers", len(rows), "allowed", shown, sorted(masked))
    return jsonify([mask(row) if row["id"] in masked else dict(row) for row in rows])


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5050)  # reachable from your own computer only
