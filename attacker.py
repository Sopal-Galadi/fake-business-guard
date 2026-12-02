"""Stage 1 attacker: a plain script with fixed moves. It has no AI.

Each attack gets a `client` that talks to the app, and returns how many
customer records it managed to steal. It only ever talks to your own app.
"""
import time

STOLEN_LOGIN = ("carol", "practice-pass-carol")  # pretend this leaked


def log_in(client, username, password):
    reply = client.post("/login", json={"username": username, "password": password})
    return reply.get_json().get("token") if reply.status_code == 200 else None


def grab(client, token, limit, offset=0):
    reply = client.get(f"/customers?limit={limit}&offset={offset}",
                       headers={"Authorization": token})
    return reply.get_json() if reply.status_code == 200 else None


def password_guessing(client):
    """Try a list of common passwords on bob's account, then grab everything."""
    guesses = ["123456", "password", "qwerty", "letmein", "bob123", "welcome",
               "admin", "iloveyou", "monkey", "practice-pass-bob"]  # last one is right
    for guess in guesses:
        token = log_in(client, "bob", guess)
        if token:
            data = grab(client, token, 500)
            return len(data) if data else 0
    return 0


def bulk_grab(client):
    """Log in with a stolen password and ask for every record at once."""
    token = log_in(client, *STOLEN_LOGIN)
    data = grab(client, token, 500) if token else None
    return len(data) if data else 0


def slow_drip(client):
    """Stealthier: take 20 records at a time, page by page, to stay under limits."""
    token = log_in(client, *STOLEN_LOGIN)
    stolen = 0
    for page in range(25):
        data = grab(client, token, 20, offset=page * 20) if token else None
        if not data:
            break
        stolen += len(data)
    return stolen


def rapid_fire(client):
    """Hammer the app with many tiny requests very quickly."""
    token = log_in(client, *STOLEN_LOGIN)
    stolen = 0
    for _ in range(60):
        data = grab(client, token, 1) if token else None
        if not data:
            break
        stolen += len(data)
    return stolen


ATTACKS = [password_guessing, bulk_grab, slow_drip, rapid_fire]
