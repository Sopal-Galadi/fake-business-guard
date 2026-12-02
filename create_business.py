"""Build the fake business database. Run this again any time to reset it."""
import random
import sqlite3
from pathlib import Path

from faker import Faker
from werkzeug.security import generate_password_hash

DB = Path(__file__).parent / "business.db"
# Made-up test logins for this practice app only. Never reuse a real password here.
STAFF = {
    "alice": "practice-pass-alice",  # the normal employee
    "bob": "practice-pass-bob",      # the attacker tries to guess this one
    "carol": "practice-pass-carol",  # the attacker "stole" this one
    "dave": "practice-pass-dave",    # dave, erin and frank: more stolen logins
    "erin": "practice-pass-erin",    # for the stage 2 "stolen team" attack
    "frank": "practice-pass-frank",
}

fake = Faker()
db = sqlite3.connect(DB)
db.executescript("""
DROP TABLE IF EXISTS staff;
DROP TABLE IF EXISTS customers;
DROP TABLE IF EXISTS decoys;
DROP TABLE IF EXISTS events;
CREATE TABLE staff (username TEXT PRIMARY KEY, password_hash TEXT);
CREATE TABLE customers (id INTEGER PRIMARY KEY, name TEXT, email TEXT, address TEXT);
CREATE TABLE decoys (customer_id INTEGER PRIMARY KEY);
CREATE TABLE events (
    id INTEGER PRIMARY KEY,
    clock REAL,  -- seconds; simulated during tests
    username TEXT, action TEXT, amount INTEGER, decision TEXT,
    customer_ids TEXT,  -- customers handed out in full
    masked_ids TEXT     -- customers shown with details hidden
);
""")

for username, password in STAFF.items():
    db.execute("INSERT INTO staff VALUES (?, ?)",
               (username, generate_password_hash(password, method="pbkdf2:sha256")))

for _ in range(500):
    db.execute("INSERT INTO customers (name, email, address) VALUES (?, ?, ?)",
               (fake.name(), fake.safe_email(), fake.address().replace("\n", ", ")))

# Each employee handles customers 1-80, so decoys sit above that.
# Decoys: fake-looking customers that no real employee has a reason to open.
# Anyone who pulls one is almost certainly scraping the whole list.
for customer_id in random.sample(range(100, 501), 5):
    db.execute("INSERT INTO decoys VALUES (?)", (customer_id,))

db.commit()
db.close()
print(f"Created business.db: {len(STAFF)} staff, 500 fake customers, 5 hidden decoys.")
