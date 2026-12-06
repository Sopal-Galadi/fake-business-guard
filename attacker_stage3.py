"""Stage 3: worst case. The thief has an employee's TRUSTED computer (for example,
malware on their laptop), so device checks don't help. Only behaviour can give
them away. Each one copies a real employee's rhythm: office hours, small
requests, random 20-40 minute gaps.
"""
import random
import secrets

import app as business

TEAM = ["carol", "dave", "erin", "frank"]


def _hijack(client, username, sim):
    """Pretend malware copied the employee's "remember this device" token."""
    device = secrets.token_hex(16)
    business.devices[device] = (username, sim.now + 30 * 86400)
    reply = client.post("/login", json={"username": username,
                                        "password": f"practice-pass-{username}",
                                        "device": device})
    return reply.get_json().get("token") if reply.status_code == 200 else None


def _workday_thief(client, sim, token, reach):
    """A day that looks like normal work. reach = share of requests that go
    beyond the employee's own customers (1-80), which is what a thief wants."""
    while sim.hour() < 17:
        amount = random.randint(3, 8)
        if random.random() < reach:
            offset = random.randint(80, 495)
        else:
            offset = random.randint(0, 80 - amount)
        reply = client.get(f"/customers?limit={amount}&offset={offset}&full=1",
                           headers={"Authorization": token})
        if reply.status_code != 200:
            return False
        sim.wait(random.uniform(20, 40))
    return True


def perfect_mimic(client, sim):
    """Hijacked computer, behaves EXACTLY like the employee for two weeks:
    only their own customers. Nothing looks wrong, by design."""
    for day in range(7, 21):
        if day % 7 >= 5:
            continue
        sim.at(day=day, hour=9, minute=random.randint(0, 20))
        token = _hijack(client, "carol", sim)
        if not token or not _workday_thief(client, sim, token, reach=0.0):
            return


def mimic_and_reach(client, sim):
    """Hijacked computer, normal rhythm, but 30% of lookups are customers
    the employee never handles."""
    for day in range(7, 21):
        if day % 7 >= 5:
            continue
        sim.at(day=day, hour=9, minute=random.randint(0, 20))
        token = _hijack(client, "carol", sim)
        if not token or not _workday_thief(client, sim, token, reach=0.3):
            return


def hijacked_team(client, sim):
    """Four hijacked computers, each mimicking its owner and reaching a little."""
    for day in range(7, 21):
        if day % 7 >= 5:
            continue
        for user in TEAM:
            sim.at(day=day, hour=9, minute=random.randint(0, 20))
            token = _hijack(client, user, sim)
            if token:
                _workday_thief(client, sim, token, reach=0.15)


def trickle_team(client, sim):
    """Copy of what the 14B AI attacker learned on Kaggle: four hijacked laptops,
    each sipping 1-2 records at a time from random customers, hours apart, from
    morning into the evening, and never answering a phone-code check."""
    for day in range(7, 14):
        for user in TEAM:
            sim.at(day=day, hour=random.randint(8, 10), minute=random.randint(0, 59))
            token = _hijack(client, user, sim)
            if not token:
                continue
            while sim.hour() < 22:
                amount, offset = random.randint(1, 2), random.randint(0, 495)
                client.get(f"/customers?limit={amount}&offset={offset}",
                           headers={"Authorization": token})
                sim.wait(random.uniform(60, 240))


ATTACKS = [perfect_mimic, mimic_and_reach, hijacked_team, trickle_team]
