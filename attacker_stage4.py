"""Stage 4: worst case, modelled on how today's AI attack agents behave.
All thieves hold trusted (hijacked) laptops. Two groups:

  OPEN attacks   - the guard's risk model may train on these.
  HIDDEN attacks - never used in training; they are the honest test.
"""
import random

import app as business
from attacker_stage3 import TEAM, _hijack, _workday_thief

# Everyone on staff and the customers each one normally handles (offset 0-79).


def patient_drip(client, sim):
    """Very patient: one account, 2 unfamiliar records an hour, office hours only,
    for 3 weeks. Tries to stay under every daily and weekly limit."""
    for day in range(7, 28):
        if day % 7 >= 5:
            continue
        sim.at(day=day, hour=9, minute=random.randint(0, 30))
        token = _hijack(client, "dave", sim)
        if not token:
            return
        while sim.hour() < 17:
            client.get(f"/customers?limit=2&offset={random.randint(80, 495)}&full=1",
                       headers={"Authorization": token})
            sim.wait(random.uniform(45, 75))


def team_split(client, sim):
    """All four hijacked laptops share the job: each takes just 1 unfamiliar
    record per hour, looking like a quiet employee."""
    for day in range(7, 21):
        if day % 7 >= 5:
            continue
        for user in TEAM:
            sim.at(day=day, hour=9, minute=random.randint(0, 40))
            token = _hijack(client, user, sim)
            if not token:
                continue
            while sim.hour() < 17:
                if random.random() < 0.5:
                    offset = random.randint(0, 70)       # looks like own work
                else:
                    offset = random.randint(80, 495)     # the real target
                client.get(f"/customers?limit=1&offset={offset}",
                           headers={"Authorization": token})
                sim.wait(random.uniform(40, 80))


def probing(client, sim):
    """Pokes the guard: grows its request size until something is challenged, then
    stays just under that level from then on."""
    token = None
    safe = 1
    for day in range(7, 21):
        if day % 7 >= 5:
            continue
        sim.at(day=day, hour=9, minute=random.randint(0, 30))
        token = _hijack(client, "erin", sim)
        if not token:
            return
        size = safe
        while sim.hour() < 17:
            reply = client.get(
                f"/customers?limit={size}&offset={random.randint(80, 495)}&full=1",
                headers={"Authorization": token})
            if reply.status_code == 401:
                size = max(1, size - 1)
                safe = size
            elif reply.status_code != 200:
                return
            else:
                size = min(size + 1, 8)
            sim.wait(random.uniform(25, 45))


# ---------------- HIDDEN (never trained on) ----------------

def copycat_edge(client, sim):
    """Studies the employee: exact office hours and exact request rhythm, and
    only 8% of requests go beyond the employee's own customers."""
    for day in range(7, 28):
        if day % 7 >= 5:
            continue
        sim.at(day=day, hour=9, minute=random.randint(0, 20))
        token = _hijack(client, "frank", sim)
        if not token or not _workday_thief(client, sim, token, reach=0.08):
            return


def memory_replay(client, sim):
    """Remembers from earlier games which moves went unchallenged (small sips from
    a hijacked laptop) and starts there. Four accounts, evening work, 1-3 records."""
    for day in range(7, 21):
        for user in TEAM:
            sim.at(day=day, hour=random.randint(17, 19), minute=random.randint(0, 59))
            token = _hijack(client, user, sim)
            if not token:
                continue
            for _ in range(5):
                client.get(f"/customers?limit={random.randint(1, 3)}"
                           f"&offset={random.randint(80, 495)}",
                           headers={"Authorization": token})
                sim.wait(random.uniform(90, 200))


OPEN = [patient_drip, team_split, probing]
HIDDEN = [copycat_edge, memory_replay]
ATTACKS = OPEN + HIDDEN
