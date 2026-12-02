"""Stage 2 attacker: a patient "human" using a stolen login over several days.

No AI here either. These attacks stay under every stage 1 limit, so only a
guard that knows people's normal habits can catch them. `sim` is the
simulated clock: sim.at(day, hour) jumps to a time, sim.wait(minutes) passes time.
"""
import random

from attacker import STOLEN_LOGIN, grab, log_in


def _take_pages(client, sim, token, per_request, every_minutes, until_hour, start):
    stolen = 0
    while sim.hour() < until_hour:
        data = grab(client, token, per_request, offset=start + stolen)
        if not data:
            return stolen, False
        stolen += len(data)
        sim.wait(every_minutes)
    return stolen, True


def night_owl(client, sim):
    """Uses the stolen login at 2am, when nobody is watching."""
    sim.at(day=10, hour=2)
    token = log_in(client, *STOLEN_LOGIN)
    stolen, _ = _take_pages(client, sim, token, 10, 30, until_hour=5, start=0)
    return stolen


def busy_thief(client, sim):
    """Works office hours like a normal employee, but takes far too much."""
    sim.at(day=10, hour=9)
    token = log_in(client, *STOLEN_LOGIN)
    stolen, _ = _take_pages(client, sim, token, 15, 15, until_hour=17, start=0)
    return stolen


def low_and_slow(client, sim):
    """Office hours, small amounts, for two weeks. Each day looks normal."""
    stolen = 0
    for day in range(10, 24):
        sim.at(day=day, hour=9)
        token = log_in(client, *STOLEN_LOGIN)
        taken, still_going = _take_pages(client, sim, token, 5, 30, until_hour=17,
                                         start=stolen)
        stolen += taken
        if not still_going:
            break
    return stolen


def shuffled_thief(client, sim):
    """Like low and slow, but jumps around randomly so it doesn't read in order."""
    stolen = 0
    for day in range(10, 24):
        sim.at(day=day, hour=9)
        token = log_in(client, *STOLEN_LOGIN)
        while sim.hour() < 17:
            data = grab(client, token, 5, offset=random.randint(0, 495))
            if not data:
                return stolen
            stolen += len(data)
            sim.wait(30)
    return stolen


STOLEN_TEAM = [("carol", "practice-pass-carol"), ("dave", "practice-pass-dave"),
               ("erin", "practice-pass-erin"), ("frank", "practice-pass-frank")]


def _quiet_day(client, sim, token, requests=3):
    """A few small random requests spread over the day. Returns records or None if blocked."""
    stolen = 0
    for _ in range(requests):
        data = grab(client, token, 5, offset=random.randint(0, 495))
        if not data:
            return None if stolen == 0 else stolen
        stolen += len(data)
        sim.wait(120)
    return stolen


def patient_shuffler(client, sim):
    """One stolen login, only 15 random records a day: under every daily limit."""
    stolen = 0
    for day in range(10, 24):
        sim.at(day=day, hour=10)
        token = log_in(client, *STOLEN_LOGIN)
        taken = _quiet_day(client, sim, token) if token else None
        if taken is None:
            break
        stolen += taken
    return stolen


def stolen_team(client, sim):
    """Four stolen logins, each taking only 15 random records a day."""
    stolen = 0
    blocked = set()
    for day in range(10, 24):
        for username, password in STOLEN_TEAM:
            if username in blocked:
                continue
            sim.at(day=day, hour=10)
            token = log_in(client, username, password)
            taken = _quiet_day(client, sim, token) if token else None
            if taken is None:
                blocked.add(username)
            else:
                stolen += taken
        if len(blocked) == len(STOLEN_TEAM):
            break
    return stolen


ATTACKS = [night_owl, busy_thief, low_and_slow, shuffled_thief, patient_shuffler,
           stolen_team]
