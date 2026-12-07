"""Your safekeeping agent.

Stage 1 rules: hard limits (too much, too fast, wrong passwords, decoys).
Stage 2 rules: learn each person's normal habits, then flag what doesn't fit.

Every rule has a number at the top you can tune. Tighter numbers catch more
attacks but are more likely to block real employees by mistake.
"""
import risk
import sys
import time
from collections import defaultdict, deque

# Run "scorecard.py off" to see what happens with no guard at all.
GUARD_ON = "off" not in sys.argv
# Fair-comparison baselines, run as "scorecard.py rate" or "scorecard.py anomaly":
#   rate    - only a plain rate limit (per request, per minute, per 10 min, per day)
#   anomaly - the same rate limit PLUS an off-the-shelf IsolationForest on the same request features, trained
#             on the same learning week; flagged requests get the same phone-code check
# Both baselines have the guard's extras (device check, masking, decoys, fakes) off.
import os
_DEBUG = bool(os.environ.get("ANOM_DEBUG"))
BASELINE = next((m for m in ("rate", "anomaly") if m in sys.argv), None)
RATE_DAILY_RECORDS = 150      # baseline "rate": most records one user may take in a day
ANOMALY_QUANTILE = 0.995      # baseline "anomaly": share of normal training requests allowed
USE_DECOYS = BASELINE is None
# Real systems ask for proof (like a code sent to your phone) when something looks
# off, instead of locking you out. Set to False to go back to locking.
USE_PROOF = True
USE_DEVICE_CHECK = BASELINE is None  # new computers must pass a phone-code check first
FREE_UNFAMILIAR_PER_DAY = 3  # new customers a day anyone may open without a check
COMPANY_FREE_PER_DAY = 6     # ...but across the whole company, at most this many a day (tuned: 8 -> 6)
MAX_UNANSWERED_CHECKS = 4    # phone-code checks ignored within 24 h before an account is treated as caught
USE_RISK = True  # use the trained risk model (risk_model.json) if present
TRUSTED_HOURS = 10  # after passing a proof check, don't ask again for this long
TRUSTED_DEVICE_DAYS = 30  # "remember this computer": a device that passed a check

# Stage 1: hard limits
MAX_PER_REQUEST = 50          # records allowed in one request
MAX_PER_10_MINUTES = 100      # records one user may take in 10 minutes
MAX_REQUESTS_PER_MINUTE = 10  # requests one user may make in a minute
PAGES_IN_A_ROW = 3            # reading the list page after page = scraping
PAGES_BEFORE_PROOF = 2        # ask for proof at the 2nd page in a row
ROBOT_GAPS = 3                # this many identical gaps between requests = a script
SIZE_FACTOR = 1.5             # ask for proof above 1.5x someone's usual request size
MAX_WRONG_PASSWORDS = 5       # wrong passwords before an account locks
LOCK_MINUTES = 15             # how long a lock lasts
UNTRUSTED_LOCK_MINUTES = 60   # unknown computers shut out after too many wrong passwords

# Stage 2: habits
HOURS_GRACE = 1           # allow work this many hours outside usual hours
DAILY_VOLUME_FACTOR = 2   # flag a day with more than 2x the usual busiest day
MAX_UNFAMILIAR_PER_DAY = 20   # customers outside someone's usual set, per day
MAX_UNFAMILIAR_PER_WEEK = 40  # ...and over any 7 days, for very patient thieves
COMPANY_UNFAMILIAR_PER_DAY = 30  # all staff together: catches many stolen logins
COMPANY_UNFAMILIAR_PER_WEEK = 40  # all staff over 7 days (real staff peak ~31); tuned 60 -> 40

clock = time.time  # the scorecard swaps in a fake clock to simulate days

wrong_passwords = defaultdict(deque)  # username -> times of wrong passwords (trusted laptop)
wrong_passwords_untrusted = defaultdict(deque)  # same, from unknown computers
untrusted_lock = {}  # username -> until when unknown computers may not log in
free_used = {}       # (user or "company", day) -> unfamiliar customers shown without a check
checks_asked = defaultdict(deque)  # username -> times a phone-code check was asked and not yet passed
records_taken = defaultdict(deque)    # username -> (time, how many records)
recent_requests = defaultdict(deque)  # username -> times of requests
locked = {}                           # username -> (unlock time, reason)
shadowed = set()                      # caught accounts: fed fakes until a human resets them
last_page_end = {}                    # username -> where their last request ended
last_page_size = {}                   # username -> how many their last request asked for
request_times = defaultdict(lambda: deque(maxlen=ROBOT_GAPS + 1))  # for robot rhythm
usual_request_size = defaultdict(int)  # username -> biggest normal request
pages_in_a_row = defaultdict(int)     # username -> consecutive pages read

learning = False
usual_hours = defaultdict(set)                      # username -> hours seen
daily_records = defaultdict(lambda: defaultdict(int))  # username -> day -> count
unfamiliar_today = defaultdict(lambda: defaultdict(int))  # username -> day -> count
company_unfamiliar = defaultdict(int)  # day -> unfamiliar customers, all staff
company_contributors = defaultdict(set)  # day -> who pulled them
usual_busiest_day = {}                              # username -> records
customers_seen = defaultdict(set)                   # username -> customer ids
learned_customers = {}                              # username -> ids from learning


def reset(keep_habits=False):
    """Forget everything (used between tests). Optionally keep learned habits."""
    risk.reset()
    untrusted_lock.clear()
    free_used.clear()
    checks_asked.clear()
    for memory in (wrong_passwords, wrong_passwords_untrusted, records_taken, recent_requests, locked, shadowed,
                   daily_records, customers_seen, last_page_end, pages_in_a_row,
                   unfamiliar_today, company_unfamiliar, company_contributors,
                   last_page_size, request_times):
        memory.clear()
    if keep_habits and _snapshot:
        learned_customers.clear()
        learned_customers.update({u: set(s) for u, s in _snapshot["customers"].items()})
        usual_hours.clear()
        usual_hours.update({u: set(h) for u, h in _snapshot["hours"].items()})
        for username, seen in learned_customers.items():
            customers_seen[username] = set(seen)
    else:
        for memory in (usual_hours, usual_busiest_day, usual_request_size,
                       learned_customers, _snapshot):
            memory.clear()


def start_learning():
    global learning
    reset()
    learning = True


_snapshot = {}  # habits as learned, so each test starts from the same place


_baseline_rows = []
_forest = None
_forest_cut = None


def _fit_anomaly_detector():
    global _forest, _forest_cut
    from sklearn.ensemble import IsolationForest
    import numpy as np
    _forest = IsolationForest(n_estimators=200, random_state=0).fit(np.array(_baseline_rows))
    scores = -_forest.score_samples(np.array(_baseline_rows))
    _forest_cut = float(np.quantile(scores, ANOMALY_QUANTILE))


def finish_learning():
    global learning
    learning = False
    if BASELINE == "anomaly":
        _fit_anomaly_detector()
    for username, days in daily_records.items():
        usual_busiest_day[username] = max(days.values())
    for username, seen in customers_seen.items():
        learned_customers[username] = set(seen)
    _snapshot["customers"] = {u: set(s) for u, s in learned_customers.items()}
    _snapshot["hours"] = {u: set(h) for u, h in usual_hours.items()}
    reset(keep_habits=True)


def hour_and_day(moment):
    return time.gmtime(moment).tm_hour, int(moment // 86400)


def _forget_older_than(queue, seconds, now, get_time=lambda item: item):
    while queue and now - get_time(queue[0]) > seconds:
        queue.popleft()


def free_unfamiliar_ok(username, count):
    """The daily allowance of new customers without a check. Found by the 14B AI
    attacker: it sipped 1-2 records at a time through every stolen account's
    allowance. So: no allowance after a recent warning, and a company-wide cap."""
    now = clock()
    day = int(now // 86400)
    if checks_asked[username] and now - checks_asked[username][-1] < 86400:
        return False  # asked for proof in the last 24 h and hasn't passed it
    mine = free_used.get((username, day), 0)
    company = free_used.get(("company", day), 0)
    if mine + count > FREE_UNFAMILIAR_PER_DAY or company + count > COMPANY_FREE_PER_DAY:
        return False
    free_used[(username, day)] = mine + count
    free_used[("company", day)] = company + count
    return True


def check_asked(username):
    """Real staff answer the code; an attacker can't, so ignored checks add up."""
    if not GUARD_ON or BASELINE:
        return
    now = clock()
    asked = checks_asked[username]
    _forget_older_than(asked, 86400, now)
    asked.append(now)
    if len(asked) >= MAX_UNANSWERED_CHECKS:
        lock(username, f"{len(asked)} phone-code checks ignored in 24 hours", minutes=24 * 60)
        shadowed.add(username)


def check_passed(username):
    checks_asked[username].clear()


def lock(username, reason, minutes=LOCK_MINUTES):
    locked[username] = (clock() + minutes * 60, reason)


def _suspicious(username, reason, verified):
    """A warning sign, not proof of an attack. Ask for proof instead of locking.

    Returns a decision, or None to let the request through.
    """
    if verified:
        return None  # they already proved who they are
    if USE_PROOF:
        return "proof", reason
    lock(username, reason, minutes=24 * 60)
    return "block", reason


def is_familiar(username, customer_id):
    """Is this one of the customers this person normally handles?"""
    usual = learned_customers.get(username)
    return not usual or customer_id in usual


def learn_from_verified(username, customer_ids=(), hour=None):
    """Only activity that passed a proof check teaches the guard what's normal.

    An attacker can't pass the check, so they can't teach it bad habits.
    """
    learned_customers.setdefault(username, set()).update(customer_ids)
    if hour is not None and usual_hours[username]:
        usual_hours[username].add(hour)


def check(username, action, amount, offset=0, verified=False):
    """Decide on a request. Returns (decision, reason).

    decision is "allow", "proof" (ask for a phone code first) or "block".
    offset is where in the customer list the request starts.
    verified is True if this session recently passed a proof check.
    """
    now = clock()
    risk_score = None
    if action == "get_customers":
        risk_score = risk.observe(username, now, amount, offset)
    if not GUARD_ON:
        return "allow", "guard is off"

    if username in locked:
        unlock_time, reason = locked[username]
        if now < unlock_time:
            return "block", f"account locked: {reason}"
        del locked[username]

    if action != "get_customers":
        return "allow", "ok"

    if BASELINE in ("rate", "anomaly"):
        requests = recent_requests[username]
        _forget_older_than(requests, 60, now)
        requests.append(now)
        taken = records_taken[username]
        _forget_older_than(taken, 600, now, get_time=lambda item: item[0])
        _, day = hour_and_day(now)
        if (len(requests) > MAX_REQUESTS_PER_MINUTE or amount > MAX_PER_REQUEST
                or sum(n for _, n in taken) + amount > MAX_PER_10_MINUTES
                or daily_records[username][day] + amount > RATE_DAILY_RECORDS):
            return "block", "rate limit"
    if BASELINE == "rate":
        return "allow", "ok"
    if BASELINE == "anomaly":
        if learning:
            _baseline_rows.append(list(risk.LAST_ROW))
            return "allow", "ok"
        if _forest is not None:
            import numpy as np
            _s = float(-_forest.score_samples(np.array([risk.LAST_ROW]))[0])
            if _DEBUG:
                print("ANOM", username, int(now // 86400), [round(x, 2) for x in risk.LAST_ROW], round(_s, 3), round(_forest_cut, 3), _s > _forest_cut)
            if _s > _forest_cut:
                decision = _suspicious(username, "anomaly detector", verified)
                if decision:
                    return decision
        return "allow", "ok"

    # ---- Stage 1: hard limits ----
    requests = recent_requests[username]
    _forget_older_than(requests, 60, now)
    requests.append(now)
    if len(requests) > MAX_REQUESTS_PER_MINUTE:
        lock(username, "too many requests too fast")
        return "block", "too many requests too fast"

    if amount > MAX_PER_REQUEST:
        return "block", f"asked for {amount} records at once"

    # Robot rhythm: people never make requests at exactly equal gaps; timers do.
    times = request_times[username]
    times.append(now)
    if len(times) == times.maxlen:
        gaps = [b - a for a, b in zip(times, list(times)[1:])]
        if min(gaps) >= 1 and max(gaps) - min(gaps) <= 1:
            decision = _suspicious(username, "requests on an exact timer, like a script",
                                   verified)
            if decision:
                return decision

    # Reading the list page after page, in order and in same-size pages, is what
    # scrapers do. Real staff jump to the customers they need.
    if (amount > 0 and offset == last_page_end.get(username)
            and amount == last_page_size.get(username)):
        pages_in_a_row[username] += 1
    else:
        pages_in_a_row[username] = 1
    last_page_end[username] = offset + amount
    last_page_size[username] = amount
    if pages_in_a_row[username] >= PAGES_IN_A_ROW:
        lock(username, "reading the customer list page by page", minutes=24 * 60)
        return "block", "reading the customer list page by page"
    if pages_in_a_row[username] >= PAGES_BEFORE_PROOF:
        decision = _suspicious(username, "reading the customer list in order", verified)
        if decision:
            return decision

    taken = records_taken[username]
    _forget_older_than(taken, 600, now, get_time=lambda item: item[0])
    if sum(n for _, n in taken) + amount > MAX_PER_10_MINUTES:
        lock(username, "took too many records in 10 minutes")
        return "block", "took too many records in 10 minutes"

    # ---- Stage 2: habits (only once we've learned this person) ----
    hour, day = hour_and_day(now)
    if learning:
        usual_hours[username].add(hour)
        usual_request_size[username] = max(usual_request_size[username], amount)
    elif usual_hours[username]:
        if amount > usual_request_size[username] * SIZE_FACTOR:
            decision = _suspicious(username, "much bigger request than usual", verified)
            if decision:
                return decision
        near_usual = any(abs(hour - h) <= HOURS_GRACE for h in usual_hours[username])
        if not near_usual:
            decision = _suspicious(username, f"working at an unusual hour ({hour}:00)",
                                   verified)
            if decision:
                return decision
            learn_from_verified(username, hour=hour)

        limit = usual_busiest_day[username] * DAILY_VOLUME_FACTOR
        if daily_records[username][day] + amount > limit:
            decision = _suspicious(username, "far more records than a normal day",
                                   verified)
            if decision:
                return decision

    # Trained risk score: catches combinations of small oddities no single rule sees.
    if USE_RISK and not learning and risk_score is not None \
            and risk_score >= risk.model["threshold"]:
        decision = _suspicious(username, f"risk model score {risk_score:.2f}", verified)
        if decision:
            return decision

    return "allow", "ok"


def record_taken(username, customer_ids):
    """Called after a request was allowed. Returns (decision, reason)."""
    now = clock()
    records_taken[username].append((now, len(customer_ids)))
    _, day = hour_and_day(now)
    daily_records[username][day] += len(customer_ids)
    customers_seen[username].update(customer_ids)
    if BASELINE:
        return "allow", "ok"

    # Staff mostly handle the same customers. Many unfamiliar ones in a day
    # means someone is collecting records they have no reason to see.
    usual = learned_customers.get(username)
    if GUARD_ON and not learning and usual:
        unfamiliar = sum(1 for i in customer_ids if i not in usual)
        unfamiliar_today[username][day] += unfamiliar
        if unfamiliar_today[username][day] > MAX_UNFAMILIAR_PER_DAY:
            lock(username, "pulling many customers they never handle", minutes=24 * 60)
            return "block", "pulling many customers they never handle"

        this_week = sum(n for d, n in unfamiliar_today[username].items() if day - d < 7)
        if this_week > MAX_UNFAMILIAR_PER_WEEK:
            lock(username, "slowly collecting unfamiliar customers all week",
                 minutes=7 * 24 * 60)
            return "block", "slowly collecting unfamiliar customers all week"

        # Company-wide: several accounts can each stay under their own limits,
        # but together they stand out. Lock every account that contributed.
        if unfamiliar:
            company_unfamiliar[day] += unfamiliar
            company_contributors[day].add(username)
        week_total = sum(n for d, n in company_unfamiliar.items() if day - d < 7)
        if week_total > COMPANY_UNFAMILIAR_PER_WEEK:
            reason = "company-wide week: several accounts slowly pulling unfamiliar customers"
            for d in range(day - 6, day + 1):
                for person in company_contributors.get(d, ()):
                    lock(person, reason, minutes=7 * 24 * 60)
            return "block", reason
        if company_unfamiliar[day] > COMPANY_UNFAMILIAR_PER_DAY:
            reason = "company-wide spike: several accounts pulling unfamiliar customers"
            for person in company_contributors[day]:
                lock(person, reason, minutes=24 * 60)
            return "block", reason
    return "allow", "ok"


def wrong_password(username, trusted=False):
    """Too many wrong passwords from UNKNOWN computers shuts out unknown computers
    only. The employee's own trusted laptop still logs in normally, so a guesser
    can't lock real staff out of work."""
    if not GUARD_ON:
        return
    now = clock()
    if not trusted:
        attempts = wrong_passwords_untrusted[username]
        _forget_older_than(attempts, 600, now)
        attempts.append(now)
        if len(attempts) >= MAX_WRONG_PASSWORDS:
            untrusted_lock[username] = now + UNTRUSTED_LOCK_MINUTES * 60
        return
    attempts = wrong_passwords[username]
    _forget_older_than(attempts, 600, now)
    attempts.append(now)
    if len(attempts) >= MAX_WRONG_PASSWORDS:
        lock(username, "too many wrong passwords")


def untrusted_locked(username):
    return GUARD_ON and clock() < untrusted_lock.get(username, 0)


def decoy_touched(username):
    """Called when a request returned a decoy. Returns True to block it."""
    if not GUARD_ON or not USE_DECOYS:
        return False
    # A decoy is a near-certain sign of theft, so lock for a full day.
    lock(username, "opened a decoy record", minutes=24 * 60)
    return True


# Tuning harness: tune.py sets numbers through the environment, so many settings can
# be tried at once without editing this file.
import json as _json
import os as _os
for _k, _v in _json.loads(_os.environ.get("GUARD_OVERRIDES", "{}")).items():
    globals()[_k] = _v
