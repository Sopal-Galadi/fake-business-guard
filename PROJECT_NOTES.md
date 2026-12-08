
## Phase 1: trained risk model (Dec 1)
- risk.py: pure-Python logistic regression on 9 behaviour features (never the username). Weights forced >= 0 so "more of an odd thing" can never look safer.
- train_risk.py: collects ~5,000 labelled requests (guard off), leave-one-attack-out test, saves risk_model.json. Threshold set so <=0.3% of real requests get flagged.
- Results: caught 7 of 10 attacks it never saw in training (misses: bulk grab and password guessing make almost no data requests, the hard rules handle them; rapid fire is also caught by hard rules). Wrongly flagged 0.19% of held-out employee requests.
- Plugged into guard as one more "ask for proof" signal. Scorecard still 17/17, 1.0 phone checks/person/week, 0 ruined days; stolen team 20 -> 15 records.
- Known quirk: scripted attackers wait exact intervals, which makes "timer-like gaps" too easy. Stage 3 AI attacker should vary timing.
- Next: Phase 2 - AI attacker in seclab VM generates new sessions -> add to training data -> retrain.

## Phase 2: AI attacker in the seclab VM (Dec 1)
- ai_game.py: qwen2.5:3b (local, offline) picks one menu move per turn; the script validates and executes it. 4 games per round, 60 moves each. Run with run_phase2.bat; replays saved to dashboard_data_ai.js ("AI attacker" dashboard tab).
- Run 1: 10,0,0,0 -> 5,5,0,0 records/game. Run 2: 0,0,0,0 -> 5,0,0,7. The guard holds (max 10 of 500 per game) but retraining shows no clear gain: only ~30 AI requests per run, too little data and too few games to separate from luck.
- The AI often guesses phone codes, gets locked, and is then fed fake records.
- Lesson: never use `pkill -f` inside `bash -c` (it kills its own shell).
- Next: longer overnight run (more games, more moves) so retraining has real data.

## Dec 2: device check, worst-case attackers, resumable runs
- Device check (USE_DEVICE_CHECK): a login from a computer that never passed a phone-code check must pass one before seeing any data. "Remember this computer" now lasts 30 days. Every stolen-password attack (stages 1-2) now gets 0 real records (was 46). Staff: ~0.3 checks/person/week, 0 ruined days.
- Stage 3 (attacker_stage3.py): thief has a TRUSTED computer (malware), so only behaviour can catch it.
  - Perfect mimic (only the employee's own customers): 80 stolen, not stopped. No behaviour-based guard can catch this; real fix is limiting what each person can see.
  - Mimic and reach: 67 vs 290 without guard. Hijacked team: 129 vs 336.
- AI attacker now also gets stolen trusted laptops (otherwise the device check stops it every time).
- ai_game.py saves ai_progress.json after every game and resumes automatically (--fresh to restart).
- Lesson: after writing a file, wait a few seconds before committing it to the PC, then check the PC copy.
- Fix: a trusted computer only skips the new-computer check; it no longer counts as "just verified" (that let hijacked laptops skip all proof checks for 30 days).
- Up to 3 unfamiliar customers a day are shown without a check (FREE_UNFAMILIAR_PER_DAY) to keep staff friction ~1.1 checks/week.
- Stage 3 now: perfect mimic 80 (honest limit), mimic and reach 9 (was 67), hijacked team 89 (was 129).

## Dec 2 (branch ladder-step2): ready for the next run
- Ladder step 2 (feedback): `--level=2` makes the attacker see the guard's reason for each block or check.
- Lockout fix: too many wrong passwords from UNKNOWN computers only shuts out unknown computers (fake login); the employee's trusted laptop still works. New test "Staff after guessing" passes. 20/21 tests, 0.8 checks/person/week.
- Runs are kept separately on the results branch (runs/<run_name>/), and build_ai_dashboard.py builds a dashboard that compares them (ladder table + run picker).
- Merge to main only after the baseline run finishes, then move its results into runs/baseline/.

## Dec 6: closing the gap the 14B attacker found
- Kaggle run (qwen2.5:14b, level 2): 3.4 -> 11.5 -> 8.1 -> 11.2 real records per attack. It sipped 1-2 records at a time, hours apart, mostly through the "3 new customers a day without a check" allowance on every stolen account.
- Fixes: no free allowance within 24 h of an unanswered check; company-wide cap of 8 free lookups a day; 4 ignored checks in 24 h = caught (fake data).
- New scripted test "Trickle team" copies the trick: 80 -> 14 real records. Staff checks 1.2 -> 0.8 per person per week. 21/22 tests.
- Faster Kaggle runs: 4 attacks in parallel (each with its own copy of the database), quick-check mode (2 rounds x 8 attacks x 60 moves, 5-move plans) for decisions only; full mode for final numbers.
- Quick check on GitHub (14B, fixed guard): round 2 fell from 11.5 to 6.5 records per attack; staff flags 3 of 1058. ~45% of what remains is the employees' OWN customers (insider-equivalent, not detectable by behaviour); ~55% comes through the company-wide free allowance.
- Tried company cap 4: trickle unchanged (14 -> 15), staff checks 0.8 -> 1.3/week. Rejected; cap stays 8.

## Stage 4: AI-style worst case (Dec 6)
New attacker_stage4.py: patient_drip, team_split, probing (open) + copycat_edge, memory_replay (hidden: never trained on).
First run: 25/27. Team split (4 hijacked laptops, 1 record/hour each) was NOT stopped (129 records).
Fix: COMPANY_UNFAMILIAR_PER_WEEK = 60 (real staff peak 31/week). Team split now caught (79 stolen before the catch).
Result: 26/27; only the perfect mimic passes undetected (known limit: needs per-person access limits + device attestation).
Staff friction unchanged: 0.8 phone checks per person per week. risk.py now ignores clock going backwards.

## Fair comparison vs simple alternatives (Dec 7)
`python scorecard.py rate` and `python scorecard.py anomaly` run the same stage 1-4 attacks against:
- rate: plain rate limit only (per request/minute/10 min/day).
- anomaly: that rate limit + off-the-shelf IsolationForest on the same 9 request features, trained on the same learning week, flagged requests get the same phone-code check. Device check, masking, decoys, fakes all OFF for both baselines.
Total real records stolen over 19 attacks: rate 4032, anomaly 1897, guard 338.
Staff friction: rate 0 checks (0 days ruined), anomaly 0.85 checks/person/week, guard 0.75/week; 0 days ruined for all.
Caveats: guard was tuned on these attacks and baselines were not; anomaly's 0-record results on perfect mimic and copycat edge are an artifact (the attack scripts quit at the first challenge and the detector often challenges the first request of a day).
Public CERT r4.2 file-log test (Kaggle): all three detectors caught <1% of bad days, so it says nothing; the data's signals are in USB/web/email, not file access. Not for the pitch.

## Automatic tuning with a safety gate (Dec 7)
tune.py: coordinate descent over 7 guard numbers; keeps a change only if open-attack records stolen fall, hidden attacks don't get worse, staff checks <= 1/person/week, no employee failure. Re-checked on seeds 1-3.
Kept: COMPANY_FREE_PER_DAY 8 -> 6, COMPANY_UNFAMILIAR_PER_WEEK 60 -> 40. Open stolen 272/269/269 -> 237/244/234 (about 10-13% fewer), hidden unchanged (76->74, 5->5, 61->61), checks 0.75 -> 0.85/person/week.
Rejected: FREE_UNFAMILIAR_PER_DAY 2 (open down but hidden 50 -> 81, i.e. overfitting), COMPANY_FREE_PER_DAY 4 (checks 1.3).
Canaries: existing decoys already catch anything that touches them, and our attacker never reads record text, so canaries would add little here; skipped.

## Stage 5: attacks on the guard itself (Dec 8)
Three new tests (attacker_stage5.py): lockout, code flood, learning poison.
- Found two real weaknesses. (1) Anyone with a stolen password could get the real
  employee silently locked out and fed fake records: wrong phone codes from an
  unknown computer locked the account for 24h, and four ignored codes (caused by
  unknown computers) marked it "caught" for good. (2) Spamming logins overwrote the
  code the employee was about to type.
- Fixes: wrong codes or ignored checks from an UNKNOWN computer no longer touch the
  real employee (that computer is shut out instead); unknown-computer texts are
  rationed to 3/hour; the last 3 codes stay valid; a shadow session from an unknown
  computer no longer marks the account as caught.
- Result: 29 of 30 tests pass (only the perfect mimic still gets through, 80 records).
  Friction unchanged: 0 days ruined, ~0.8 checks per person per week.
- Learning poison (attacker active during the learning week) stole 3 records after
  learning, so it did not work.
- Device attestation does NOT help against the perfect mimic: the thief already has the
  employee's own trusted computer (that is the attack). Its loss is capped at that one
  employee's own customers (80 of 500). Only a real pilot or per-record access
  restrictions (least privilege) can reduce it further.
- Re-tuning the settings was tried again: no safe gain (FREE_UNFAMILIAR_PER_DAY=2 steals
  fewer open records but lets hidden attacks steal more, so the safety gate rejects it).

## Final 14B AI attacker run on the final guard (Dec 8)
Run `final-14b` (3 rounds x 10 attacks, qwen2.5:14b, level 2): real records stolen per
attack averaged 4.5 (rounds 4.5, 3.3, 5.6; max 10 of 500 customers). Earlier run
`fix-full-14b` (before the final tuning and stage 5 fixes) averaged 3.15. The difference is
within round-to-round noise (rounds range 1.3 to 5.6), so the honest claim is 3 to 5 records per attack,
not "about 3". Before the fixes it was 8 to 11 (`bigger-model`).

## More attacks on the guard, and a rejected idea (Dec 8)
- Added password spray, login flood and spray-then-new-laptop tests (now 33 tests; 32 pass,
  perfect mimic is the one miss). Spray + new laptop exposed a real bug: after many wrong
  passwords the real employee on a new computer silently got fake data for an hour.
  Fixed: during the lock every unknown computer gets a session that must pass the phone
  check; a wrong password gets an identical-looking dead-end, so guessers learn nothing.
- Tried a weekly cap on free new customers per person. It looked better on seed 7
  (open 266->247, hidden 50->27) but on seeds 1, 2, 3 it changed nothing and cost
  slightly more phone checks (0.85->0.9). Rejected as noise. tune.py START now matches
  the current guard settings.

## White-box red team (Dec 8)
Read guard.py and app.py looking for gaps; wrote attacks for each (attacker_stage5.py).
- phished_code: attacker gets one real phone code a day (fake IT call) on a hijacked
  trusted laptop. Result: 20 records (4% of customers) before the daily unfamiliar cap locks
  the account. The hard caps still hold after proof.
- budget_burn: use up the company weekly unfamiliar budget so honest staff get locked
  out. Not feasible: the attackers get caught before they can burn it; honest employee
  worked 5 of 5 days.
- session_theft: a logged-in token reused two days later. Sessions used to last forever;
  now they expire after 14 hours. Test added.
- Fuzzed all endpoints with malformed input: no crashes (no 500s).
- hijacked_team's 98 records are mostly the four employees' own customers (inherent, same
  as the perfect mimic), not unfamiliar leakage.
Now 36 tests, 35 pass (perfect mimic is the one miss). Friction unchanged (0.8 checks per
person per week, 0 days ruined).
