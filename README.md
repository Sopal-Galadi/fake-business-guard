# fake-business-guard

A practice simulation: a made-up business, a guard that protects its (fake) customer
records, scripted attackers, and a local AI attacker. **All data is fake.**

- `scorecard.py`: runs every scripted attack and normal-employee test.
- `ai_game.py`: the AI attacker (local model, picks one move per turn from a fixed menu).
- `.github/workflows/ai_attack.yml`: runs the AI attacker on GitHub inside a container
  with no network. Progress is saved to the `results` branch after each part, and the run
  continues automatically if it hits GitHub's time limit.
