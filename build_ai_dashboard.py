"""Turn every AI attacker run on the results branch into dashboard data.

    git fetch origin results && git archive origin/results | tar -x -C results_copy
    python build_ai_dashboard.py results_copy

Writes dashboard_data_ai.js with every run, so the dashboard can compare them.
"""
import json
import sys
from pathlib import Path

LADDER = ["baseline", "feedback", "strategy", "bigger-model", "worst-case"]
root = Path(sys.argv[1] if len(sys.argv) > 1 else "results_copy") / "runs"
runs = {}
for state_file in sorted(root.glob("*/state.json")):
    name = state_file.parent.name
    state = json.loads(state_file.read_text())
    summary_file = state_file.parent / "phase2_results.json"
    summary = json.loads(summary_file.read_text()) if summary_file.exists() else {}
    runs[name] = {"tests": state["replays"], "summary": summary, "updated": name}
order = sorted(runs, key=lambda n: (LADDER.index(n) if n in LADDER else 99, n))
data = {"order": order, "runs": runs}
Path("dashboard_data_ai.js").write_text(
    "window.RUNS = window.RUNS || {};\nwindow.RUNS.aiRuns = " + json.dumps(data) + ";\n"
    "window.RUNS.ai = window.RUNS.aiRuns.runs[window.RUNS.aiRuns.order.at(-1)];\n")
print(f"Wrote {len(runs)} runs: {', '.join(order)}")
