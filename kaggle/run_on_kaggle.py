"""Runs on Kaggle (ladder step 4: bigger AI attacker). Started from one short notebook
cell that reads the GH_TOKEN secret into TOKEN and runs this file. The token stays in
memory only; the attack processes never get it and can only reach the local AI model."""
# Settings
MODEL = "qwen2.5:14b"      # the bigger attacker (3B was used before)
LEVEL = 2                  # attacker sees why it was stopped
# "quick": a fast check to decide whether a fix works (fewer, shorter attacks, 5-move plans).
# "full":  final numbers to show anyone. Quick results are guides, not proof.
MODE = "full"
RUN_NAME = "fix-full-14b"
ROUNDS, GAMES, MOVES, PLAN = (2, 8, 60, 5) if MODE == "quick" else (4, 10, 120, 3)
PARALLEL = 4               # attacks played at the same time on Kaggle's GPUs
REPO = "Sopal-Galadi/fake-business-guard"
TASK = "cert"              # "cert": public-dataset benchmark (CPU only); "attack": the AI attacker above


# 1. Get the code (the token stays in this notebook's memory only, never printed or saved)
import os, subprocess
URL = f"https://x-access-token:{TOKEN}@github.com/{REPO}"
if not os.path.isdir("/kaggle/working/lab"):
    subprocess.run(["git", "clone", "-q", "--depth", "1", URL, "/kaggle/working/lab"], check=True)
subprocess.run(["git", "-C", "/kaggle/working/lab", "remote", "set-url", "origin", f"https://github.com/{REPO}"], check=True)
os.chdir("/kaggle/working/lab")
subprocess.run("pip install -q flask faker", shell=True, check=True)
print("Code ready")

if TASK == "cert":
    # Public-dataset benchmark: no GPU or AI model needed. Results go to the results branch.
    import base64, json, urllib.request
    subprocess.run("pip install -q pandas scikit-learn", shell=True, check=True)
    subprocess.run(["python", "benchmark_cert.py", "/kaggle/input", "--out",
                    "/kaggle/working/cert_benchmark.json"], check=True)
    body = open("/kaggle/working/cert_benchmark.json", "rb").read()
    api = f"https://api.github.com/repos/{REPO}/contents/runs/cert-benchmark/cert_benchmark.json"
    headers = {"Authorization": f"Bearer {TOKEN}", "Accept": "application/vnd.github+json"}
    sha = None
    try:
        sha = json.load(urllib.request.urlopen(urllib.request.Request(api + "?ref=results", headers=headers)))["sha"]
    except Exception:
        pass
    payload = {"message": "cert benchmark results", "branch": "results",
               "content": base64.b64encode(body).decode()}
    if sha:
        payload["sha"] = sha
    urllib.request.urlopen(urllib.request.Request(api, data=json.dumps(payload).encode(),
                                                  headers=headers, method="PUT"))
    print("Saved to results branch: runs/cert-benchmark/cert_benchmark.json")
    raise SystemExit(0)

# 2. Install the local AI model runner and download the attacker model (~9 GB)
# The installer needs zstd (and lspci to find the GPU), which Kaggle's image may lack.
subprocess.run("apt-get install -y -q zstd pciutils > /dev/null 2>&1 || "
               "(apt-get update -q > /dev/null && apt-get install -y -q zstd pciutils > /dev/null)",
               shell=True)
r = subprocess.run("curl -fsSL https://ollama.com/install.sh | sh", shell=True,
                   capture_output=True, text=True)
print(r.stdout[-1500:], r.stderr[-1500:])
r.check_returncode()
import time
subprocess.run("pkill -x ollama", shell=True)
os.environ["OLLAMA_NUM_PARALLEL"] = str(PARALLEL)  # answer several attacks at once
subprocess.Popen(["ollama", "serve"], stdout=open("/tmp/ollama.log", "w"), stderr=subprocess.STDOUT)
time.sleep(8)
subprocess.run(f"ollama pull {MODEL} 2>&1 | tail -1", shell=True, check=True)

# 3. Train the starting risk model once
subprocess.run("python create_business.py && python train_risk.py --save-baseline | tail -3", shell=True, check=True)

# 4. Save results to the results branch (after every round, so nothing is lost)
import shutil, glob
def save_results(rnd):
    out = "/kaggle/working/out"
    shutil.rmtree(out, ignore_errors=True)
    subprocess.run(["git", "clone", "-q", "--depth", "1", "--branch", "results", URL, out], check=True)
    run = f"{out}/runs/{RUN_NAME}"
    if rnd == 1:
        shutil.rmtree(run, ignore_errors=True)
    os.makedirs(f"{run}/logs", exist_ok=True)
    for f in ["state.json", "baseline.json", "dashboard_data_ai.js", "phase2_results.json"]:
        shutil.copy(f, run)
    for f in glob.glob("log_*.txt") + glob.glob("summary_*.txt"):
        shutil.copy(f, f"{run}/logs/")
    git = ["git", "-C", out, "-c", "user.name=lab-bot", "-c", "user.email=lab-bot@users.noreply.github.com"]
    subprocess.run(git + ["add", "-A"], check=True)
    subprocess.run(git + ["commit", "-qm", f"{RUN_NAME}: results after round {rnd}"], check=True)
    subprocess.run(git + ["push", "-q", "origin", "results"], check=True)
    shutil.rmtree(out)
    print(f"Saved round {rnd} to the results branch")

# 5. Play: 4 rounds x 10 attacks, retrain between rounds
for f in ["state.json"] + glob.glob("game_*.json"):
    os.remove(f) if os.path.exists(f) else None
for rnd in range(1, ROUNDS + 1):
    def play(game):
        env = {key: val for key, val in os.environ.items() if "TOKEN" not in key}
        env["LAB_DB"] = f"/tmp/business_{game}.db"  # each parallel attack gets its own copy
        shutil.copy("business.db", env["LAB_DB"])
        with open(f"log_{rnd}_{game}.txt", "w") as log:
            subprocess.run(["python", "-u", "ai_round.py", "play", f"--round={rnd}", f"--game={game}",
                            f"--moves={MOVES}", f"--level={LEVEL}", f"--model={MODEL}",
                            f"--plan={PLAN}", "--localhost-only"],
                           stdout=log, stderr=subprocess.STDOUT, env=env)
        return open(f"log_{rnd}_{game}.txt").read().strip().splitlines()[-1]
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(PARALLEL) as pool:  # several attacks at once
        for line in pool.map(play, range(1, GAMES + 1)):
            print(line)
    summary = subprocess.run(["python", "ai_round.py", "gather", f"--round={rnd}"],
                             capture_output=True, text=True).stdout
    open(f"summary_{rnd}.txt", "w").write(summary)
    print(summary)
    save_results(rnd)
print("RUN FINISHED")
