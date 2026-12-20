# DNSSEC FlightCheck — quick start (Snapshot → Plan → Check/Fix → Docker)

**For evaluators:** this guide demonstrates the project's main workflow **without using the ready-made rollover scenarios**. The initial state is taken directly from the lab's authoritative DNS servers. Architecture details, limitations and extra options are in [README.md](README.md).

**Requirements:** Python **3.10+**, Docker Engine + **Docker Compose v2** (on Windows, Docker Desktop with Linux containers), and a clone of the repository. The Python dependencies (`dnspython`, `cryptography`, `PyYAML`) are installed with `pip install -e .`.

## 1. Installation (from the project root, where `pyproject.toml` is)

**Windows — PowerShell:**

```powershell
py -m venv .venv
$PY = ".\.venv\Scripts\python.exe"
& $PY -m pip install -e .
function fc { & $PY -m flightcheck @args }
```

**Linux — Bash:**

```bash
python3 -m venv .venv
PY=./.venv/bin/python
"$PY" -m pip install -e .
fc() { "$PY" -m flightcheck "$@"; }
```

Run all the following `fc ...` commands in **the same terminal** where the `fc` function was defined. If the terminal is closed, define `$PY`/`PY` and `fc` again (no reinstall needed).

## 2. Collect the current DNSSEC state — choose ONE mode

**The same Docker commands work on Windows and Linux:**

```bash
cd lab/docker
docker compose -f docker-compose.bootstrap.yml up --build -d

# A) AXFR — full transfer of the signed zone (recommended demo):
docker compose -f docker-compose.bootstrap.yml run --rm snapshot-axfr

# OR B) ordinary snapshot, individual DNS queries:
# docker compose -f docker-compose.bootstrap.yml run --rm snapshot

docker compose -f docker-compose.bootstrap.yml down
cd ../..
```

The result is `lab/docker/out-snapshot/snapshot-axfr.yaml` (AXFR) or `snapshot-bank.yaml` (ordinary snapshot). Expected: `complete` for a successful AXFR with consistent servers and the DS collected; `partial` for a sampled DNS snapshot. **Only one method is needed to continue.** If AXFR does not run, check the bootstrap logs or use the ordinary snapshot; a failed AXFR is not turned into an ordinary snapshot automatically.

## 3. Administrator input → automatically generated ZSK plan

The steps below use the **AXFR** file. For an ordinary snapshot, replace `snapshot-axfr.yaml` with `snapshot-bank.yaml` in the `fc plan` command.

Create `lab/docker/out-snapshot/inputs.yaml` from the existing `lab/docker/inputs-zsk.example.yaml` and set `start` to **a future UTC time**, after the snapshot was collected (for example in 15 minutes):

**Windows — PowerShell:**

```powershell
$start = (Get-Date).ToUniversalTime().AddMinutes(15).ToString("yyyy-MM-ddTHH:mm:ssZ")
(Get-Content lab\docker\inputs-zsk.example.yaml -Raw).Replace("START-TIME", $start) | Set-Content lab\docker\out-snapshot\inputs.yaml -Encoding ascii
```

**Linux — Bash (GNU date):**

```bash
sed "s/START-TIME/$(date -u -d '+15 minutes' +%Y-%m-%dT%H:%M:%SZ)/" lab/docker/inputs-zsk.example.yaml > lab/docker/out-snapshot/inputs.yaml
```

The first run of the next command will deliberately report that `CHOOSE-A-KEY` is not valid and print the available `key-... (ksk)` and `key-... (zsk)` identifiers:

```text
fc plan lab/docker/out-snapshot/snapshot-axfr.yaml --rollover zsk --inputs lab/docker/out-snapshot/inputs.yaml --output lab/docker/out-snapshot/plan.yaml
```

In `inputs.yaml`, replace **`CHOOSE-A-KEY` with the identifier marked `(zsk)`** from the output, then repeat the same command. On Windows open `notepad lab\docker\out-snapshot\inputs.yaml`; on Linux use your favorite editor. The identifiers change when the lab is regenerated — **do not copy old key tags**. The other values (`delays`, `margin`, `resolver`) are the administrator's assumptions, not data from AXFR.

## 4. Show the difference: deliberately bad plan → detection → automatic fix

The Plan Builder first generates a candidate safe schedule. To demonstrate how the problem is detected, make **a copy derived from that plan**, with all three steps at `T+0` (without using a prepared scenario).

**Windows — PowerShell:**

```powershell
$plan = Get-Content lab\docker\out-snapshot\plan.yaml -Raw
$plan -replace '(?m)^  at: [0-9]+(?=\r?$)', '  at: 0' | Set-Content lab\docker\out-snapshot\plan-bad.yaml -Encoding ascii
```

**Linux — Bash:**

```bash
sed -E 's/^  at: [0-9]+$/  at: 0/' lab/docker/out-snapshot/plan.yaml > lab/docker/out-snapshot/plan-bad.yaml
```

Then **on both systems**, from the project root:

```text
fc check lab/docker/out-snapshot/plan-bad.yaml --both-models --html lab/docker/out-snapshot/bad.html
fc fix lab/docker/out-snapshot/plan-bad.yaml --write lab/docker/out-snapshot/plan-fixed.yaml --html lab/docker/out-snapshot/fix.html
fc check lab/docker/out-snapshot/plan-fixed.yaml --both-models --html lab/docker/out-snapshot/fixed.html
```

Expected: **`UNSAFE` → steps moved → `SAFE` under the models**. The bad plan deliberately returns exit code `1`. With an ordinary (`partial`) snapshot, a safe outcome is limited to the sampled records and may return exit code `3`; that is not an execution error. The HTML results are in `lab/docker/out-snapshot/`.

## 5. Optional: Docker validation of the plan on four resolvers

This runs **the concrete plan built from the snapshot**, not a default scenario. The bootstrap network from step 2 must be stopped. Unbound, BIND and two emulated resolvers are checked. For two separate experiments, repeat the steps, first with `plan-bad.yaml`, then with `plan-fixed.yaml`.

**Windows — PowerShell, from the project root:**

```powershell
New-Item -ItemType Directory -Force lab\docker\out | Out-Null
Copy-Item lab\docker\out-snapshot\plan-bad.yaml lab\docker\out\demo-plan.yaml
cd lab\docker
$env:PLAN = "/lab/demo-plan.yaml"
$env:SCALE = "600"
docker compose up --build -d
docker compose logs -f probe
docker compose wait probe
Copy-Item out\report.html out\report-bad.html
docker compose down
Remove-Item Env:PLAN, Env:SCALE
cd ..\..
```

**Linux — Bash, from the project root:**

```bash
mkdir -p lab/docker/out
cp lab/docker/out-snapshot/plan-bad.yaml lab/docker/out/demo-plan.yaml
cd lab/docker
PLAN=/lab/demo-plan.yaml SCALE=600 docker compose up --build -d
docker compose logs -f probe
docker compose wait probe
cp out/report.html out/report-bad.html
docker compose down
cd ../..
```

For **the fixed** plan, repeat the corresponding block, but copy `plan-fixed.yaml` instead of `plan-bad.yaml`, and save the result as `out/report-fixed.html`. Besides the HTML, the raw data is in `out/probe.json` (copy it before the next experiment if you want to keep both). A `probe` exit code of `0` means the measurements agree with the prediction — **it does not automatically mean 0 SERVFAIL**.

## How to read the result

- **The snapshot** shows what the DNS zone currently publishes. **The input** describes the administrator's intent and assumptions. **Plan/check/fix** examine future changes. These are separate stages.
- A `complete` AXFR confirms the coverage of the transferred content according to the collector's checks; it **is not on its own a cryptographic proof** that the zone is safe.
- The lab uses **synthetic keys, accelerated time and an isolated network**; it does not change production DNS servers.
- For details on parameters, other rollover types and troubleshooting: [README.md](README.md).
