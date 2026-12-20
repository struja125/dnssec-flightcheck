# DNSSEC FlightCheck

**Check and fix DNSSEC rollover plans before applying them to a real DNS zone.**

FlightCheck analyzes the proposed times for publishing, swapping and removing DNSSEC keys (KSK/ZSK). It takes into account cached DS/DNSKEY records, DNSSEC signatures, TTLs, propagation delays and resolver behavior. It shows **when and why** `SERVFAIL` can occur, suggests a safer schedule, and lets you verify it in an isolated lab.

The program **does not change public DNS**, does not need the private keys of an existing zone, and is not a tool for executing rollovers automatically in production.

> **License:** MIT, see [LICENSE](LICENSE).
>
> **Note:** parts of the code were written with the help of AI tools. The software is provided "as is", without warranty, and is used at your own risk. See [DISCLAIMER.md](DISCLAIMER.md) and the list of open source components used in [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).

> **First time:** installing Python and following [First test in 2 minutes](#3-first-test-in-2-minutes--without-docker) is enough. For a real network demo with Unbound/BIND resolvers, also install Docker. For the shortest path through the whole workflow, see [QUICKSTART.md](QUICKSTART.md).

## Contents

1. [What the project does](#1-what-the-project-does)
2. [Requirements and installation](#2-requirements-and-installation)
3. [First test in 2 minutes — without Docker](#3-first-test-in-2-minutes--without-docker)
4. [Running the Docker lab with four resolvers](#4-running-the-docker-lab-with-four-resolvers)
5. [Snapshot: ordinary DNS queries or AXFR](#5-snapshot-ordinary-dns-queries-or-axfr)
6. [Generating a ZSK/KSK plan from a snapshot](#6-generating-a-zskksk-plan-from-a-snapshot)
7. [Testing a deliberately bad plan and the automatic fix](#7-testing-a-deliberately-bad-plan-and-the-automatic-fix)
8. [Running a plan built from a snapshot in Docker](#8-running-a-plan-built-from-a-snapshot-in-docker)
9. [Your own zone and administrator inputs](#9-your-own-zone-and-administrator-inputs)
10. [Tests, results and exit codes](#10-tests-results-and-exit-codes)
11. [Common errors and solutions](#11-common-errors-and-solutions)
12. [Project structure, limitations and security](#12-project-structure-limitations-and-security)

---

## 1. What the project does

| Mode | Command / tool | Purpose |
|---|---|---|
| Analyze an existing plan | `flightcheck check` | Can the schedule cause DNSSEC failures? |
| Automatic fix | `flightcheck fix` | Suggests safer times for individual steps. |
| Quick local experiment | `flightcheck lab` | Checks the model in the built-in lab, without Docker. |
| Ordinary snapshot | `flightcheck snapshot` | Collects selected records from authoritative DNS answers. |
| Fuller snapshot via AXFR | `flightcheck snapshot --axfr` | Transfers the whole signed zone over TCP, if the server allows it. |
| Automatic plan from a snapshot | `flightcheck plan` | Suggests a KSK or ZSK rollover schedule. |
| Network experiment | `docker compose` | Real DNS queries to Unbound, BIND and two emulated resolvers. |

**Two main workflows:**

```text
A) A plan already exists:
   plan.yaml -> check -> fix -> check -> Docker lab -> HTML/JSON

B) We build the plan from the current state:
   stable DNS network -> snapshot (DNS or AXFR)
      -> inputs.yaml (administrator's intent)
      -> plan -> check / fix -> Docker lab -> HTML/JSON
```

**Important difference:** a snapshot describes the state of the zone *now*; `inputs.yaml` says *which key we want to replace* and which assumptions we use; the YAML rollover plan contains *the concrete times of future changes*. AXFR does not make any changes and does not by itself give the desired schedule.

---

## 2. Requirements and installation

### 2.1. What do you need?

- **Python 3.10 or newer** (Python **3.12** is recommended, because the project's Docker image uses it).
- **pip** and **venv** for the Python environment.
- **Docker Desktop** on Windows or **Docker Engine + the Docker Compose v2 plugin** on Linux — only for the Docker demos.
- Internet access to download Python, packages and Docker images. The isolated Docker lab then runs without Internet access.
- A terminal: **Windows PowerShell** or **Linux bash**. Each command below says which folder to run it from.

The Python libraries the project uses are already declared in `pyproject.toml`:

| Library | Role |
|---|---|
| `dnspython >= 2.6` | DNS queries and AXFR over TCP |
| `cryptography >= 42` | DNSSEC keys and signatures in the lab |
| `PyYAML >= 6` | Reading and writing YAML files |
| `pytest >= 8` | Automated tests (optional, included in this guide) |
| `zstandard >= 0.22` | Optional dependency for the extra `real` tools; not needed for the Docker demo |

**You do not need to install each library by hand.** The command `pip install -e ".[test]"` installs the core dependencies and `pytest`.

### 2.2. Getting the project and choosing the folder

Clone the repository (or download it as a ZIP from GitHub and unpack it):

```bash
git clone https://github.com/struja125/dnssec-flightcheck.git
cd dnssec-flightcheck
```

Open a terminal in the **project's root folder**, the one that contains:

```text
README.md
pyproject.toml
flightcheck/
scenarios/
tests/
lab/docker/
```

All Python commands (`python -m flightcheck ...`) run **from that root folder**, unless stated otherwise. Docker Compose commands run from **`lab/docker`**.

#### Windows 10/11 — PowerShell

1. Install Python from <https://www.python.org/downloads/windows/>. If the installer offers **Add Python to PATH**, turn it on.
2. For the Docker experiment, install <https://www.docker.com/products/docker-desktop/> and start Docker Desktop. Turn on the WSL 2 backend / virtualization if needed.
3. Open PowerShell in the project's root folder.

Check:

```powershell
py --version
docker --version
docker compose version
```

If you do not have Docker yet, the last two commands will not work — that **does not prevent** the first test without Docker.

Create a Python virtual environment and install the project:

```powershell
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -e ".[test]"
```

You can check that the program works **without activating the environment**:

```powershell
.\.venv\Scripts\python.exe -m flightcheck --help
```

For the shorter commands in this README, activate the environment:

```powershell
.\.venv\Scripts\Activate.ps1
python -m flightcheck --help
```

If PowerShell reports `running scripts is disabled on this system`, run this in the **current terminal only**:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1
```

This change is not saved permanently. Alternatively, skip activation entirely and use `.\.venv\Scripts\python.exe -m flightcheck` everywhere.

#### Linux — Ubuntu / Debian (bash)

Install Python and support for virtual environments:

```bash
sudo apt update
sudo apt install -y python3 python3-venv python3-pip
python3 --version
```

Check that Python is at least **3.10**. If your distribution offers an older version, first install a newer Python using the official method for that distribution.

In the project's root folder:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e ".[test]"
python -m flightcheck --help
```

For the Docker part, install **Docker Engine** and the **Docker Compose v2 plugin** following the official guides:

- <https://docs.docker.com/engine/install/ubuntu/>
- <https://docs.docker.com/compose/install/linux/>

Check:

```bash
docker --version
docker compose version
docker info
```

If you get `permission denied` for the Docker socket, your user has no access to the Docker daemon. Use the appropriate administrator procedure or set up membership in the `docker` group as described in the official documentation. **Membership in the `docker` group effectively grants administrator rights** — do not grant it automatically on a shared computer.

#### Every later run

You do not need to install the packages again. Open a terminal in the project's root folder and activate the existing environment:

```powershell
# Windows PowerShell
.\.venv\Scripts\Activate.ps1
```

```bash
# Linux bash
source .venv/bin/activate
```

**To leave the environment:** `deactivate`.

---

## 3. First test in 2 minutes — without Docker

This is the recommended start: it needs no DNS servers, no Docker and no Internet (after the packages are installed).

> **Folder:** the project's root folder. **The commands are the same on Windows and Linux** with the environment activated.

### 3.1. Check a deliberately bad KSK plan

```bash
python -m flightcheck check scenarios/ksk-double-ds-bad.yaml --both-models --html bad-check.html
```

The expected verdict is **`UNSAFE`**: the schedule allows a mismatch between the cached DS and the DNSKEY set. The command may end with **exit code 1 — that is the expected finding, not a program error**.

Open the HTML in a browser:

```powershell
# Windows
start .\bad-check.html
```

```bash
# Linux desktop
xdg-open bad-check.html
```

On a Linux server without a desktop, open the file in a browser on your own computer or copy it to a computer that has a browser.

### 3.2. Ask for the automatic fix

```bash
python -m flightcheck fix scenarios/ksk-double-ds-bad.yaml --write fixed.yaml --html fixed-prediction.html
```

The original plan stays unchanged. The new plan is `fixed.yaml`.

Check the fixed plan:

```bash
python -m flightcheck check fixed.yaml --both-models --html fixed-check.html
```

For the bundled example, a safer schedule is expected. In production the result depends on the real TTLs, signatures and the assumptions you set.

### 3.3. Optional: quick lab check without Docker

```bash
python -m flightcheck lab scenarios/ksk-double-ds-bad.yaml --html lab-bad.html
python -m flightcheck lab fixed.yaml --html lab-fixed.html
```

This runs the **built-in experiment**; it does not start real Unbound/BIND processes. The results can agree with the prediction even when the plan is `UNSAFE`, because the failed DNS answers were **predicted in advance**.

### Other ready-made scenarios

`scenarios/` contains `-bad.yaml` and `-good.yaml` pairs, including `zsk-prepublish`, `ksk-double-ds`, `algorithm-rollover`, `ttl-trap`, `go-insecure` and `go-secure`.

For example:

```bash
python -m flightcheck check scenarios/zsk-prepublish-bad.yaml --html zsk-bad.html
python -m flightcheck check scenarios/zsk-prepublish-good.yaml --html zsk-good.html
```

---

## 4. Running the Docker lab with four resolvers

This experiment uses an isolated network with its own root and parent server, two authoritative servers and four resolvers:

- **Unbound** — a real validating resolver;
- **BIND** — a real validating resolver;
- **emulated** — our emulated resolver;
- **emulated-behind-cache** — an emulated validator behind a cache.

> **This is the simulated zone `bank.test.`, not production DNS.** The lab generates its own DNSSEC keys and signatures.

### 4.1. Windows PowerShell

**Folder:** the project's root folder; Docker Desktop must be running.

```powershell
cd .\lab\docker
New-Item -ItemType Directory -Force .\out | Out-Null
Remove-Item .\out\report.html, .\out\probe.json -ErrorAction SilentlyContinue

$env:PLAN = "scenarios/ksk-double-ds-bad.yaml"
$env:SCALE = "600"

docker compose up --build -d
docker compose logs -f probe
```

When the probe finishes, check that it has exited and open the report:

```powershell
docker compose ps -a
docker compose wait probe
start .\out\report.html
```

Save the report under its own name before the next test (so the next test does not overwrite it):

```powershell
Copy-Item .\out\report.html .\out\report-ksk-bad.html
Copy-Item .\out\probe.json .\out\probe-ksk-bad.json
```

Shut down the lab and go back to the root folder:

```powershell
docker compose down
Remove-Item Env:PLAN, Env:SCALE -ErrorAction SilentlyContinue
cd ..\..
```

### 4.2. Linux bash

**Folder:** the project's root folder.

```bash
cd lab/docker
mkdir -p out
rm -f out/report.html out/probe.json
PLAN=scenarios/ksk-double-ds-bad.yaml SCALE=600 docker compose up --build -d
docker compose logs -f probe
```

When it finishes:

```bash
docker compose ps -a
docker compose wait probe
xdg-open out/report.html
cp out/report.html out/report-ksk-bad.html
cp out/probe.json out/probe-ksk-bad.json
docker compose down
cd ../..
```

`xdg-open` is optional; it will not work on a server without a desktop.

### 4.3. What to expect?

- `SCALE=600` means **1 real second represents 600 simulated seconds**, that is 10 simulated minutes.
- The first run downloads/builds the Docker images and may take longer; the measurement takes a few minutes.
- In the console you will see query progress, the number of `SERVFAIL` answers and a final summary per resolver.
- The reports are `lab/docker/out/report.html` and `lab/docker/out/probe.json`.
- `probe exited with code 0` means **the measurements do not contradict the prediction**; it **does not necessarily mean 0 SERVFAIL**. A bad plan can cause many `SERVFAIL` answers that the tool correctly predicted.

**Do not run the main Docker experiment and the bootstrap network from the next chapter at the same time.** Both use the `10.53.0.0/24` subnet.

---

## 5. Snapshot: ordinary DNS queries or AXFR

A snapshot collects the data needed to plan a key change. **There are two optional modes:**

| | Ordinary snapshot | AXFR snapshot |
|---|---|---|
| Option | `snapshot` (default) | `snapshot --axfr` |
| How data is collected | Individual DNS queries | Zone transfer over TCP |
| Scope | Only the requested RRsets and basic records | The contents of the transferred zone |
| Typical status | `partial` | `complete` if all conditions are met |
| Access rights | Standard authoritative DNS queries | AXFR permission on the authoritative server |

In the lab, the initial state is defined in `lab/docker/bootstrap/bank-test.yaml`, but **snapshot data is collected through DNS communication with the servers**. The snapshot collector does not copy data directly from that YAML.

### 5.1. Start the stable DNSSEC network

**Windows PowerShell — from the root folder:**

```powershell
cd .\lab\docker
docker compose -f docker-compose.bootstrap.yml up --build -d
Start-Sleep -Seconds 5
```

**Linux bash — from the root folder:**

```bash
cd lab/docker
docker compose -f docker-compose.bootstrap.yml up --build -d
sleep 5
```

The stable network starts `root`, `tld`, `ns1` and `ns2`. It does not start a rollover, Unbound/BIND or the probe. The keys are synthetic, and time is not accelerated.

### 5.2. Mode A: ordinary snapshot

**Windows and Linux — from `lab/docker`:**

```bash
docker compose -f docker-compose.bootstrap.yml run --rm snapshot
```

Expected file:

```text
lab/docker/out-snapshot/snapshot-bank.yaml
```

Typical result: `method: dns-query`, `completeness.status: partial`. This is expected, because we did not list every record in the zone.

### 5.3. Mode B: AXFR — the whole zone

**Windows and Linux — from `lab/docker`:**

```bash
docker compose -f docker-compose.bootstrap.yml run --rm snapshot-axfr
```

Expected file:

```text
lab/docker/out-snapshot/snapshot-axfr.yaml
```

For a successful transfer from both authoritative servers plus the parent DS in the bundled Docker lab, expect something like this (an example, not a guarantee for any other zone):

```yaml
method: axfr
completeness:
  status: complete
transfer:
  status: complete
  parent_ds_collected: true
  cross_server: consistent
errors: []
```

In the bootstrap lab, AXFR is allowed **only** for the dedicated collector container (`10.53.0.31`). The main experiment Compose file has no AXFR service. If a server refuses AXFR, the program does not silently fall back to ordinary DNS queries.

### 5.4. Compare the results of both modes

**Windows PowerShell — from `lab/docker`:**

```powershell
Select-String -Path .\out-snapshot\snapshot-bank.yaml, .\out-snapshot\snapshot-axfr.yaml -Pattern '^method:|^completeness:|^transfer:|cross_server' -Context 0,1
```

**Linux bash — from `lab/docker`:**

```bash
grep -nE '^method:|^completeness:|^transfer:|cross_server' out-snapshot/snapshot-bank.yaml out-snapshot/snapshot-axfr.yaml
```

For more detail, open the files in a text editor or compare their `rrsets` and TTL values.

### 5.5. Stop the bootstrap network

**Windows / Linux — from `lab/docker`:**

```bash
docker compose -f docker-compose.bootstrap.yml down
```

Then go back to the root folder:

```powershell
# Windows
cd ..\..
```

```bash
# Linux
cd ../..
```

> If you start the bootstrap network again with `up` after `down`, the lab may generate **new keys and new key IDs**. Do not combine key identifiers from an old snapshot with new ones without checking again.

---

## 6. Generating a ZSK/KSK plan from a snapshot

This part uses **the snapshot already saved** in chapter 5. The Docker bootstrap network no longer needs to be running.

**Folder for all commands:** the project's root folder, with the Python environment activated.

### 6.1. Create `inputs.yaml`

In `inputs.yaml` the administrator sets:

- `replace`: the identifier of the existing key to replace;
- `new_key`: the algorithm of the planned new key;
- `start`: the start of the plan (UTC date/time, not before `collected_at` in the snapshot);
- `delays`: the expected propagation and DS registration delay;
- `margin`: an extra safety time margin;
- `resolver`: assumptions about caching;
- `zone_ttl_bound`: the maximum TTL of unseen records — **required for a `partial` snapshot**, not needed for a `complete` AXFR.

A template already exists: `lab/docker/inputs-zsk.example.yaml`.

**Windows PowerShell:**

```powershell
$start = (Get-Date).ToUniversalTime().AddMinutes(10).ToString('yyyy-MM-ddTHH:mm:ssZ')
(Get-Content lab\docker\inputs-zsk.example.yaml -Raw).Replace('START-TIME', $start) | Set-Content lab\docker\out-snapshot\inputs.yaml -Encoding ascii
notepad .\lab\docker\out-snapshot\inputs.yaml
```

**Linux bash:**

```bash
cp lab/docker/inputs-zsk.example.yaml lab/docker/out-snapshot/inputs.yaml
python - <<'PY'
from datetime import datetime, timedelta, timezone
from pathlib import Path
path = Path('lab/docker/out-snapshot/inputs.yaml')
start = (datetime.now(timezone.utc) + timedelta(minutes=10)).strftime('%Y-%m-%dT%H:%M:%SZ')
path.write_text(path.read_text().replace('START-TIME', start))
PY
nano lab/docker/out-snapshot/inputs.yaml
```

Save and close the editor. **Do not use a fixed date from someone else's example** — it must be after the time of your snapshot, and the signatures must be valid for the planned interval.

Example contents (the key is **an example** and must be replaced with an identifier from *your* snapshot):

```yaml
replace: CHOOSE-A-KEY
new_key: {algorithm: ECDSAP256SHA256}
start: 2026-11-01T12:00:00Z

delays:
  propagation: 5m
  registry: 1h
  parent_propagation: 5m
margin: 1h
resolver:
  max_cache_ttl: 1d
  profile: worst
zone_ttl_bound: 1d
```

### 6.2. Find the identifier of the existing key

**For a ZSK rollover from an ordinary snapshot:**

```bash
python -m flightcheck plan lab/docker/out-snapshot/snapshot-bank.yaml --rollover zsk --inputs lab/docker/out-snapshot/inputs.yaml --output lab/docker/out-snapshot/plan-from-snapshot.yaml
```

**For a ZSK rollover from an AXFR snapshot:**

```bash
python -m flightcheck plan lab/docker/out-snapshot/snapshot-axfr.yaml --rollover zsk --inputs lab/docker/out-snapshot/inputs.yaml --output lab/docker/out-snapshot/plan-from-axfr.yaml
```

The first attempt with `CHOOSE-A-KEY` **deliberately** gives a message like:

```text
error: inputs: replace: CHOOSE-A-KEY is not a key of this zone
(keys: key-12345-xxxxxxxxxx (ksk), key-54321-yyyyyyyyyy (zsk))
```

This **is not a bug**: open `inputs.yaml`, replace `CHOOSE-A-KEY` with **the exact full ID** marked `(zsk)`, and save. Then repeat the same `plan` command.

For a **KSK rollover**, put the key marked `(ksk)` in `replace` and use `--rollover ksk`. The lab KSK scenario uses the *double-DS* method by default; ZSK uses the *pre-publish* method. In this Plan Builder, the new key's algorithm must be compatible with the algorithm of the key being replaced.

**Do not** assume that the key tag or the full ID will stay the same the next time you start a new bootstrap network.

### 6.3. Check the generated plan and create the HTML

For the AXFR example:

```bash
python -m flightcheck check lab/docker/out-snapshot/plan-from-axfr.yaml --both-models --html lab/docker/out-snapshot/prediction-axfr.html
```

For the ordinary snapshot:

```bash
python -m flightcheck check lab/docker/out-snapshot/plan-from-snapshot.yaml --both-models --html lab/docker/out-snapshot/prediction-regular.html
```

Opening on Windows:

```powershell
start .\lab\docker\out-snapshot\prediction-axfr.html
```

On a Linux desktop:

```bash
xdg-open lab/docker/out-snapshot/prediction-axfr.html
```

**Status:** for an ordinary snapshot expect `SAFE for the sampled records only` if the times are good; a complete AXFR allows a broader model verdict, but even `complete` **is not a cryptographic proof that a production zone is safe**.

---

## 7. Testing a deliberately bad plan and the automatic fix

This part shows the main idea of the project: **the administrator proposes changes that come too early, FlightCheck detects the risk and suggests a correction**.

We start from the already generated `plan-from-axfr.yaml` (you can use `plan-from-snapshot.yaml` instead).

### 7.1. Make a copy of the plan

**Windows PowerShell — from the root folder:**

```powershell
Copy-Item .\lab\docker\out-snapshot\plan-from-axfr.yaml .\lab\docker\out-snapshot\plan-bad.yaml
notepad .\lab\docker\out-snapshot\plan-bad.yaml
```

**Linux bash — from the root folder:**

```bash
cp lab/docker/out-snapshot/plan-from-axfr.yaml lab/docker/out-snapshot/plan-bad.yaml
nano lab/docker/out-snapshot/plan-bad.yaml
```

In the copy, find `steps:` and for **the second and third step** replace the `at:` values with `0`. The first step is already at `0`.

Example:

```yaml
steps:
  - name: Publish new-zsk-placeholder
    at: 0
    # ...
  - name: Sign with new-zsk-placeholder instead of OLD-ZSK
    at: 0
    # ...
  - name: Remove OLD-ZSK
    at: 0
    # ...
```

**This only illustrates the time fields.** In the real YAML, keep all other existing `dnskey`, `data` and `keys` values, and the exact step names. **Do not type** the dots (`...`) into the real file.

### 7.2. Analyze the bad plan

```bash
python -m flightcheck check lab/docker/out-snapshot/plan-bad.yaml --both-models --html lab/docker/out-snapshot/bad-prediction.html
```

For the standard ZSK lab example, expect `UNSAFE` and an explanation of the conflict between cached DNSKEY records and signatures. Exit code `1` is the intended result of the analysis.

### 7.3. Let FlightCheck calculate the fix

```bash
python -m flightcheck fix lab/docker/out-snapshot/plan-bad.yaml --write lab/docker/out-snapshot/plan-fixed.yaml --html lab/docker/out-snapshot/fixed-prediction.html
```

Check the new plan again:

```bash
python -m flightcheck check lab/docker/out-snapshot/plan-fixed.yaml --both-models --html lab/docker/out-snapshot/fixed-check.html
```

In an earlier tested example with TTLs `DNSKEY=1h` and `mail=1d`, FlightCheck suggested approximately:

| Step | Bad time | Suggested time in that example |
|---|---:|---:|
| Publish the new ZSK | T+0 | T+0 |
| Start signing with the new ZSK | T+0 | T+2h05min |
| Remove the old ZSK | T+0 | T+27h10min |

The actual result depends on the specific snapshot, TTLs, time margins and assumptions. These times **are not universal DNSSEC rules**.

---

## 8. Running a plan built from a snapshot in Docker

This is **a real lab test** of the calculated or fixed schedule. **It does not change the original zone**: Docker builds an equivalent lab state with synthetic keys.

Before starting, make sure the bootstrap network is stopped:

```bash
# While in lab/docker, if the bootstrap network may still be running:
docker compose -f docker-compose.bootstrap.yml down
```

**Choose one plan:**

- `plan-from-axfr.yaml` — the plan generated by the Plan Builder;
- `plan-bad.yaml` — the deliberately bad plan;
- `plan-fixed.yaml` — the automatically fixed plan.

### 8.1. Windows PowerShell

**Start from the project's root folder.** The example tests `plan-bad.yaml`; change the source to `plan-fixed.yaml` for the second test.

```powershell
New-Item -ItemType Directory -Force .\lab\docker\out | Out-Null
Copy-Item .\lab\docker\out-snapshot\plan-bad.yaml .\lab\docker\out\candidate.yaml
cd .\lab\docker

Remove-Item .\out\report.html, .\out\probe.json -ErrorAction SilentlyContinue
$env:PLAN = "/lab/candidate.yaml"
$env:SCALE = "600"

docker compose up --build -d
docker compose logs -f probe
```

Then:

```powershell
docker compose wait probe
start .\out\report.html
Copy-Item .\out\report.html .\out\report-bad.html
Copy-Item .\out\probe.json .\out\probe-bad.json

docker compose down
Remove-Item Env:PLAN, Env:SCALE -ErrorAction SilentlyContinue
cd ..\..
```

For **the fixed plan**, repeat the steps, but use `plan-fixed.yaml` in the first `Copy-Item` and save the HTML as `report-fixed.html` and the JSON as `probe-fixed.json`.

### 8.2. Linux bash

**Start from the project's root folder:**

```bash
mkdir -p lab/docker/out
cp lab/docker/out-snapshot/plan-bad.yaml lab/docker/out/candidate.yaml
cd lab/docker
rm -f out/report.html out/probe.json
PLAN=/lab/candidate.yaml SCALE=600 docker compose up --build -d
docker compose logs -f probe
```

Then:

```bash
docker compose wait probe
xdg-open out/report.html
cp out/report.html out/report-bad.html
cp out/probe.json out/probe-bad.json
docker compose down
cd ../..
```

For the fixed plan, repeat with `plan-fixed.yaml` and save the results as `report-fixed.html` and `probe-fixed.json`.

### 8.3. How to read the results

The comparison should answer three questions:

1. Did `check` predict the DNSSEC mismatch and its possible time window?
2. Did Unbound, BIND and the emulated resolvers return `SERVFAIL` during the test?
3. Did `fix` suggest a schedule that removes the problem under the same lab conditions?

Important: **not every resolver has to show `SERVFAIL`, even when the plan is `UNSAFE`.** The model shows the possible risk, and the behavior of an individual resolver depends on actual caching and query times.

The file `out/key_mapping.yaml` records the link between the key identifiers in the snapshot plan and the newly generated lab keys. `out/report.html` is the report on the network experiment; `prediction-axfr.html` is a separate report on the **prediction**.

---

## 9. Your own zone and administrator inputs

### 9.1. Ordinary snapshot of a public/administered zone

You can use your own zone instead of the lab's `bank.test.`. Run from the root folder:

```bash
python -m flightcheck snapshot YOUR-ZONE.example --query www.YOUR-ZONE.example/A --output my-snapshot.yaml
```

Replace `YOUR-ZONE.example` with the real zone name. If you know the addresses of the authoritative servers, give them with `--server` and `--parent-server`. The program tries to discover the servers when they are not given.

**Example command shape for servers you control:**

```bash
python -m flightcheck snapshot bank.test. --server 10.53.0.12 --server 10.53.0.13 --parent-server 10.53.0.11 --query www.bank.test./A --output my-snapshot.yaml
```

The `10.53.0.x` addresses in this example are reachable **inside the corresponding Docker network**, not directly from an ordinary Windows/Linux host terminal.

### 9.2. AXFR from a server that explicitly allows it

```bash
python -m flightcheck snapshot YOUR-ZONE.example --axfr --server YOUR-AUTH-SERVER-IP --parent-server YOUR-PARENT-SERVER-IP --output my-axfr.yaml
```

- AXFR is **optional** and transfers the zone only from a server you have the right to access.
- Servers usually restrict AXFR to authorized clients (for example secondary DNS servers or internal tools).
- `--tsig-file FILE` is optional support for servers that require TSIG. Do not expose TSIG secrets in the repository.
- If the transfer is not allowed, expect `REFUSED` or an error; the tool does not automatically try another method.
- The parent `DS` is not part of the child zone's AXFR — it is collected with a separate DNS query.

### 9.3. Which times does the administrator set?

There are two ways of working:

**A. I want a suggestion:** `snapshot`/`--axfr` + `inputs.yaml` + `flightcheck plan`. The administrator gives the key to replace, the start, propagation, margin and resolver conditions; the Plan Builder suggests **the step times**.

**B. I have my own schedule:** the administrator writes/edits a YAML with `steps[*].at`, then uses `flightcheck check` and `flightcheck fix` to analyze and fix it.

The `at` times are relative to `T+0`; examples are `0`, `30m`, `2h`, `1d`. `start` is the absolute UTC start time of the plan.

---

## 10. Tests, results and exit codes

### Running the automated tests

**Windows and Linux — project root folder, virtual environment active:**

```bash
python -m pytest -q
```

Only the AXFR tests:

```bash
python -m pytest -q tests/test_axfr.py
```

The tests use loopback addresses and generated keys only; they do not need the Internet or Docker.

### Exit codes of `check` and `fix`

| Code | Meaning |
|---|---|
| `0` | Safe under the relevant model, with no coverage limitation that the tool flags as a problem. |
| `1` | `UNSAFE` — the plan allows a DNSSEC mismatch, or no safe correction was found. |
| `2` | An error in the input, configuration or execution. |
| `3` | Safe only with a model limitation / for the sampled records; **not automatically a program failure**. |
| `4` | Incomplete state / a plan problem that cannot be solved just by moving times. |

For `probe`/the network experiment, `0` means **no contradiction between the model and the measurements**, not "no query returned SERVFAIL".

### Where are the outputs saved?

| Path | Contents |
|---|---|
| `lab/docker/out-snapshot/snapshot-bank.yaml` | Ordinary snapshot of the Docker zone. |
| `lab/docker/out-snapshot/snapshot-axfr.yaml` | AXFR snapshot of the Docker zone. |
| `lab/docker/out-snapshot/inputs.yaml` | The administrator's intent and assumptions. |
| `lab/docker/out-snapshot/plan-from-axfr.yaml` | Plan generated automatically from AXFR. |
| `lab/docker/out-snapshot/plan-bad.yaml` | Deliberately bad plan for the demo. |
| `lab/docker/out-snapshot/plan-fixed.yaml` | Automatically fixed plan. |
| `lab/docker/out-snapshot/*.html` | HTML predictions / plans. |
| `lab/docker/out/report.html` | HTML report from the real Docker measurement. |
| `lab/docker/out/probe.json` | Raw measurement data. |
| `lab/docker/out/key_mapping.yaml` | Mapping of the synthetic keys. |

**Note:** `lab/docker/out-snapshot/network/` contains the internal lab configuration and private *synthetic* keys. Do not publish that folder. The repository's `.gitignore` excludes `out` and `out-snapshot`.

---

## 11. Common errors and solutions

| Problem / message | Cause and what to do |
|---|---|
| `python` / `py` is not recognized | Install Python 3.10+, check PATH, open a new terminal. On Linux use `python3` to create the venv. |
| `No module named flightcheck` | You are not in the right Python environment or have not installed the project: run `python -m pip install -e ".[test]"` from the folder with `pyproject.toml`. |
| `running scripts is disabled` on Windows | `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass` for the current window only, or use `.\.venv\Scripts\python.exe` without activation. |
| `docker` is not recognized | Install/start Docker Desktop (Windows) or Docker Engine (Linux). |
| `Cannot connect to the Docker daemon` | Docker Desktop is not running, or the Linux Docker service is not active / you have no permission. |
| `docker compose` does not work but `docker-compose` does | You need **Compose v2**, with `docker compose ...` commands (no hyphen). |
| `network overlaps` or subnet conflicts | Stop the previous bootstrap network or main experiment with `docker compose ... down`. If needed, check for other Docker networks using `10.53.0.0/24`. |
| `port 53 already in use` | Another DNS service is using the local port; the bundled isolated Docker Compose setup does not publish port 53 to the host. Make sure you are not using a separate host-mode lab by mistake. |
| `CHOOSE-A-KEY is not a key` | Expected message on the first attempt to generate a plan. Replace the placeholder with the full `(zsk)` or `(ksk)` ID from the message. |
| `start is before the snapshot was taken` | Set `start` in `inputs.yaml` after `collected_at` in the snapshot. |
| `signature expires` or an unexpected `UNSAFE` | Check the validity of the existing RRSIG signatures, the `start` time, and whether the swap is too far from when the snapshot was collected. |
| `SAFE for the sampled records only`, code `3` | Normal for an ordinary snapshot. The model has not seen the whole zone, so it does not claim global safety. |
| AXFR `REFUSED` | The server did not allow the transfer to your client. In the bootstrap network use the dedicated `snapshot-axfr` service; do not try to bypass the restriction. |
| AXFR is `partial` even though the transfer from one server succeeded | Consistency across all required servers, or the parent DS, was not confirmed; see `transfer.servers`, `cross_server`, `warnings`. |
| `Permission denied` in `out-snapshot` on Linux | Docker can create files owned by `root`. After the containers are stopped, if you own the machine: `sudo chown -R "$(id -u):$(id -g)" lab/docker/out-snapshot lab/docker/out`. |
| `report.html` does not exist | Check `docker compose ps -a` and `docker compose logs --tail=100 probe`; the probe may not have finished. |
| `report.html` shows the results of a previous test | Delete the old `report.html`/`probe.json` before a new `up`, and save each result under a new name. |
| `SERVFAIL` with a bad plan | This can be **the expected experimental result**, not a system error. Compare the time and count with the prediction. |
| PowerShell shows `←[1m` | These are ANSI color codes in the output. If needed, use the global option `python -m flightcheck --no-color check ...`. |

**More Docker diagnostics — from `lab/docker`:**

```bash
docker compose ps -a
docker compose logs --tail=100 probe
docker compose logs --tail=100 unbound
docker compose logs --tail=100 bind
docker compose logs --tail=100 ns1
```

---

## 12. Project structure, limitations and security

### Main folders

```text
dnssec-flightcheck/
├── flightcheck/                  # Python CLI, snapshot, AXFR, plan, model, fix
│   ├── cli.py
│   ├── snapshot.py
│   ├── axfr.py
│   ├── planbuilder.py
│   ├── simulator.py
│   ├── fixer.py
│   └── lab/                      # DNS servers, resolvers, network probe
├── scenarios/                   # predefined good and bad plans
├── lab/docker/
│   ├── docker-compose.yml       # the full Docker experiment
│   ├── docker-compose.bootstrap.yml  # stable zone for the snapshot
│   ├── bootstrap/bank-test.yaml
│   ├── inputs-zsk.example.yaml
│   ├── out/                      # experiment results (generated)
│   └── out-snapshot/             # snapshot/inputs/plan (generated)
├── tests/                       # automated tests
├── docs/REFERENCE.md            # plan, model and parameter reference
├── docs/SNAPSHOT-WORKFLOW.md    # more detail on the snapshot workflow
├── pyproject.toml
└── README.md
```

### Limits of the results

- `check` and `fix` give an estimate based on **the model and the administrator's assumptions**. They do not guarantee the outcome for every production resolver.
- An ordinary snapshot is partial. AXFR can give a complete inventory of the transferred zone, but **it does not prove the cryptographic validity of all signatures or the state of servers other than the ones tested**.
- AXFR also collects extra RRsets, but the Plan Builder does not automatically model every kind of data a DNS zone can hold; read `docs/SNAPSHOT-WORKFLOW.md` for details on `rrsets`, `denial_rrsets` and `unsigned_rrsets`.
- The Docker lab uses **synthetic keys and signatures**, compresses time, and reproduces timing relationships and signing, not an identical production DNS zone.
- The model does not cover every possible resolver behavior, signature refresh and every DNSSEC edge case.
- Never execute a suggested schedule automatically in production without review by an administrator.

### Security rules

- Use AXFR **only on servers where you have explicit permission to transfer the zone**.
- Never put private DNSSEC keys in `inputs.yaml` or in a Git repository.
- Keep TSIG secrets separate; the optional `--tsig-file` must not end up in a public repository.
- Do not put the generated private lab keys from `out-snapshot/network/` on the Internet.

### Further documentation

- [Quick start: snapshot → plan → check/fix → Docker](QUICKSTART.md)
- [Detailed description of commands, models and YAML fields](docs/REFERENCE.md)
- [Snapshot-driven workflow and AXFR](docs/SNAPSHOT-WORKFLOW.md)
- [Example HTML reports](examples/)
- [Ready-made scenarios](scenarios/)

---

**Recommended order for a first look at the project:**

1. Install Python and the project (chapter 2).
2. Run `check` and `fix` without Docker (chapter 3).
3. Run the Docker test of a ready-made scenario (chapter 4).
4. Collect an ordinary and an AXFR snapshot (chapter 5).
5. Build a plan from the snapshot, break it on purpose and fix it (chapters 6–7).
6. Compare `report-bad.html` and `report-fixed.html` from Docker (chapter 8).

**FlightCheck is a tool for planning and experimental verification — not for changing DNSSEC configuration automatically in production.**

## Authors and license

The project was built by the team "Penguins of Madagascar":

- Emilija Mišić ([@emilijamisic003-ops](https://github.com/emilijamisic003-ops))
- Strahinja Miljković ([@struja125](https://github.com/struja125))
- Minja Cvetković ([@minjacvetkovic](https://github.com/minjacvetkovic))
- Nikola Stanković ([@nstankovic1500](https://github.com/nstankovic1500))

The code is released under the [MIT License](LICENSE). The software is provided "as is", without warranty; see also [DISCLAIMER.md](DISCLAIMER.md) and [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).
