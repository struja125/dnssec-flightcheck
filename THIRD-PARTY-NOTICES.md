# Third-party components and licenses

DNSSEC FlightCheck contains no copied third-party source code. The libraries and tools listed
below **are not part of this repository**: they are downloaded from their official sources
(PyPI, Docker Hub, Alpine, ISC, MSYS2) only when a user installs them or starts the lab, and
each is used unmodified under its own license.

The licenses of the Python packages were checked in the package metadata for the versions
listed. Newer versions may have different terms, so check the license again when updating.

## 1. Python libraries the program uses (`pyproject.toml`)

| Component | Checked version | License | Role | Source |
|---|---|---|---|---|
| dnspython | 2.9.2 | ISC | DNS messages, records, DNSSEC signatures, AXFR | https://www.dnspython.org |
| cryptography | 50.0.2 | Apache-2.0 or BSD-3-Clause (your choice) | generating keys and signing in the lab | https://cryptography.io |
| PyYAML | 6.0.3 | MIT | reading and writing YAML plans | https://pyyaml.org |
| zstandard (optional, `[real]`) | 0.25.0 | BSD-3-Clause | unpacking MSYS2 packages in `scripts/fetch_resolvers.py` | https://github.com/indygreg/python-zstandard |
| pytest (optional, `[test]`) | 9.2.0 | MIT | running the tests | https://pytest.org |
| setuptools (installation only) | 84.2.1 | MIT | building the package | https://github.com/pypa/setuptools |

Dependencies these packages pull in themselves:

| Component | Checked version | License | Pulled in by |
|---|---|---|---|
| cffi | 2.1.1 | MIT-0 | cryptography |
| pycparser | 3.12 | BSD-3-Clause | cffi |
| OpenSSL (built into the wheel) | with cryptography | Apache-2.0 | cryptography |
| iniconfig | 2.3.1 | MIT | pytest |
| packaging | 26.3 | Apache-2.0 or BSD-2-Clause | pytest |
| pluggy | 1.7.0 | MIT | pytest |
| Pygments | 2.21.0 | BSD-2-Clause | pytest |
| colorama (Windows only) | 0.4.6 | BSD-3-Clause | pytest |

## 2. Tools the lab downloads and runs

These programs are not in the repository and the program does not modify them; the
Dockerfiles and the script only install them from their official sources.

| Component | How it is obtained | License |
|---|---|---|
| Python (`python:3.12-slim` image) | Docker Hub, `lab/docker/Dockerfile` | PSF-2.0 (Python); Debian packages under their own licenses |
| Alpine Linux 3.20 (base image) | Docker Hub, `Dockerfile.bind`, `Dockerfile.unbound` | packages under their own licenses |
| BIND 9 | Alpine package; on Windows the ISC 9.16.50 build via `scripts/fetch_resolvers.py` | MPL-2.0 |
| Unbound | Alpine package; on Windows the MSYS2 package via `scripts/fetch_resolvers.py` | BSD-3-Clause |
| OpenSSL, expat, ldns, libevent, libwinpthread | MSYS2 packages that Unbound needs on Windows | Apache-2.0; MIT; BSD-3-Clause; BSD-3-Clause; MIT and ZPL-2.1 |
| gcc-libs (runtime DLLs) | MSYS2 package that Unbound needs on Windows | GPL-3.0-or-later with the GCC Runtime Library Exception 3.1 |

## 3. Data and standards

- In `flightcheck/plan.py`, two values for how long a validation failure is cached (60 s for
  Unbound, 30 s and 1 s for BIND) were taken as facts from the source code of those
  resolvers, as the comment there says. No resolver code was copied.
- The key rollover rules follow public IETF standards (RFC 4033–4035, RFC 6781, RFC 7583).
  The program implements those rules with its own code.

## 4. License obligations

The project meets the terms of the licenses above as follows:

- **MIT, MIT-0, ISC, BSD-2-Clause, BSD-3-Clause, PSF-2.0, ZPL-2.1:** allow use, modification and
  redistribution, including commercial use. Anyone who distributes a copy of a component (for
  example in a built Docker image or a packaged installation) must keep its copyright notice
  and license text. BSD-3-Clause does not allow the names of a component's authors to be used
  for promotion without their permission.
- **Apache-2.0:** the same as above, plus keeping the `NOTICE` file if there is one and marking
  modified files. The license also includes a patent license.
- **MPL-2.0 (BIND):** if BIND's own source files are modified, those modifications must be made
  available under MPL-2.0. This project does not modify BIND; it only runs it with a generated
  configuration.
- **GPL-3.0 with the GCC Runtime Library Exception:** the exception allows programs that use these
  runtime libraries to be distributed under any license. The project does not distribute these
  DLL files; the script downloads them locally.

The license files of the Python packages are installed next to each package (`*.dist-info/`),
so they are also included automatically in a Docker image built from `lab/docker/Dockerfile`.

This list was prepared from the package metadata and is not legal advice. For commercial
distribution, check the licenses again for the versions actually shipped.
