# PulseCheck — real-time safety linter for QNX 8.0

QNX guarantees *when* your code runs. One `malloc()` in an interrupt
handler, one mutex without priority inheritance, or one busy loop can
quietly void that guarantee — and none of it shows up as a compiler
warning. PulseCheck audits QNX-targeted C/C++ for exactly those
determinism-breaking patterns, explains why each one is dangerous on a
real-time OS, and shows the QNX-idiomatic fix.

Built for the **QNX Global Hackathon** — category:
**Developer Tooling & Host Tools**. It is a host-based tool
(macOS / Linux / Windows) that analyzes software targeting QNX 8.0.

## Quick start

No dependencies. Python 3.9+.

```bash
git clone https://github.com/amanrane28coder/qnx-pulsecheck.git
cd qnx-pulsecheck

# Audit the deliberately unsafe sample controller
python3 -m pulsecheck scan samples/bad_robot.c

# The same controller written the QNX way
python3 -m pulsecheck scan samples/good_robot.c

# Audit your own QNX project (file or directory, recursive)
python3 -m pulsecheck scan /path/to/your/qnx/project
```

Optional install: `pip install .` gives you a `pulsecheck` command.

## Output formats and CI

```bash
python3 -m pulsecheck scan src/ --format json
python3 -m pulsecheck scan src/ --format sarif --output pulsecheck.sarif
python3 -m pulsecheck scan src/ --format html  --output report.html

# Fail a CI build on any high-severity finding
python3 -m pulsecheck scan src/ --fail-on high
```

Every scan ends in an **RT-readiness score** (0–100): high findings
cost 12, medium 6, low 2. SARIF output drops into GitHub code
scanning; the HTML report is a single self-contained file.

## Rules

| Rule | Severity | What it catches |
|---|---|---|
| QNX001 | high | `malloc`/`free`/etc. inside an interrupt handler registered with `InterruptAttach` |
| QNX002 | high | Blocking calls (`printf`, file I/O, `MsgSend`, locks, sleeps) inside an ISR |
| QNX003 | high | Mutex without `PTHREAD_PRIO_INHERIT` — priority inversion |
| QNX004 | medium | `timer_create` delivering `SIGEV_SIGNAL` instead of a `SIGEV_PULSE_INIT` pulse |
| QNX005 | medium | `pthread_create` with no explicit scheduling policy/priority anywhere |
| QNX006 | high | `while (1)` busy loop that never blocks — starves lower-priority threads |
| QNX007 | high | `InterruptLock()` without a matching `InterruptUnlock()` |
| QNX008 | low | `MsgReceivePulse` loop that never inspects `pulse.code` (disconnect/unblock pulses treated as data) |
| QNX009 | medium | `printf` inside a real-time pulse loop — stdio jitter |
| QNX010 | medium | `ClockPeriod()` retuning the global system tick |

Interrupt handlers are identified from the actual
`InterruptAttach`/`InterruptAttachEvent` registration, not just naming.
Comments and string literals are stripped before analysis, so
`/* malloc() */` never fires a rule.

## How it uses QNX

PulseCheck is QNX-specific by construction, not a generic C linter with
QNX in the README:

- Its rule set is built around QNX 8.0 APIs and idioms:
  `InterruptAttach`, `MsgReceivePulse`, `SIGEV_PULSE_INIT`,
  `_PULSE_CODE_DISCONNECT`, `InterruptLock`/`InterruptUnlock`,
  `ClockPeriod`, `ThreadCtl`, channels and pulses.
- `samples/bad_robot.c` and `samples/good_robot.c` are the same robot
  encoder controller written two ways; the good version is the
  canonical QNX shape — ISR returns a pulse, control thread blocks in
  `MsgReceivePulse`, mutex uses priority inheritance, thread runs
  `SCHED_FIFO` at an explicit priority. Both samples are written
  against the QNX SDP 8.0 headers (`sys/neutrino.h`) and are meant to
  cross-compile with `qcc` for a QEMU or Raspberry Pi 5 target.
- Every finding's fix is the QNX-idiomatic replacement, so the tool
  doubles as a teaching aid for developers new to QNX Everywhere.

**Target:** QNX SDP 8.0 (QNX Everywhere), host tool — runs on
macOS/Linux/Windows, analyzes code for any QNX 8.0 target (QEMU,
Raspberry Pi 5, automotive/robotics boards).
**Toolchain:** Python 3.9+ standard library only; samples target
`qcc` (QNX SDP 8.0).

## Tests

```bash
python3 -m unittest discover -s tests -v
```

8 tests: core rules fire on the bad sample, the good sample is clean,
comments/strings don't fire, `InterruptLock` imbalance is caught, and
the CLI's JSON/HTML/CI-gate behavior is verified end to end.

## Roadmap

- Cross-file analysis (handler registered in one file, defined in another)
- `mkifs` buildfile and `.build` image checks
- Priority-ceiling (`PTHREAD_PRIO_PROTECT`) awareness
- VS Code extension surfacing findings inline

## License

MIT — see [LICENSE](LICENSE).
