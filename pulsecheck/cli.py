"""PulseCheck: real-time safety linter for QNX 8.0 C/C++ code.

Host-based developer tool. It statically audits QNX-targeted source for
patterns that break determinism on a real-time OS: blocking or allocating
inside interrupt handlers, priority inversion, busy loops that starve
lower-priority threads, timers that deliver signals instead of pulses,
and threads created without an explicit scheduling policy/priority.

No third-party dependencies. Python 3.9+.
"""
from __future__ import annotations

import argparse
import html
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3}
DEDUCTIONS = {"high": 12, "medium": 6, "low": 2}
SOURCE_SUFFIXES = {".c", ".h", ".cpp", ".cc", ".cxx", ".hpp", ".hh"}

ALLOCATORS = ["malloc", "calloc", "realloc", "free", "strdup"]
BLOCKING = ["printf", "fprintf", "puts", "fopen", "fclose", "fread", "fwrite",
            "read", "write", "sleep", "usleep", "nanosleep", "delay",
            "MsgSend", "MsgSend_r", "pthread_mutex_lock", "sem_wait"]


@dataclass
class Finding:
    rule: str
    severity: str
    file: str
    line: int
    function: str
    message: str
    fix: str
    snippet: str


@dataclass
class Function:
    name: str
    start_line: int
    end_line: int
    body: str


def strip_comments_and_strings(text: str) -> str:
    """Blank out comments and string/char literals, preserving line numbers."""
    out = []
    i, n = 0, len(text)
    state = "code"
    while i < n:
        c = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if state == "code":
            if c == "/" and nxt == "*":
                state = "block"; out.append("  "); i += 2; continue
            if c == "/" and nxt == "/":
                state = "line"; out.append("  "); i += 2; continue
            if c == '"':
                state = "string"; out.append(" "); i += 1; continue
            if c == "'":
                state = "char"; out.append(" "); i += 1; continue
            out.append(c); i += 1; continue
        if state == "block":
            if c == "*" and nxt == "/":
                state = "code"; out.append("  "); i += 2; continue
            out.append("\n" if c == "\n" else " "); i += 1; continue
        if state == "line":
            if c == "\n":
                state = "code"; out.append("\n")
            else:
                out.append(" ")
            i += 1; continue
        if state in ("string", "char"):
            quote = '"' if state == "string" else "'"
            if c == "\\" and i + 1 < n:
                out.append("  "); i += 2; continue
            if c == quote:
                state = "code"; out.append(" "); i += 1; continue
            out.append("\n" if c == "\n" else " "); i += 1; continue
    return "".join(out)


_FUNC_RE = re.compile(
    r"(?:^|\n)\s*(?:static\s+|inline\s+|extern\s+)*"
    r"[\w\*\s]+?\b(\w+)\s*\([^;{}]*\)\s*\{"
)
_KEYWORDS = {"if", "while", "for", "switch", "return", "sizeof", "else", "do"}


def find_functions(clean: str) -> list[Function]:
    functions = []
    for m in _FUNC_RE.finditer(clean):
        name = m.group(1)
        if name in _KEYWORDS:
            continue
        brace = clean.index("{", m.start())
        depth, i = 0, brace
        while i < len(clean):
            if clean[i] == "{":
                depth += 1
            elif clean[i] == "}":
                depth -= 1
                if depth == 0:
                    break
            i += 1
        start_line = clean.count("\n", 0, m.start()) + 1
        end_line = clean.count("\n", 0, i) + 1
        functions.append(Function(name, start_line, end_line, clean[brace:i + 1]))
    return functions


def line_of(clean: str, pos: int) -> int:
    return clean.count("\n", 0, pos) + 1


def function_at(functions: list[Function], line: int) -> str:
    best = ""
    for fn in functions:
        if fn.start_line <= line <= fn.end_line:
            if not best or fn.start_line >= 0:
                best = fn.name
    return best or "<file scope>"


def split_args(text: str) -> list[str]:
    args, depth, cur = [], 0, ""
    for c in text:
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        if c == "," and depth == 0:
            args.append(cur.strip()); cur = ""
        else:
            cur += c
    if cur.strip():
        args.append(cur.strip())
    return args


def calls(clean: str, name: str):
    """Yield (position, args_text) for each call to `name`."""
    for m in re.finditer(r"\b" + re.escape(name) + r"\s*\(", clean):
        start = m.end()
        depth, i = 1, start
        while i < len(clean) and depth:
            if clean[i] == "(":
                depth += 1
            elif clean[i] == ")":
                depth -= 1
            i += 1
        yield m.start(), clean[start:i - 1]


def analyze_file(path: Path, display: str) -> list[Finding]:
    raw = path.read_text(errors="replace")
    raw_lines = raw.splitlines()
    clean = strip_comments_and_strings(raw)
    functions = find_functions(clean)
    findings: list[Finding] = []

    def add(rule, severity, pos, message, fix):
        line = line_of(clean, pos)
        findings.append(Finding(
            rule=rule, severity=severity, file=display, line=line,
            function=function_at(functions, line), message=message, fix=fix,
            snippet=raw_lines[line - 1].strip() if line <= len(raw_lines) else "",
        ))

    # --- Identify interrupt handlers registered with QNX -------------------
    isr_handlers: set[str] = set()
    for api in ("InterruptAttach", "InterruptAttachEvent"):
        for pos, args_text in calls(clean, api):
            args = split_args(args_text)
            if len(args) >= 2:
                handler = args[1].strip().lstrip("&").strip()
                if re.fullmatch(r"\w+", handler):
                    isr_handlers.add(handler)
    for fn in functions:
        if re.search(r"(^|_)(isr|interrupt)(_|$)", fn.name, re.I):
            isr_handlers.add(fn.name)
    isr_ranges = [(fn.start_line, fn.end_line, fn.name)
                  for fn in functions if fn.name in isr_handlers]

    def in_isr(line: int) -> bool:
        return any(s <= line <= e for s, e, _ in isr_ranges)

    # QNX001 / QNX002: allocation or blocking calls inside an ISR.
    # An ISR must only acknowledge the device and return a sigevent pulse;
    # anything that can block or take a lock destroys worst-case latency.
    for name in ALLOCATORS:
        for pos, _ in calls(clean, name):
            if in_isr(line_of(clean, pos)):
                add("QNX001", "high", pos,
                    f"{name}() inside interrupt handler: allocation can block "
                    "on the heap lock and has unbounded worst-case latency.",
                    "Pre-allocate buffers at init; in the ISR only fill a "
                    "ring buffer and return a SIGEV_PULSE event.")
    for name in BLOCKING:
        for pos, _ in calls(clean, name):
            if in_isr(line_of(clean, pos)):
                add("QNX002", "high", pos,
                    f"{name}() inside interrupt handler: blocking call in "
                    "interrupt context can deadlock or stall the system.",
                    "Defer the work to a thread: return a pulse from the ISR "
                    "and handle it in a MsgReceivePulse() loop.")

    # QNX003: mutex without priority inheritance -> priority inversion.
    if "pthread_mutex_init" in clean or "PTHREAD_MUTEX_INITIALIZER" in clean:
        if "PTHREAD_PRIO_INHERIT" not in clean:
            for pos, _ in calls(clean, "pthread_mutex_init"):
                add("QNX003", "high", pos,
                    "Mutex created without PTHREAD_PRIO_INHERIT: a low-"
                    "priority thread holding it can indefinitely block a "
                    "high-priority thread (priority inversion).",
                    "pthread_mutexattr_setprotocol(&attr, "
                    "PTHREAD_PRIO_INHERIT) before pthread_mutex_init().")
            for m in re.finditer(r"PTHREAD_MUTEX_INITIALIZER", clean):
                add("QNX003", "high", m.start(),
                    "Statically initialized mutex has no priority "
                    "inheritance: priority inversion risk.",
                    "Initialize at runtime with an attribute object using "
                    "PTHREAD_PRIO_INHERIT.")

    # QNX004: timer delivering a signal instead of a pulse. Signals are
    # hard to prioritize; QNX idiom is SIGEV_PULSE_INIT to a channel.
    for pos, args_text in calls(clean, "timer_create"):
        if "SIGEV_PULSE" not in clean and "SIGEV_SIGNAL" in clean:
            add("QNX004", "medium", pos,
                "timer_create() delivers SIGEV_SIGNAL: signal handlers "
                "cannot be prioritized like threads and restrict callable APIs.",
                "Use SIGEV_PULSE_INIT(&event, coid, priority, code, value) "
                "and receive it with MsgReceivePulse().")

    # QNX005: thread created with default scheduling. On QNX the default
    # inherits the creator's priority, which is rarely the intended one.
    has_sched_attr = ("pthread_attr_setschedparam" in clean or
                      "pthread_attr_setschedpolicy" in clean or
                      "sched_setscheduler" in clean or
                      "sched_setparam" in clean)
    if not has_sched_attr:
        for pos, _ in calls(clean, "pthread_create"):
            add("QNX005", "medium", pos,
                "pthread_create() with no explicit scheduling policy or "
                "priority anywhere in the file: the thread inherits the "
                "creator's priority by accident, not by design.",
                "Set SCHED_FIFO and an explicit priority via "
                "pthread_attr_setschedpolicy/setschedparam, or call "
                "sched_setparam() in the new thread.")

    # QNX006: busy loop with no blocking receive/delay -> starves every
    # lower-priority thread on that core.
    for fn in functions:
        for m in re.finditer(r"while\s*\(\s*(1|true)\s*\)\s*\{", fn.body):
            # Extract the loop body by brace matching.
            brace = fn.body.index("{", m.start())
            depth, i = 0, brace
            while i < len(fn.body):
                if fn.body[i] == "{":
                    depth += 1
                elif fn.body[i] == "}":
                    depth -= 1
                    if depth == 0:
                        break
                i += 1
            loop_body = fn.body[brace:i + 1]
            blockers = ("MsgReceive", "MsgReceivePulse", "delay", "nanosleep",
                        "usleep", "sleep", "sem_wait", "pthread_cond_wait",
                        "sched_yield", "InterruptWait", "select", "poll")
            if not any(b in loop_body for b in blockers):
                # Position in the whole file: approximate via fn start.
                approx = clean.find(fn.body[:40])
                pos = approx + m.start() if approx >= 0 else 0
                add("QNX006", "high", pos,
                    f"Busy loop in {fn.name}() never blocks: it will starve "
                    "all lower-priority threads and burn the core.",
                    "Block on MsgReceivePulse()/InterruptWait(), or delay "
                    "with nanosleep() if polling is truly required.")

    # QNX007: InterruptLock without matching InterruptUnlock in function.
    for fn in functions:
        locks = len(re.findall(r"\bInterruptLock\s*\(", fn.body))
        unlocks = len(re.findall(r"\bInterruptUnlock\s*\(", fn.body))
        if locks > unlocks:
            pos = clean.find(fn.body[:40])
            add("QNX007", "high", max(pos, 0),
                f"{fn.name}() calls InterruptLock() {locks}x but "
                f"InterruptUnlock() {unlocks}x: interrupts left masked.",
                "Pair every InterruptLock() with InterruptUnlock() on all "
                "paths, including early returns.")

    # QNX008: pulse loop that ignores pulse code / disconnect pulses.
    if "MsgReceivePulse" in clean and "_PULSE_CODE_DISCONNECT" not in clean \
            and "pulse.code" not in clean and ".code" not in clean:
        for pos, _ in calls(clean, "MsgReceivePulse"):
            add("QNX008", "low", pos,
                "MsgReceivePulse() loop never inspects the pulse code: "
                "disconnect and unblock pulses will be treated as data.",
                "Switch on pulse.code; handle _PULSE_CODE_DISCONNECT and "
                "_PULSE_CODE_UNBLOCK explicitly.")

    # QNX009: printf-family in a real-time thread loop (non-ISR).
    rt_functions = [fn for fn in functions if "MsgReceivePulse" in fn.body]
    for fn in rt_functions:
        if fn.name in isr_handlers:
            continue
        for name in ("printf", "fprintf"):
            for m in re.finditer(r"\b" + name + r"\s*\(", fn.body):
                approx = clean.find(fn.body[:40])
                pos = approx + m.start() if approx >= 0 else 0
                add("QNX009", "medium", pos,
                    f"{name}() inside the real-time pulse loop of "
                    f"{fn.name}(): stdio locks and can block on a full "
                    "terminal/pipe, adding unbounded jitter.",
                    "Log to a lock-free ring buffer and drain it from a "
                    "low-priority logger thread (or use slog2).")

    # QNX010: ChannelCreate without _NTO_CHF_DISCONNECT / unblock handling
    # is fine; instead flag ConnectAttach with no error check nearby is too
    # noisy. Flag ClockPeriod abuse: changing the system tick globally.
    for pos, _ in calls(clean, "ClockPeriod"):
        add("QNX010", "medium", pos,
            "ClockPeriod() changes the system tick for every process on "
            "the target, not just this one.",
            "Prefer high-resolution timers (timer_create with "
            "CLOCK_MONOTONIC) over retuning the global tick.")

    findings.sort(key=lambda f: (f.file, f.line, f.rule))
    # De-duplicate identical rule/line pairs.
    seen, unique = set(), []
    for f in findings:
        key = (f.rule, f.file, f.line)
        if key not in seen:
            seen.add(key); unique.append(f)
    return unique


def collect_files(target: Path) -> list[Path]:
    if target.is_file():
        return [target]
    return sorted(p for p in target.rglob("*")
                  if p.is_file() and p.suffix in SOURCE_SUFFIXES)


def score(findings: list[Finding]) -> int:
    return max(0, 100 - sum(DEDUCTIONS[f.severity] for f in findings))


def render_text(findings, files_scanned):
    lines = [f"PulseCheck: scanned {files_scanned} file(s), "
             f"{len(findings)} finding(s), RT-readiness score "
             f"{score(findings)}/100", ""]
    for f in findings:
        where = f.function if f.function.startswith("<") else f"{f.function}()"
        lines.append(f"{f.file}:{f.line}  [{f.severity.upper()}] {f.rule} "
                     f"in {where}")
        lines.append(f"    {f.message}")
        lines.append(f"    > {f.snippet}")
        lines.append(f"    fix: {f.fix}")
    if not findings:
        lines.append("No real-time anti-patterns found.")
    return "\n".join(lines)


def render_sarif(findings):
    rules = sorted({f.rule for f in findings})
    return json.dumps({
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": {"driver": {"name": "PulseCheck", "version": "0.1.0",
                                "rules": [{"id": r} for r in rules]}},
            "results": [{
                "ruleId": f.rule,
                "level": {"high": "error", "medium": "warning",
                          "low": "note"}[f.severity],
                "message": {"text": f.message},
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": f.file},
                    "region": {"startLine": f.line}}}],
            } for f in findings],
        }],
    }, indent=2)


def render_html(findings, files_scanned):
    rows = "\n".join(
        f"<tr class='{f.severity}'><td>{html.escape(f.rule)}</td>"
        f"<td>{f.severity}</td><td>{html.escape(f.file)}:{f.line}</td>"
        f"<td>{html.escape(f.function)}()</td>"
        f"<td>{html.escape(f.message)}<br><code>{html.escape(f.snippet)}"
        f"</code><br><em>Fix: {html.escape(f.fix)}</em></td></tr>"
        for f in findings) or "<tr><td colspan='5'>No findings.</td></tr>"
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>PulseCheck report</title>
<style>
body{{font-family:Inter,system-ui,sans-serif;background:#FAF9F6;color:#1c1917;
margin:40px auto;max-width:1000px;padding:0 20px}}
h1{{font-size:28px}} .score{{font-size:56px;font-weight:700;color:#C87555}}
table{{border-collapse:collapse;width:100%;background:#fff}}
td,th{{border:1px solid #e7e5e4;padding:10px;text-align:left;vertical-align:top}}
tr.high td:nth-child(2){{color:#b91c1c;font-weight:700}}
tr.medium td:nth-child(2){{color:#b45309;font-weight:700}}
code{{background:#f5f5f4;padding:2px 6px;border-radius:4px}}
</style></head><body>
<h1>PulseCheck &mdash; QNX real-time audit</h1>
<p>Scanned {files_scanned} file(s) &middot; {len(findings)} finding(s)</p>
<div class="score">{score(findings)}/100</div>
<p>RT-readiness score (100 = no anti-patterns found)</p>
<table><tr><th>Rule</th><th>Severity</th><th>Location</th><th>Function</th>
<th>Finding</th></tr>
{rows}
</table></body></html>"""


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="pulsecheck",
        description="Real-time safety linter for QNX 8.0 C/C++ code.")
    sub = parser.add_subparsers(dest="command", required=True)
    scan = sub.add_parser("scan", help="Scan a file or directory")
    scan.add_argument("path")
    scan.add_argument("--format", choices=["text", "json", "sarif", "html"],
                      default="text")
    scan.add_argument("--output", help="Write report to this file")
    scan.add_argument("--fail-on", choices=["low", "medium", "high"],
                      help="Exit 1 if any finding is at least this severe")
    args = parser.parse_args(argv)

    target = Path(args.path)
    if not target.exists():
        print(f"pulsecheck: no such path: {target}", file=sys.stderr)
        return 2
    files = collect_files(target)
    findings: list[Finding] = []
    for path in files:
        display = str(path.relative_to(target.parent)) if target.is_dir() \
            else str(path)
        findings.extend(analyze_file(path, display))

    if args.format == "json":
        report = json.dumps({
            "score": score(findings), "files_scanned": len(files),
            "findings": [asdict(f) for f in findings]}, indent=2)
    elif args.format == "sarif":
        report = render_sarif(findings)
    elif args.format == "html":
        report = render_html(findings, len(files))
    else:
        report = render_text(findings, len(files))

    if args.output:
        Path(args.output).write_text(report)
        print(f"Wrote {args.format} report to {args.output} "
              f"(score {score(findings)}/100, {len(findings)} findings)")
    else:
        print(report)

    if args.fail_on:
        threshold = SEVERITY_ORDER[args.fail_on]
        if any(SEVERITY_ORDER[f.severity] >= threshold for f in findings):
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
