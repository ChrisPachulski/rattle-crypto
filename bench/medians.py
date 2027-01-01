"""Runs benchmark programs in turn and prints each workload's median and raw times.

Arguments: RUNS NAME=PROGRAM [NAME=PROGRAM ...]. A program prints lines of
"workload iterations nanoseconds checksum"; the checksums of a workload have to agree.
"""

###############
# Imports and constants
###############
import statistics
import subprocess
import sys

RUNS = int(sys.argv[1]) if len(sys.argv) > 1 else 0
PROGRAMS = [tuple(argument.split("=", 1)) for argument in sys.argv[2:]]


###############
# Measuring and printing
###############
def measured(name: str, path: str) -> list[tuple[str, str, float, str]]:
    """Runs one program: (workload, name, ns per operation, checksum) for each line."""
    out = subprocess.run([path], check=True, capture_output=True, text=True).stdout
    fields = [line.split() for line in out.splitlines()]
    return [(work, name, int(nanos) / int(count), checksum) for work, count, nanos, checksum in fields]


def row(work: str, rows: list[tuple[str, str, float, str]]) -> str:
    """One line of the table: median (minimum) of each program, and whether the results agree."""
    times = {name: [r[2] for r in rows if r[0] == work and r[1] == name] for name, _ in PROGRAMS}
    cells = [f"{statistics.median(t):,.0f} ({min(t):,.0f})" if t else "-" for t in times.values()]
    agree = len({r[3] for r in rows if r[0] == work}) == 1
    return f"| {work} | " + " | ".join(cells) + f" | {'same' if agree else 'DIFFERENT'} |"


def raw(work: str, name: str, rows: list[tuple[str, str, float, str]]) -> str:
    """All of one program's times for one workload."""
    return f"raw {work} {name} " + " ".join(f"{r[2]:.1f}" for r in rows if r[:2] == (work, name))


###############
# Run
###############
rows = [line for _ in range(RUNS) for name, path in PROGRAMS for line in measured(name, path)]
works = list(dict.fromkeys(r[0] for r in rows))
print("| ns per operation, median (minimum) | " + " | ".join(name for name, _ in PROGRAMS) + " | results |")
print("|---" * (len(PROGRAMS) + 2) + "|")
print("\n".join(row(work, rows) for work in works))
print("\n".join(raw(work, name, rows) for work in works for name, _ in PROGRAMS))
