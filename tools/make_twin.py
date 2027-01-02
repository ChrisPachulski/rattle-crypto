"""Writes twin/src: the Rust dialect copy of proved/*/src that cargo compiles.

Contracts, ghost code and crate attributes go; every line that runs stays as it is.
A file twin_overrides/PACKAGE/NAME.rs replaces the copy of PACKAGE/src/NAME.rt, and is
added where there is none. Beside a replaced lib.rt, its copy is there too, as proved.rs.
"""

###############
# Imports and constants
###############
import re
import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PROVED = ROOT / "proved"
TWIN = ROOT / "twin" / "src"
OVERRIDES = ROOT / "tools" / "twin_overrides"
SPEC_ONLY = {"core", "fips180", "rfc4648", "rfc7693", "rfc8017"}
CLAUSE = re.compile(
    r"(?m)^[ \t]*(?:requires|ensures|spec)\b[^{;\n]*\{"
    r"|^(?:[ \t]*///[^\n]*\n)*[ \t]*(?:ghost\b[^{;\n]*|impl(?:<[^>]*>)? Model for [^{]*)\{"
    r"|^[ \t]*prove!\s*\{"
)
ATTRIBUTE = re.compile(
    r"(?m)^[ \t]*#!?\[(?:targets\([^\]]*\)|dialect\(\w+\)|total|partial|never_panics|unconfined)\][ \t]*\n"
)
# A field that only clauses see, the specs that a macro takes, and Rattle's own paths.
SEEN = re.compile(r"(?m)^(?:[ \t]*///[^\n]*\n)*[ \t]*\w+: Seen<[^\n]*>,\n|, \w+: (?:Seen::of\(\w+\)|self\.key\.clone\(\))")
MACRO_SPEC = re.compile(r" => (?:\$algorithm:path|specs::\w+)")
ONLY_RATTLE = re.compile(r"(?m)^[ \t]*use (?:(?:std|core)::marker::Model|std::cell::Seen|std::lang::rust::[^;]*);[ \t]*\n")
HEADER = "// Made by tools/make_twin.py from {source}: change that file, not this one.\n"
ALLOW = "#![allow(clippy::all, dead_code, non_camel_case_types, non_upper_case_globals, unused_labels, unused_parens, unused_variables)]\n"


###############
# Text to text
###############
def block_end(text: str, opening: int) -> int:
    """The index after the brace that closes the one at `opening`."""
    depth = 0
    for at in range(opening, len(text)):
        depth += {"{": 1, "}": -1}.get(text[at], 0)
        if depth == 0:
            return at + 1
    raise ValueError("a brace is never closed")


def without_clauses(text: str) -> str:
    """Removes each contract clause, ghost item and prove! with its braces."""
    found = CLAUSE.search(text)
    if found is None:
        return text
    end = block_end(text, found.end() - 1)
    contract = re.match(r"\s*(?:requires|ensures|spec)\b", found.group()) is not None
    rest = re.sub(r"\A[ \t]*\n?" if contract else r"\A[ \t]*[;,]?[ \t]*\n?", "", text[end:])
    return text[: found.start()] + without_clauses(rest)


def without_drop(text: str) -> str:
    """Removes Drop from derives."""
    trimmed = re.sub(r"(#\[derive\([^)]*?)(?:, *Drop\b|\bDrop, *)", r"\1", text)
    return re.sub(r"(?m)^[ \t]*#\[derive\(Drop\)\][ \t]*\n", "", trimmed)


def rebased(text: str, package: str) -> str:
    """Points paths of the separate crates at the modules of the one twin crate."""
    inside = re.sub(r"(?<![\w$])crate::", f"crate::{package}::", text)
    return re.sub(r"(?<![\w:])crypto_(\w+)::", r"crate::\1::", inside)


def to_twin(text: str, package: str) -> str:
    """One .rt file as Rust."""
    plain = without_drop(without_clauses(ATTRIBUTE.sub("", text)))
    plain = ONLY_RATTLE.sub("", MACRO_SPEC.sub("", SEEN.sub("", plain)))
    plain = re.sub(r"\n[ \t]*;", ";", plain)
    return re.sub(r"\n{3,}", "\n\n", rebased(plain, package))


###############
# Files
###############
def twin_path(source: Path, package: str) -> Path:
    """Where the copy of a source file goes."""
    inner = source.relative_to(PROVED / package / "src").with_suffix(".rs")
    return TWIN / package / ("mod.rs" if str(inner) == "lib.rs" else inner)


def copy_text(source: Path, package: str) -> str:
    """The Rust copy of a source file, with a line that says where it is from."""
    return HEADER.format(source=source.relative_to(ROOT)) + to_twin(source.read_text(), package)


def twin_text(source: Path, package: str) -> str:
    """The copy's text, or the override that stands for it."""
    inner = source.relative_to(PROVED / package / "src").with_suffix(".rs")
    override = OVERRIDES / package / inner
    return override.read_text() if override.exists() else copy_text(source, package)


def extra_files(package: str, taken: list[Path]) -> list[tuple[Path, str]]:
    """Files of twin_overrides/PACKAGE that stand for no source, which only cargo compiles."""
    found = sorted((OVERRIDES / package).glob("*.rs"))
    added = [
        (TWIN / package / path.name, path.read_text())
        for path in found if path.name != "lib.rs" and TWIN / package / path.name not in taken
    ]
    replaced = (OVERRIDES / package / "lib.rs").exists()
    copy = [(TWIN / package / "proved.rs", copy_text(PROVED / package / "src" / "lib.rt", package))]
    return added + (copy if replaced else [])


def write_twin(package: str) -> list[str]:
    """Writes one package and gives the files written."""
    sources = sorted((PROVED / package / "src").rglob("*.rt"))
    copies = [(twin_path(source, package), twin_text(source, package)) for source in sources]
    targets = copies + extra_files(package, [path for path, _ in copies])
    for path, text in targets:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    return [str(path.relative_to(ROOT)) for path, _ in targets]


def write_root(packages: list[str]) -> str:
    """Writes the twin crate's lib.rs."""
    docs = "//! The cores of rattle_crypto for cargo. proved/ has the same code with its contracts.\n\n"
    modules = "".join(f"pub mod {package};\n" for package in packages)
    (TWIN / "lib.rs").write_text(docs + ALLOW + "\n" + modules)
    return "twin/src/lib.rs"


###############
# Run
###############
packages = sorted(p.parent.parent.name for p in PROVED.glob("*/src/lib.rt") if p.parent.parent.name not in SPEC_ONLY)
shutil.rmtree(TWIN, ignore_errors=True)
TWIN.mkdir(parents=True)
written = [path for package in packages for path in write_twin(package)] + [write_root(packages)]
print("\n".join(written))
