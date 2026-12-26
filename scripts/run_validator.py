"""Start one script of this folder as `python scripts/NAME.py` does, under a recursion limit of at least 2000.

Every packet head imports its successor, so the import depth of the old heads grows by six frames with each slot.
validate_readiness.py and tests/conftest.py raise the limit for themselves; a script that is started alone does not.
usage: python scripts/run_validator.py scripts/NAME.py [WORDS...]
"""
import os
import re
import runpy
import stat
import sys

LIMIT = 2000
REFUSED = 64


def refuse(reason: str) -> None:
    print("run_validator: refused: " + reason, file=sys.stderr)
    raise SystemExit(REFUSED)


def target_of(name: str) -> str:
    here = os.path.dirname(os.path.abspath(__file__))
    if re.fullmatch(r"scripts/[a-z_][a-z0-9_]*\.py", name) is None:
        refuse("the first word is not scripts/NAME.py")
    target = os.path.join(here, os.path.basename(name))
    try:
        if not stat.S_ISREG(os.lstat(target).st_mode):
            refuse("not a regular file")
        if not os.path.samefile(name, target):
            refuse("not started from the folder above scripts/")
        if os.path.samefile(target, __file__):
            refuse("the starter does not start itself")
    except OSError:
        refuse("no such file")
    return target


def main(argv: list[str]) -> None:
    if sys.flags.safe_path:
        refuse("started without the script's folder on the search path")
    target = target_of(argv[1] if len(argv) > 1 else "")
    sys.setrecursionlimit(max(sys.getrecursionlimit(), LIMIT))
    sys.argv = argv[1:]
    sys.path[0] = os.path.dirname(target)
    runpy.run_path(target, run_name="__main__")


if __name__ == "__main__":
    main(sys.argv)
