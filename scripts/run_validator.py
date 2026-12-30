"""Start one script of this folder as `python scripts/NAME.py` does, under a recursion limit of at least 2000.

Every packet head imports its successor. chain_order.py imports them before the script, the newest first, so the import
depth no longer grows by six frames with each slot. That phase runs under a limit of 500: an order that is turned round
fails at once; one that is taken out passes here, and only tests/test_run_validator.py finds it.
A starter in whose folder nothing is called chain_order.py starts the script without that phase, as before slot 321. If
anything of that name is there, a link, a folder or a broken file too, it is loaded by its path or the start fails.
validate_readiness.py and tests/conftest.py raise the limit for themselves; a script that is started alone does not.
usage: python scripts/run_validator.py scripts/NAME.py [WORDS...]
"""
import importlib.util
import os
import re
import runpy
import stat
import sys

LIMIT = 2000
IMPORT_LIMIT = 500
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


def load_chain(target: str) -> None:
    limit = sys.getrecursionlimit()
    order = os.path.join(os.path.dirname(target), "chain_order.py")
    if not os.path.lexists(order):
        sys.setrecursionlimit(max(limit, LIMIT))
        return
    if not os.path.isfile(order):
        refuse("chain_order.py beside the starter is not a file")
    # By its path: an import by name could take a folder chain_order/ or a file elsewhere on the search path.
    spec = importlib.util.spec_from_file_location("chain_order", order)
    chain_order = sys.modules["chain_order"] = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(chain_order)
    sys.setrecursionlimit(IMPORT_LIMIT)
    try:
        chain_order.load(target)
    except chain_order.Unreadable as error:
        refuse(str(error))
    finally:
        sys.setrecursionlimit(max(limit, LIMIT))


def main(argv: list[str]) -> None:
    if sys.flags.safe_path:
        refuse("started without the script's folder on the search path")
    target = target_of(argv[1] if len(argv) > 1 else "")
    sys.argv = argv[1:]
    sys.path[0] = os.path.dirname(target)
    load_chain(target)
    runpy.run_path(target, run_name="__main__")


if __name__ == "__main__":
    main(sys.argv)
