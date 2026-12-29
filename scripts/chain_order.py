"""Import a script's chain from the newest module to the oldest, so that no import waits inside another one.

Every packet head imports its successor. Started from an old head, Python stacks the whole chain, six frames a slot. This
module reads the script and each module that it names with Python's own parser, runs none of them, and then imports the
modules in the order in which they would have finished anyway. Each then finds its successor loaded.

Three forms are read: an import at a module's top level; a `try` whose other branches name no further module and whose
import statements directly in the body all name one; an `if __package__` with an `else` that names the same modules. Any
other import statement that names a module of this folder is refused, not guessed. An import inside a function stays
where it is, and a call such as importlib.import_module is not seen. A name that the folder does not have, and a file
that the parser cannot read under the limit in force, are left to Python and its own words. A module has one form for
the whole run: bare, as in `python scripts/NAME.py`, or `scripts.NAME`.
"""
import ast
import importlib
import os
import stat
import warnings

FUNCTIONS = (ast.FunctionDef, ast.AsyncFunctionDef)
IMPORTS = (ast.Import, ast.ImportFrom)


class Unreadable(Exception):
    """The chain cannot be read whole."""


class _Reader:
    """The modules of the folder that one module's top level imports, in the order of its lines."""

    def __init__(self, folder: str, name: str) -> None:
        self.folder, self.name = folder, name

    def refuse(self, node: ast.AST, why: str) -> None:
        raise Unreadable("the chain's module %s, line %d: %s" % (self.name, node.lineno, why))

    def named(self, node: ast.stmt) -> dict[str, None]:
        """What one import statement names, without the names that the folder does not have."""
        if isinstance(node, ast.Import):
            full = [alias.name for alias in node.names]
        elif node.level:
            self.refuse(node, "a relative import")
        elif node.module == "scripts":
            full = ["scripts." + alias.name for alias in node.names]
        else:
            full = [node.module]
        modules = [name.removeprefix("scripts.").split(".")[0] for name in full]
        return dict.fromkeys(module for module in modules if os.path.lexists(os.path.join(self.folder, module + ".py")))

    def blocks(self, node: ast.AST) -> list[ast.AST]:
        """The statements directly inside a statement that are run with it."""
        if isinstance(node, FUNCTIONS):
            return []
        return [inner for field in ("body", "handlers", "orelse", "finalbody", "cases") for inner in getattr(node, field, ())]

    def holds(self, nodes: list[ast.AST]) -> bool:
        """Whether an import of a module of the folder stands anywhere inside."""
        waiting = list(nodes)
        while waiting:
            node = waiting.pop()
            if isinstance(node, IMPORTS) and self.named(node):
                return True
            waiting.extend(self.blocks(node))
        return False

    def read(self, nodes: list[ast.stmt]) -> dict[str, None]:
        found: dict[str, None] = {}
        for node in nodes:
            if isinstance(node, IMPORTS):
                found |= self.named(node)
            elif isinstance(node, ast.Try) and self.holds([node]):
                found |= self.read_try(node)
            elif isinstance(node, ast.If) and isinstance(node.test, ast.Name) and node.test.id == "__package__":
                first, second = self.read(node.body), self.read(node.orelse)
                if first.keys() != second.keys():
                    self.refuse(node, "the two branches of `if __package__` name different modules")
                found |= second
            elif self.holds(self.blocks(node)):
                self.refuse(node, "an import inside a statement that is not read")
        return found

    def read_try(self, node: ast.Try) -> dict[str, None]:
        found = self.read(node.body)
        if any(isinstance(inner, IMPORTS) and not self.named(inner) for inner in node.body):
            self.refuse(node, "a `try` that also imports a name that is not in the folder")
        if self.holds(node.orelse + node.finalbody):
            self.refuse(node, "an import in the `else` or `finally` of a `try`")
        for handler in node.handlers:
            if not self.read(handler.body).keys() <= found.keys():
                self.refuse(handler, "an `except` that names another module than its `try`")
        return found


def successors(folder: str, name: str) -> list[str]:
    path = os.path.join(folder, name + ".py")
    if not stat.S_ISREG(os.lstat(path).st_mode):
        raise Unreadable("the chain's module %s is not a regular file" % name)
    with open(path, "rb") as source:
        raw = source.read()
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            tree = ast.parse(raw)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return []
    return list(_Reader(folder, name).read(tree.body))


def order(target: str) -> list[str]:
    """The modules that the script needs from its own folder, the newest first; the script itself is not among them."""
    folder, first = os.path.dirname(target), os.path.basename(target)[:-len(".py")]
    done, waiting = {}, {first: iter(successors(folder, first))}
    while waiting:
        name = next(reversed(waiting))
        for successor in waiting[name]:
            if successor in waiting:
                raise Unreadable("the chain's module %s is in a circle" % successor)
            if successor not in done:
                waiting[successor] = iter(successors(folder, successor))
                break
        else:
            del waiting[name]
            done[name] = None
    del done[first]
    return list(done)


def load(target: str, prefix: str = "") -> None:
    """Import the script's chain, the newest first; the prefix is "" or "scripts."."""
    for name in order(target):
        importlib.import_module(prefix + name)
