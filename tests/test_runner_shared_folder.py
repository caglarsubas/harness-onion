"""MET-PERF-054 (3h): what tests/conftest.py lets pass in the Linux runner's inventory while a test module runs, and what
it still refuses. The runner's own comparison is asked beside it, so each row shows that it hits the critical moment."""
import importlib.util
import os
import shutil
import stat
import tempfile
from pathlib import Path
from types import ModuleType, SimpleNamespace

import pytest

SOURCE = Path(__file__).resolve().parents[1] / "ci" / "linux-runner" / "common.py"


def fresh(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


common = fresh("_met_perf_054_linux_runner_common", SOURCE)
# A copy of its own: two tests ask its functions, and none reads the running session.
conftest = fresh("_met_perf_054_conftest", Path(__file__).with_name("conftest.py"))
PRODUCTION = common.identity
CHANGED = "^system inventory changed during resolution$"


def grown(own):
    root = own.resolve(strict=True) / "usr" / "bin"
    root.mkdir(parents=True)
    (root / "tool").write_bytes(b"pinned")
    (root / "alias").symlink_to("tool")
    return root


@pytest.fixture
def tree(monkeypatch, tmp_path):
    # The production predicate wants root's ownership; this stands in for it, as in the runner's own inventory tests.
    monkeypatch.setattr(common, "trusted_entry", lambda m: m.st_uid in (0, os.getuid()))
    return grown(tmp_path)


def inventory_with(change, root, monkeypatch):
    """The inventory of root, with change() made once between the two looks at the folders above it."""
    real, seen = os.readlink, []

    def readlink(path, *args, **kwargs):
        # The walk reads the link first; the second read is the resolution, after the first look at the folders above.
        seen.append(str(path))
        if len(seen) == 2:
            change()
        return real(path, *args, **kwargs)
    with monkeypatch.context() as patch:
        patch.setattr(common.os, "readlink", readlink)
        found = common.system_inventories([str(root)])
    assert seen[:2] == [str(root / "alias")] * 2
    return found


@pytest.mark.parametrize("place, kind", (("base", "file"), ("base", "folder"), ("workers", "folder")))
def test_a_neighbour_that_comes_above_the_tree_is_let_pass(tree, tmp_path, monkeypatch, place, kind):
    # "workers": where every pytest process of the whole run makes its numbered folder.
    base = tmp_path.resolve(strict=True).parent
    let_pass({"base": base, "workers": base.parent}[place], kind, tree, monkeypatch)


def test_a_tree_straight_in_the_shared_folder_has_neighbours_too(tree, monkeypatch):
    # As a test file outside this folder builds its tree: by tempfile, beside every other program's folders.
    own = Path(tempfile.mkdtemp(prefix="met-perf-054-"))
    try:
        let_pass(own.resolve(strict=True).parent, "folder", grown(own), monkeypatch)
    finally:
        shutil.rmtree(own)


def let_pass(folder, kind, tree, monkeypatch):
    made = []

    def come():
        made.append(tempfile.mkdtemp(prefix="met-perf-054-", dir=folder) if kind == "folder" else
                    tempfile.mkstemp(prefix="met-perf-054-", dir=folder)[1])

    try:
        assert len(inventory_with(come, tree, monkeypatch)[str(tree)]) == 3
        monkeypatch.setattr(common, "identity", PRODUCTION)
        with pytest.raises(common.Refused, match=CHANGED):
            inventory_with(come, tree, monkeypatch)
        assert len(made) == 2
    finally:
        for path in made:
            os.rmdir(path) if kind == "folder" else os.unlink(path)


def test_another_mode_above_the_tree_is_refused(tree, tmp_path, monkeypatch):
    # Only the base folder of this process: no other worker looks at it.
    base = tmp_path.resolve(strict=True).parent
    before = stat.S_IMODE(base.lstat().st_mode)
    try:
        with pytest.raises(common.Refused, match=CHANGED):
            inventory_with(lambda: base.chmod(before ^ 0o011), tree, monkeypatch)
    finally:
        base.chmod(before)


def test_another_folder_of_the_same_name_above_the_tree_is_refused(tree, tmp_path, monkeypatch):
    own = tmp_path.resolve(strict=True)
    aside = own.with_name(own.name + "-aside")

    def swap():
        own.rename(aside)
        (own / "usr").mkdir(parents=True)
        (aside / "usr" / "bin").rename(own / "usr" / "bin")
    with pytest.raises(common.Refused, match=CHANGED):
        inventory_with(swap, tree, monkeypatch)


@pytest.mark.parametrize("place", (".", "usr", "usr/bin"))
def test_a_neighbour_in_the_tests_own_tree_is_refused(tree, tmp_path, monkeypatch, place):
    with pytest.raises(common.Refused, match=CHANGED):
        inventory_with((tmp_path / place / "late").touch, tree, monkeypatch)


def test_the_runner_itself_compares_every_field_but_the_access_time():
    names = ("st_dev", "st_ino", "st_uid", "st_gid", "st_mode", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")
    assert PRODUCTION(SimpleNamespace(**{name: name for name in names})) == names


def test_only_a_module_that_holds_the_runner_is_acted_on():
    assert common.identity is not PRODUCTION
    another = ModuleType("another")
    another.common = ModuleType("common")
    another.system_inventories = common.system_inventories
    assert conftest._runners(another, SOURCE) == []
    another.runner = another.twice = common
    assert conftest._runners(another, SOURCE) == [common]


@pytest.mark.parametrize("fails", (False, True))
def test_the_runners_own_comparison_comes_back(tmp_path, fails):
    runner = SimpleNamespace(identity=PRODUCTION)
    try:
        with conftest._shared_folders_may_change([runner], [tmp_path.resolve(strict=True)]):
            assert len(runner.identity(tmp_path.lstat())) == len(runner.identity(Path("/").lstat())) == 5
            assert len(runner.identity(SOURCE.lstat())) == 9
            if fails:
                raise KeyError
    except KeyError:
        assert fails
    assert runner.identity is PRODUCTION
