# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — no package module writes another module's names
"""Hold every module of the package to writing only its own names and its own objects.

A generator's identity is the digest of the modules it imports. Importing the
package also runs its ``__init__`` and every module that one imports, so a module
outside the closure could still change the generator's behaviour by writing into
another module. That is an attribute or item assigned or deleted through a name
the module imported, ``setattr``, ``delattr`` or ``object.__setattr__`` on such a
name, or a write through ``globals()``, ``locals()`` or ``vars()``. These tests
refuse each of those forms in every module of the package.
"""

from __future__ import annotations

import ast
from importlib import resources
from importlib.resources.abc import Traversable

import pytest

PACKAGE = "rigor_foundry"
NAMESPACES = frozenset({"globals", "locals", "vars"})
SETTERS = frozenset({"setattr", "delattr", "object.__setattr__", "object.__delattr__"})


def _modules(folder: Traversable, prefix: str) -> dict[str, bytes]:
    """Return every Python module under ``folder``, by its path in the package."""
    found: dict[str, bytes] = {}
    for item in folder.iterdir():
        if item.is_dir():
            found.update(_modules(item, f"{prefix}{item.name}/"))
        elif item.name.endswith(".py"):
            found[prefix + item.name] = item.read_bytes()
    return found


def _imported_names(tree: ast.Module) -> set[str]:
    """Return every name an import anywhere in the module binds."""
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update((alias.asname or alias.name).split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            names.update(alias.asname or alias.name for alias in node.names)
    return names


def _root(target: ast.expr) -> ast.expr:
    """Return the expression an attribute, item or call chain starts from."""
    while isinstance(target, ast.Attribute | ast.Subscript | ast.Call):
        target = target.func if isinstance(target, ast.Call) else target.value
    return target


def _targets(node: ast.AST) -> list[ast.expr]:
    """Return what an assignment, augmented assignment, deletion or setter call writes into."""
    if isinstance(node, ast.Assign | ast.Delete):
        written = list(node.targets)
    elif isinstance(node, ast.AugAssign | ast.AnnAssign):
        written = [node.target]
    elif isinstance(node, ast.Call) and node.args and ast.unparse(node.func) in SETTERS:
        return [node.args[0]]
    else:
        return []
    return [target for target in written if isinstance(target, ast.Attribute | ast.Subscript)]


def _foreign_writes(source: bytes) -> list[str]:
    """Return each write a module makes into a name it imported or into a namespace.

    A write is foreign when the attribute, item or setter call it makes starts,
    through attributes, items and calls, from a name the module imported or from
    ``globals``, ``locals`` or ``vars``. Any call of ``globals``, or of ``vars``
    without an argument, is foreign too, since what it returns can be written.

    Parameters
    ----------
    source : bytes
        The module's source.

    Returns
    -------
    list[str]
        The offending writes, by line and text.
    """
    tree = ast.parse(source)
    foreign = _imported_names(tree) | NAMESPACES
    found: list[str] = []
    for node in ast.walk(tree):
        for target in _targets(node):
            root = _root(target)
            if isinstance(root, ast.Name) and root.id in foreign:
                found.append(f"{target.lineno}: {ast.unparse(target)}")
        if isinstance(node, ast.Call) and (
            ast.unparse(node.func) == "globals"
            or (ast.unparse(node.func) == "vars" and not node.args)
        ):
            found.append(f"{node.lineno}: {ast.unparse(node)}")
    return found


def test_no_package_module_writes_another_modules_names() -> None:
    """Find no write into an imported name or a namespace in any module of the package."""
    modules = _modules(resources.files(PACKAGE), "")
    assert "__init__.py" in modules and "standards_addendum_record.py" in modules
    assert any("/" in path for path in modules)
    offending = {
        path: writes
        for path, source in sorted(modules.items())
        if (writes := _foreign_writes(source))
    }
    assert offending == {}


@pytest.mark.parametrize(
    ("source", "write"),
    [
        (b"import json\njson.dumps = None\n", "2: json.dumps"),
        (b"import os\nos.environ['X'] = '1'\n", "2: os.environ['X']"),
        (b"import os.path\nos.path.sep += '/'\n", "2: os.path.sep"),
        (b"from . import models\ndel models.Thing\n", "2: models.Thing"),
        (b"from .models import Thing\nThing.limit: int = 3\n", "2: Thing.limit"),
        (b"import sys\nsys.modules['x'] = sys\n", "2: sys.modules['x']"),
        (
            b"import importlib\nimportlib.import_module('x').y = 1\n",
            "2: importlib.import_module('x').y",
        ),
        (b"globals()['x'] = 1\n", "1: globals()['x']"),
        (b"x = globals()\n", "1: globals()"),
        (b"vars()['x'] = 1\n", "1: vars()['x']"),
        (b"vars(object)['x'] = 1\n", "1: vars(object)['x']"),
        (b"locals()['x'] = 1\n", "1: locals()['x']"),
        (b"import json\nsetattr(json, 'x', 1)\n", "2: json"),
        (b"import json\ndelattr(json, 'x')\n", "2: json"),
        (b"import json\nobject.__setattr__(json, 'x', 1)\n", "2: json"),
        (b"import sys\nsetattr(sys.modules['x'], 'y', 1)\n", "2: sys.modules['x']"),
        (b"def f():\n    import json\n    json.x = 1\n", "3: json.x"),
    ],
)
def test_each_write_into_another_module_is_found(source: bytes, write: str) -> None:
    """Report each form of writing into an imported name or a namespace."""
    assert write in _foreign_writes(source)


def test_writes_into_a_modules_own_objects_are_admitted() -> None:
    """Admit writes into the module's own names, its locals, its arguments and ``self``."""
    source = (
        b"import json\n"
        b"TABLE = {}\n"
        b"TABLE['x'] = 1\n"
        b"class Record:\n"
        b"    def __post_init__(self):\n"
        b"        object.__setattr__(self, 'x', json.dumps(1))\n"
        b"        setattr(self, 'y', 2)\n"
        b"        delattr(self, 'y')\n"
        b"        self.z = vars(self)\n"
        b"def f(item, policy):\n"
        b"    item.value = 1\n"
        b"    object.__setattr__(policy, 'hosts', ())\n"
        b"    mappings = {}\n"
        b"    mappings.setdefault('a', {})['b'] = 1\n"
        b"    names = []\n"
        b"    names[0:0] = [1]\n"
        b"    count = 0\n"
        b"    count += 1\n"
        b"    setattr()\n"
        b"    print(len(names), count)\n"
    )
    assert _foreign_writes(source) == []
