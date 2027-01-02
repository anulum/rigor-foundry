# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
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

A call can also change another module's objects or the process's global state, for
example ``HANDLERS.append(fn)``, a registering decorator, ``locale.setlocale`` or
``warnings.filterwarnings``. So every call a module makes while it is imported,
rooted in any name it imported, from the package or not, must be on a reviewed list
of calls that change no shared state: an allow-list, because a deny-list misses what
it does not name. No class may have a creation hook (``__init_subclass__``,
``__set_name__`` or a ``metaclass``) that could register it.
"""

from __future__ import annotations

import ast
import copy
from collections.abc import Iterator
from importlib import resources
from importlib.resources.abc import Traversable
from typing import TypeGuard

import pytest

PACKAGE = "rigor_foundry"
NAMESPACES = frozenset({"globals", "locals", "vars"})
SETTERS = frozenset({"setattr", "delattr", "object.__setattr__", "object.__delattr__"})
# Every call a package module makes while it is imported, rooted in a name it
# imported, with why it changes no shared state. Arguments are left out of the key.
REVIEWED_IMPORT_TIME_CALLS = {
    # Callees from the package itself.
    "DigestReading": "constructs a frozen dataclass",
    "DiscoveryLimits": "constructs a frozen dataclass that validates its fields",
    "PYTHON_TOOLS.items": "reads a constant table of this package",
    "PolicyReadBudget1.build": "classmethod that constructs a frozen, validated budget",
    "RuleGuidance": "constructs a frozen dataclass that validates its fields",
    "RuleGuidanceCase": "constructs a frozen dataclass",
    "YamlLimits": "constructs a frozen dataclass",
    "profile_by_name": "looks a built-in profile up in a constant table",
    "remote_row": "returns a new closure over its argument",
    "suffixes_with": "returns a new frozenset from a constant table",
    "words_in_order": "returns the text of a pattern built from its arguments",
    # Callees from the standard library.
    "Lock": "creates the module's own lock",
    "MappingProxyType": "wraps a new mapping in a read-only view",
    "OrderedDict": "creates the module's own mapping",
    "Path": "constructs a path value",
    "Path().resolve": "reads the package's own location; changes nothing",
    "TypeVar": "declares a type variable",
    "WeakKeyDictionary": "creates the module's own mapping",
    "asdict": "copies a frozen dataclass into a new dictionary",
    "cache": "wraps one function with its own cache",
    "lru_cache": "wraps one function with its own bounded cache",
    "cached_property": "wraps one method; each value stays in the dictionary of its object",
    "contextmanager": "wraps one generator function",
    "ctypes.POINTER": "creates a pointer type, which only ctypes' own type cache keeps",
    "ctypes.c_void_p": "constructs a null pointer value",
    "dataclass": "turns one class into a dataclass",
    "dataclasses.dataclass": "turns one class into a dataclass",
    "datetime": "constructs a date and time value",
    "field": "declares one dataclass field",
    "final": "marks one class or method final",
    "json.JSONEncoder": "constructs an encoder that keeps its options",
    "overload": "records a signature that only typing.get_overloads reads",
    "re.compile": "compiles a pattern, which only re's own cache keeps",
    "re.escape": "returns an escaped string",
    "sha256": "creates a hash object",
    "sha256().digest": "returns a digest value",
    "struct.Struct": "compiles a binary layout",
    "timedelta": "constructs a duration value",
    "uuid5": "derives a name-based identifier",
}
CREATION_HOOKS = frozenset({"__init_subclass__", "__set_name__"})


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


class _Bare(ast.NodeTransformer):
    """Drop the arguments of every call in an expression, keeping what is called."""

    def visit_Call(self, node: ast.Call) -> ast.Call:
        """Return the call with its callee kept and its arguments left out."""
        self.generic_visit(node)
        return ast.Call(func=node.func, args=[], keywords=[])


def _main_guard(node: ast.AST) -> TypeGuard[ast.If]:
    """Return whether ``node`` is an ``if __name__ == "__main__":`` block."""
    return isinstance(node, ast.If) and ast.unparse(node.test) in (
        "__name__ == '__main__'",
        '__name__ == "__main__"',
    )


def _import_time(tree: ast.AST) -> Iterator[ast.AST]:
    """Yield every node evaluated when the module is imported.

    Function and lambda bodies run later, and the body of an
    ``if __name__ == "__main__":`` block runs only for a program, so they are
    skipped; decorators, default values, annotations and class bodies run at import.
    """
    pending: list[ast.AST] = [tree]
    while pending:
        node = pending.pop()
        yield node
        children = list(ast.iter_child_nodes(node))
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            children = [child for child in children if child not in node.body]
        elif isinstance(node, ast.Lambda):
            children = [node.args]
        elif _main_guard(node):
            children = [child for child in children if child not in node.body]
        pending.extend(children)


def _import_time_calls(source: bytes) -> list[str]:
    """Return each call made at import that is rooted in a name the module imported.

    A decorator applied by name is a call too. A callee is written without the
    arguments of the calls inside it, so ``sha256(data).digest`` is
    ``sha256().digest``.

    Parameters
    ----------
    source : bytes
        The module's source.

    Returns
    -------
    list[str]
        The callee of each such call, without arguments.
    """
    tree = ast.parse(source)
    imported = _imported_names(tree)
    calls: list[str] = []
    for node in _import_time(tree):
        callees = [node.func] if isinstance(node, ast.Call) else []
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef):
            callees += [item for item in node.decorator_list if not isinstance(item, ast.Call)]
        for callee in callees:
            root = _root(callee)
            if isinstance(root, ast.Name) and root.id in imported:
                calls.append(ast.unparse(_Bare().visit(copy.deepcopy(callee))))
    return calls


def _creation_hooks(source: bytes) -> list[str]:
    """Return each class creation hook a module defines or passes."""
    hooks: list[str] = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.ClassDef):
            hooks += [
                f"{node.name}: metaclass" for item in node.keywords if item.arg == "metaclass"
            ]
            hooks += [
                f"{node.name}.{item.name}"
                for item in node.body
                if isinstance(item, ast.FunctionDef) and item.name in CREATION_HOOKS
            ]
    return hooks


def test_import_time_calls_are_exactly_the_reviewed_ones() -> None:
    """Find only reviewed calls at import, and every reviewed one in use."""
    modules = _modules(resources.files(PACKAGE), "")
    found = {call for source in modules.values() for call in _import_time_calls(source)}
    assert found == set(REVIEWED_IMPORT_TIME_CALLS)
    hooked = {
        path: hooks for path, source in modules.items() if (hooks := _creation_hooks(source))
    }
    assert hooked == {}


@pytest.mark.parametrize(
    ("source", "calls"),
    [
        (b"from .x import HANDLERS\nHANDLERS.append(print)\n", ["HANDLERS.append"]),
        (b"from .x import REGISTRY\nif True:\n    REGISTRY.update({})\n", ["REGISTRY.update"]),
        (b"from .x import register\n@register\ndef f():\n    pass\n", ["register"]),
        (b"from .x import register\n@register('a')\nclass C:\n    pass\n", ["register"]),
        (b"from .x import make\ndef f(a=make()):\n    pass\n", ["make"]),
        (b"from .x import make\nasync def f(*, a=make()):\n    pass\n", ["make"]),
        (b"from .x import make\nclass C:\n    A = make()\n", ["make"]),
        (b"from .x import make\nf = lambda a=make(): a\n", ["make"]),
        (b"from . import x\nx.register(1)\n", ["x.register"]),
        (b"import rigor_foundry.x\nrigor_foundry.x.register(1)\n", ["rigor_foundry.x.register"]),
        (b"from rigor_foundry.x import make as build\nbuild()\n", ["build"]),
        (b"import locale\nlocale.setlocale(locale.LC_ALL, '')\n", ["locale.setlocale"]),
        (b"import warnings\nwarnings.filterwarnings('ignore')\n", ["warnings.filterwarnings"]),
        (b"import sys\nsys.path.insert(0, 'x')\n", ["sys.path.insert"]),
        (b"import os\nos.environ.update(A='1')\n", ["os.environ.update"]),
        (
            b"from hashlib import sha256\nX = sha256(b'a').digest()\n",
            ["sha256", "sha256().digest"],
        ),
        (
            b"import sys\nif __name__ == '__main__':\n    pass\nelse:\n    sys.exit(1)\n",
            ["sys.exit"],
        ),
    ],
)
def test_each_import_time_call_is_found(source: bytes, calls: list[str]) -> None:
    """Report each call rooted in an imported name that runs when the module is imported."""
    assert sorted(_import_time_calls(source)) == calls


def test_calls_that_run_later_or_call_no_import_are_not_import_time_calls() -> None:
    """Skip calls in function, lambda and main-guard bodies, and calls of local names."""
    source = (
        b"import sys\n"
        b"from .x import HANDLERS, make\n"
        b"def local():\n"
        b"    return 1\n"
        b"VALUE = local() + len(frozenset())\n"
        b'if __name__ == "__main__":\n'
        b"    sys.exit(make())\n"
        b"def f():\n"
        b"    HANDLERS.append(1)\n"
        b"async def g():\n"
        b"    make()\n"
        b"class C:\n"
        b"    def m(self):\n"
        b"        make()\n"
        b"h = lambda: make()\n"
    )
    assert _import_time_calls(source) == []


@pytest.mark.parametrize(
    ("source", "hook"),
    [
        (b"class C(metaclass=type):\n    pass\n", "C: metaclass"),
        (b"class C:\n    def __init_subclass__(cls):\n        pass\n", "C.__init_subclass__"),
        (b"class C:\n    def __set_name__(self, owner, name):\n        pass\n", "C.__set_name__"),
    ],
)
def test_each_class_creation_hook_is_found(source: bytes, hook: str) -> None:
    """Report a metaclass and each creation hook a class defines."""
    assert _creation_hooks(source) == [hook]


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
