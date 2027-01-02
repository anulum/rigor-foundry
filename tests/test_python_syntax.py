# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — tests of the search for syntax nodes by kind
"""Compare the one walk over a parsed file with the walk of the standard library."""

from __future__ import annotations

import ast
import sys
import sysconfig
from collections import Counter
from collections.abc import Iterator
from pathlib import Path

import pytest

from rigor_foundry.python_syntax import SyntaxNodes, parse_python

# Marks without a place in the file, of which the parser keeps one object for all uses.
_MARKS = (ast.expr_context, ast.boolop, ast.operator, ast.unaryop, ast.cmpop)
_LIBRARY = Path(sysconfig.get_path("stdlib"))
_SPECIMEN = '''
"""Every place where a node can hold another one."""
from __future__ import annotations
import a.b as c, d
from . import e as f
global_name: int = 1
global_name += -1 if not d else +2
@c.decorated(1, *d, key=2, **d)
class Kind[T](c.Base, metaclass=d):
    def method(self, one, /, two=[3], *rest, four: int, five=5, **more) -> "T":
        global global_name
        nonlocal_free = lambda x, *y: (x, *y)
        del nonlocal_free, more["six"].seven
        return f"{one!r:>{two}} text {self}"
    async def waits(self):
        async with c as g, d: await g
        async for h in self: yield h
        else: yield
        return
def outer(i=(j := 7)):
    k = 0
    def inner():
        nonlocal k
        k = {**i, 8: [9 for l in i if l if not l for m in l], "n": {10, 11}}
        yield from (o async for o in i)
    try: raise ValueError("p") from None
    except (ValueError, TypeError) as q: pass
    except: assert q, "r"
    else: pass
    finally: pass
    try: pass
    except* ValueError: pass
    while i[1:2:3, ...] < 12 <= 13 and k or i is not None:
        if k: break
        elif i: continue
    for s, *t in i: print(s, t, sep="")
    match i:
        case {"u": 14, **v}: ...
        case [1, *_] | c.Point(x=0) | (15 as w): ...
        case "x" if k: ...
        case None: ...
    with (c): ...
    return inner @ k ** ~k // 2, {y: z for y, z in i}, {aa for aa in i}, 1j, b"ab"
type Alias[*Ts, **P] = tuple[*Ts]
'''


def _specimen() -> str:
    """Return the specimen as the running Python can read it."""
    if sys.version_info >= (3, 14):
        return _SPECIMEN + 't"{one!r:>{two}} and {three}"\n'
    if sys.version_info >= (3, 12):
        return _SPECIMEN
    lines = (line for line in _SPECIMEN.splitlines() if not line.startswith("type Alias"))
    return "\n".join(lines).replace("class Kind[T]", "class Kind")


def _counted(nodes: list[ast.AST]) -> Counter[int]:
    """Count the nodes by identity, without the marks."""
    return Counter(id(node) for node in nodes if not isinstance(node, _MARKS))


def _in_order(node: ast.AST) -> Iterator[ast.AST]:
    """Yield a node and then everything inside it, in the order of the fields."""
    yield node
    for child in ast.iter_child_nodes(node):
        yield from _in_order(child)


def _assert_same_as_the_library(tree: ast.Module) -> None:
    """Compare kinds, functions and parents with ``ast.walk`` and ``ast.iter_child_nodes``."""
    syntax = SyntaxNodes(tree)
    walked = list(ast.walk(tree))
    kinds = {type(node) for node in walked}
    assert _counted([node for kind in kinds for node in syntax.nodes(kind)]) == _counted(walked)
    expected: dict[type[ast.AST], list[ast.AST]] = {}
    for node in _in_order(tree):
        expected.setdefault(type(node), []).append(node)
    for kind in kinds:
        if not issubclass(kind, _MARKS):
            assert list(syntax.nodes(kind)) == expected[kind]
    functions = [*syntax.nodes(ast.FunctionDef), *syntax.nodes(ast.AsyncFunctionDef)]
    for function in functions:
        assert isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef))
        inside = [node for kind in kinds for node in syntax.below(function, kind)]
        assert _counted(inside) == _counted(list(ast.walk(function)))
    around = {
        child: node
        for node in walked
        for child in ast.iter_child_nodes(node)
        if not isinstance(child, _MARKS)
    }
    assert syntax.parents == around
    assert syntax.tree is tree


def test_the_specimen_of_the_whole_grammar_loses_no_node() -> None:
    """Every kind of statement, expression and pattern is found at every depth."""
    tree = ast.parse(_specimen())
    met = {type(node) for node in ast.walk(tree)}
    known = {
        kind
        for parent in (ast.stmt, ast.expr, ast.pattern, ast.excepthandler)
        for kind in parent.__subclasses__()
    }
    # The parser makes none of these old or later forms from the specimen.
    left = {kind.__name__ for kind in known - met}
    assert left <= {
        "Num",
        "Str",
        "Bytes",
        "NameConstant",
        "Ellipsis",
        "TemplateStr",
        "Interpolation",
    }
    _assert_same_as_the_library(tree)


@pytest.mark.parametrize(
    "name", ["typing.py", "dataclasses.py", "asyncio/base_events.py", "ast.py"]
)
def test_a_module_of_the_library_loses_no_node(name: str) -> None:
    """Real code of some thousand lines gives the same nodes, functions and parents."""
    _assert_same_as_the_library(ast.parse((_LIBRARY / name).read_text(encoding="utf-8")))


def test_nodes_come_in_the_order_of_the_tree_and_outer_ones_first() -> None:
    """Statements keep their order, decorators follow the body and values all the keys."""
    syntax = SyntaxNodes(ast.parse("f(g(1), 2)\nh(3)\n@d(4)\ndef k(): m({5: 6, 7: 8})\n"))
    assert [ast.unparse(call.func) for call in syntax.nodes(ast.Call)] == ["f", "g", "h", "m", "d"]
    numbers = [constant.value for constant in syntax.nodes(ast.Constant)]
    assert numbers == [1, 2, 3, 5, 7, 6, 8, 4]


def test_a_kind_without_nodes_is_empty_everywhere() -> None:
    """A question for a kind that the file does not hold is no error."""
    syntax = SyntaxNodes(ast.parse("def f():\n    return 1\n"))
    (function,) = syntax.nodes(ast.FunctionDef)
    assert list(syntax.nodes(ast.Assert)) == []
    assert list(syntax.below(function, ast.Assert)) == []
    assert list(syntax.below(function, ast.FunctionDef)) == [function]


def test_neighbours_keep_their_nodes_apart() -> None:
    """Functions beside and inside each other get their own nodes and no others."""
    source = "@d(0)\ndef a():\n    def b(x=1):\n        2\n    3\ndef c():\n    4\n5\n"
    syntax = SyntaxNodes(ast.parse(source))
    values = {
        function.name: [node.value for node in syntax.below(function, ast.Constant)]
        for function in syntax.nodes(ast.FunctionDef)
    }
    assert {name: sorted(map(int, map(str, found))) for name, found in values.items()} == {
        "a": [0, 1, 2, 3],
        "b": [1, 2],
        "c": [4],
    }


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("VALUE = = 1\n", "invalid syntax"),
        ("-" * 100_000 + "1\n", "nested too deeply"),
        ("1" + "+1" * 400_000 + "\n", "nested too deeply"),
        ("VALUE = '\ud800'\n", "a character that the parser refuses"),
    ],
    ids=["syntax", "stack of the parser", "stack of Python", "half a pair"],
)
def test_every_refusal_of_the_parser_is_a_syntax_error(text: str, message: str) -> None:
    """A reader of foreign files has one exception to expect, whatever stops the parser."""
    with pytest.raises(SyntaxError, match=message):
        parse_python(text, "foreign.py")
    assert isinstance(parse_python("VALUE = 1\n").body[0], ast.Assign)


def _parsed_below(calls: int, text: str) -> ast.Module:
    """Parse the text that many calls further down."""
    return _parsed_below(calls - 1, text) if calls else parse_python(text, "foreign.py")


def test_a_reader_that_is_deep_in_calls_gets_the_same_tree() -> None:
    """Python 3.11 counts the calls of the reader too. The parser still warns only once."""
    text = "def chain(made):\n    return made" + ".add(1)" * 1400 + ".add('\\d')\n"
    with pytest.warns((DeprecationWarning, SyntaxWarning), match="invalid escape") as warned:
        tree = _parsed_below(300, text)
    assert len(warned) == 1
    assert len(SyntaxNodes(tree).nodes(ast.Call)) == 1401
