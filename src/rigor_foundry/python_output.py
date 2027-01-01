# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — Python process-output lexical resolution
"""Resolve bounded Python calls that reach builtin ``print``."""

from __future__ import annotations

import ast
from collections.abc import Callable, Iterator, Sequence

_Comprehension = ast.ListComp | ast.SetComp | ast.DictComp | ast.GeneratorExp
_Function = ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda
_Owner = ast.Module | ast.ClassDef | _Function
_Import = Callable[[ast.AST, str], bool]


def bound_target_names(node: ast.expr) -> frozenset[str]:
    """Return names bound by one assignment target."""
    if isinstance(node, ast.Name):
        return frozenset({node.id})
    if isinstance(node, (ast.Tuple, ast.List)):
        return frozenset(name for item in node.elts for name in bound_target_names(item))
    return frozenset()


def _type_alias_name(node: ast.AST) -> str | None:
    """Return a PEP 695 type-alias binding without requiring Python 3.12 AST types."""
    if node.__class__.__name__ != "TypeAlias":
        return None
    name = getattr(node, "name", None)
    return name.id if isinstance(name, ast.Name) else None


def _type_parameter_names(node: ast.AST) -> frozenset[str]:
    """Return PEP 695 type-parameter names when the running parser exposes them."""
    return frozenset(str(parameter.name) for parameter in getattr(node, "type_params", ()))


def _scope_nodes(body: Sequence[ast.AST]) -> tuple[ast.AST, ...]:
    """Return nodes evaluated in one lexical scope, excluding nested scope bodies."""
    pending: list[ast.AST] = list(reversed(body))
    nodes: list[ast.AST] = []
    while pending:
        node = pending.pop()
        nodes.append(node)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            continue
        pending.extend(reversed(list(ast.iter_child_nodes(node))))
    return tuple(nodes)


def _bound_names(node: ast.AST) -> frozenset[str]:
    """Return names bound by one scope-local syntax node."""
    if isinstance(node, ast.Assign):
        return frozenset(name for target in node.targets for name in bound_target_names(target))
    if isinstance(node, (ast.AnnAssign, ast.AugAssign, ast.NamedExpr)):
        return bound_target_names(node.target)
    if isinstance(node, (ast.For, ast.AsyncFor)):
        return bound_target_names(node.target)
    if isinstance(node, (ast.With, ast.AsyncWith)):
        return frozenset(
            name
            for item in node.items
            if item.optional_vars is not None
            for name in bound_target_names(item.optional_vars)
        )
    if isinstance(node, ast.ExceptHandler) and node.name is not None:
        return frozenset({node.name})
    if isinstance(node, (ast.MatchAs, ast.MatchStar)) and node.name is not None:
        return frozenset({node.name})
    if isinstance(node, ast.MatchMapping) and node.rest is not None:
        return frozenset({node.rest})
    type_alias = _type_alias_name(node)
    if type_alias is not None:
        return frozenset({type_alias})
    if isinstance(node, ast.Delete):
        return frozenset(name for target in node.targets for name in bound_target_names(target))
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
        return frozenset({node.name})
    if isinstance(node, (ast.Import, ast.ImportFrom)):
        return frozenset(
            alias.asname or alias.name.split(".", maxsplit=1)[0] for alias in node.names
        )
    return frozenset()


def _is_builtin_print_import(node: ast.AST, name: str) -> bool:
    """Return whether one node explicitly imports builtin ``print`` under a name."""
    return (
        isinstance(node, ast.ImportFrom)
        and node.module == "builtins"
        and any(
            alias.name == "print" and (alias.asname or "print") == name for alias in node.names
        )
    )


def _is_builtin_module_import(node: ast.AST, name: str) -> bool:
    """Return whether one node binds a name through ``import builtins``."""
    return isinstance(node, ast.Import) and any(
        alias.name == "builtins" and (alias.asname or "builtins") == name for alias in node.names
    )


class _Scopes:
    """The names that each lexical scope of one file binds and declares, read once.

    Parameters
    ----------
    tree : ast.Module
        The parsed file.
    """

    def __init__(self, tree: ast.Module) -> None:
        self.tree = tree
        self.parents = {
            child: parent for parent in ast.walk(tree) for child in ast.iter_child_nodes(parent)
        }
        self._binders: dict[_Owner, dict[str, list[ast.AST]]] = {}
        self._declared: dict[_Owner, dict[str, str]] = {}

    def enclosing(self, node: ast.AST) -> Iterator[tuple[ast.AST, ast.AST]]:
        """Yield every node around one, from the inside, with the child that leads to it."""
        below, current = node, self.parents.get(node)
        while current is not None:
            yield below, current
            below, current = current, self.parents.get(current)

    def _read(self, owner: _Owner) -> None:
        """Read one scope: who binds each name, in source order, and what is declared."""
        binders: dict[str, list[ast.AST]] = {}
        declared: dict[str, str] = {}
        body = (owner.body,) if isinstance(owner, ast.Lambda) else owner.body
        for node in _scope_nodes(body):
            for name in _bound_names(node):
                binders.setdefault(name, []).append(node)
            if isinstance(node, (ast.Global, ast.Nonlocal)):
                for name in node.names:
                    declared.setdefault(name, type(node).__name__.lower())
        self._binders[owner] = binders
        self._declared[owner] = declared

    def binders(self, owner: _Owner, name: str) -> Sequence[ast.AST]:
        """Return the nodes of a scope that bind one name, in the order of the scope."""
        if owner not in self._binders:
            self._read(owner)
        return self._binders[owner].get(name, ())

    def declaration(self, function: _Function, name: str) -> str | None:
        """Return the first ``global`` or ``nonlocal`` declaration of a name in a function."""
        if function not in self._declared:
            self._read(function)
        return self._declared[function].get(name)

    def hands_to_module(self, scope: ast.AST, name: str) -> bool:
        """Return whether a function declares a name ``global``, so that no scope between counts."""
        return (
            isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda))
            and self.declaration(scope, name) == "global"
        )


def _has_parameter(function: _Function, name: str) -> bool:
    """Return whether a parameter or a type parameter of the function has the name."""
    given = function.args
    arguments = (*given.posonlyargs, *given.args, *given.kwonlyargs, given.vararg, given.kwarg)
    return name in _type_parameter_names(function) or any(
        argument is not None and argument.arg == name for argument in arguments
    )


def _contains(node: ast.AST, owner: ast.AST, parents: dict[ast.AST, ast.AST]) -> bool:
    """Return whether ``node`` is nested under ``owner`` in the parsed tree."""
    current: ast.AST | None = node
    while current is not None:
        if current is owner:
            return True
        current = parents.get(current)
    return False


def _comprehension_bindings(
    scope: _Comprehension, node: ast.AST, parents: dict[ast.AST, ast.AST]
) -> frozenset[str] | None:
    """Return active targets, or ``None`` in the outer iterable expression."""
    generators = scope.generators
    if _contains(node, generators[0].iter, parents):
        return None
    active = len(generators)
    for index, generator in enumerate(generators):
        if index > 0 and _contains(node, generator.iter, parents):
            active = index
            break
        if any(_contains(node, condition, parents) for condition in generator.ifs):
            active = index + 1
            break
    return frozenset(
        name for generator in generators[:active] for name in bound_target_names(generator.target)
    )


def _class_binding(
    scopes: _Scopes, scope: ast.ClassDef, node: ast.AST, name: str, imports: _Import
) -> bool | None:
    """Return class-suite binding state established before one call."""
    state: bool | None = False if name in _type_parameter_names(scope) else None
    position = (getattr(node, "lineno", 0), getattr(node, "col_offset", 0))
    for candidate in scopes.binders(scope, name):
        candidate_position = (
            getattr(candidate, "lineno", 0),
            getattr(candidate, "col_offset", 0),
        )
        if candidate_position < position:
            state = None if isinstance(candidate, ast.Delete) else imports(candidate, name)
    return state


def _function_binding(
    scopes: _Scopes, scope: _Function, name: str, imports: _Import
) -> bool | None:
    """Return whether the import alone binds a name in a function, or ``None`` without a binding."""
    declared = scopes.declaration(scope, name)
    if declared == "global":
        return None
    binders = scopes.binders(scope, name)
    if declared is not None:
        # The name lives in an outer function, and an import here gives it the meaning there.
        return True if any(imports(node, name) for node in binders) else None
    if _has_parameter(scope, name):
        return False
    return all(imports(node, name) for node in binders) if binders else None


def _executes(function: _Function, below: ast.AST) -> bool:
    """Return whether a child of a function belongs to its body.

    Only a body holds statements. Defaults, decorators and annotations run in the scope outside.
    """
    return (
        below is function.body if isinstance(function, ast.Lambda) else isinstance(below, ast.stmt)
    )


def _scope_binding(
    scopes: _Scopes, scope: ast.AST, below: ast.AST, node: ast.AST, name: str, imports: _Import
) -> tuple[bool, bool | None]:
    """Return whether a call runs in a scope, and whether the import alone binds its name there."""
    if isinstance(scope, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
        bindings = _comprehension_bindings(scope, node, scopes.parents)
        return bindings is not None, False if bindings and name in bindings else None
    if isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
        if _executes(scope, below):
            return True, _function_binding(scopes, scope, name, imports)
    elif isinstance(scope, ast.ClassDef):
        return True, _class_binding(scopes, scope, node, name, imports)
    return False, None


def _resolves(
    scopes: _Scopes, name: str, node: ast.AST, imports: _Import, *, builtin: bool
) -> bool:
    """Return whether a called name means what ``imports`` recognises.

    ``builtin`` says whether the name has that meaning where no scope binds it. A class suite
    is seen only by the code directly in it, not by the functions and comprehensions inside.
    """
    class_visible = True
    for below, scope in scopes.enclosing(node):
        if isinstance(scope, ast.ClassDef) and not class_visible:
            continue
        entered, binding = _scope_binding(scopes, scope, below, node, name, imports)
        if binding is not None:
            return binding
        class_visible = class_visible and not entered
        if entered and scopes.hands_to_module(scope, name):
            break
    binders = scopes.binders(scopes.tree, name)
    return (builtin or bool(binders)) and all(imports(item, name) for item in binders)


def _imported_names(tree: ast.Module) -> tuple[frozenset[str], frozenset[str]]:
    """Return the names that any import of the file gives to ``print`` and to ``builtins``."""
    functions: set[str] = set()
    modules: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module == "builtins":
            functions.update(
                alias.asname or "print" for alias in node.names if alias.name == "print"
            )
        elif isinstance(node, ast.Import):
            modules.update(
                alias.asname or "builtins" for alias in node.names if alias.name == "builtins"
            )
    return frozenset(functions), frozenset(modules)


def print_lines(tree: ast.Module) -> tuple[int, ...]:
    """Return the lines of the calls that reach builtin ``print``.

    A name reaches the function only as ``print`` or under a name that an import somewhere in
    the file gives it. The scopes are read for such calls alone, and each scope once, so the
    work grows with the size of the file and not with its calls times its scopes.

    Parameters
    ----------
    tree : ast.Module
        The parsed file.

    Returns
    -------
    tuple[int, ...]
        The lines in ascending order, each once. A call whose name a scope binds to
        something else is left out.
    """
    functions, modules = _imported_names(tree)
    functions |= {"print"}
    scopes: _Scopes | None = None
    lines: set[int] = set()
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        called = node.func
        if isinstance(called, ast.Name) and called.id in functions:
            name, imports, builtin = called.id, _is_builtin_print_import, called.id == "print"
        elif (
            isinstance(called, ast.Attribute)
            and called.attr == "print"
            and isinstance(called.value, ast.Name)
            and called.value.id in modules
        ):
            name, imports, builtin = called.value.id, _is_builtin_module_import, False
        else:
            continue
        scopes = scopes or _Scopes(tree)
        if _resolves(scopes, name, node, imports, builtin=builtin):
            lines.add(node.lineno)
    return tuple(sorted(lines))
