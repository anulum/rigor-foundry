# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — Python process-output lexical resolution tests
"""Verify direct OP001 lexical-resolution boundaries."""

from __future__ import annotations

import ast
import cProfile
import textwrap

import pytest

from rigor_foundry.python_output import print_lines
from rigor_foundry.python_syntax import SyntaxNodes


def _lines(source: str) -> tuple[int, ...]:
    """Return flagged lines for one dedented Python source fixture."""
    return print_lines(SyntaxNodes(ast.parse(textwrap.dedent(source))))


def _pep695_supported() -> bool:
    """Return whether the running parser accepts PEP 695 syntax."""
    try:
        ast.parse("type Alias = int")
    except SyntaxError:
        return False
    return True


def test_class_and_comprehension_execution_scopes() -> None:
    """Distinguish class/function builtin resolution and comprehension binding order."""
    source = """
    class Local:
        print = lambda *values: values
        print('class local')
    class Direct:
        print('class builtin')
    class Methods:
        print = lambda *values: values
        def method(self):
            print('method builtin')
    def comprehensions(values):
        local = [print(value) for print in [str] for value in values]
        staged = [value for print in [lambda: values] for value in print()]
        early = [value for value in values if print(value) for print in [str]]
        builtin = [print(value) for value in values]
    """

    assert _lines(source) == (6, 10, 14, 15)


def test_function_closure_lambda_and_pattern_bindings() -> None:
    """Separate explicit builtin aliases from closure, lambda and pattern-local print bindings."""
    source = """
    from builtins import print as output
    output('explicit builtin')
    def outer():
        print = lambda value: value
        def inner():
            print('closure local')
        return lambda: print('lambda closure local')
    def captures(value):
        match value:
            case [print]:
                print('pattern local')
    def global_output():
        global print
        print('global builtin')
    """

    assert _lines(source) == (3, 15)


def test_nested_builtins_aliases_and_class_definition_timing() -> None:
    """Respect alias reassignment and class-suite default/decorator evaluation timing."""
    nested_aliases = """
    def function_output():
        import builtins as runtime
        runtime.print('function builtin')
    class SuiteOutput:
        import builtins
        builtins.print('class builtin')
    def shadowed():
        import builtins as runtime
        runtime = str
        runtime.print('not builtin')
    """
    class_timing = """
    class Local:
        print = str
        def method(self, value=print('default local')):
            pass
        @print('decorator local')
        def decorated(self):
            pass
    class Deleted:
        print = lambda *values: values
        print('class local')
        del print
        print('builtin after delete')
    class BuiltinDefault:
        def method(self, value=print('builtin default')):
            pass
    class BuiltinDecorator:
        @print('builtin decorator')
        def method(self):
            pass
    """

    assert _lines(nested_aliases) == (4, 7)
    assert _lines(class_timing) == (13, 15, 18)


def test_a_starred_target_binds_its_name_like_any_other() -> None:
    """Assignment, loop, context manager and comprehension all accept ``*print`` in a target."""
    source = """
    def assigned(values):
        first, *print = values
        print('local')
    def looped(rows):
        for first, [*print] in rows:
            print('local')
    def managed(manager):
        with manager as (first, *print):
            print('local')
    def collected(rows):
        return [print(first) for first, *print in rows]
    def elsewhere(values):
        first, *values[0] = values
        print('builtin')
    """

    assert _lines(source) == (15,)


def test_pep695_type_bindings_when_supported() -> None:
    """Exclude supported PEP695 aliases and type parameters that shadow print."""
    if not _pep695_supported():
        return
    source = """
    type print = int
    print('module type alias')
    def generic[print]():
        print('function type parameter')
    class Generic[print]:
        print('class type parameter')
    def aliases():
        type print = int
        print('function type alias')
    """

    assert _lines(source) == ()


def test_builtin_module_alias_lexical_scopes() -> None:
    """Resolve builtin-module aliases across local bindings, comprehensions and class definition scopes."""
    source = """
    import builtins as runtime
    runtime.print('module builtin')
    def global_output():
        global runtime
        runtime.print('global builtin')
    def parameter(runtime):
        runtime.print('parameter local')
    def variadic(*runtime):
        runtime.print('variadic local')
    def keywords(**runtime):
        runtime.print('keyword local')
    def comprehensions(values):
        local = [runtime.print(value) for runtime in values for value in values]
        builtin = [runtime.print(value) for value in values]
        first = [value for value in runtime.print(values)]
    class Local:
        import builtins as local_runtime
        local_runtime.print('class builtin')
    class Shadow:
        import builtins as local_runtime
        local_runtime = str
        local_runtime.print('class local')
    class Method:
        import builtins as class_runtime
        def method(self):
            class_runtime.print('not class scoped')
    class Default:
        import builtins as default_runtime
        def method(self, value=default_runtime.print('class default builtin')):
            pass
    class ModuleFallback:
        runtime.print('module alias from class suite')
    """

    assert _lines(source) == (3, 6, 15, 16, 19, 30, 33)
    assert _lines("import builtins as runtime\nruntime = str\nruntime.print('local')\n") == ()
    assert _lines(
        """
        def outer():
            import builtins as runtime
            def inner():
                nonlocal runtime
                runtime.print('nonlocal builtin module')
        """
    ) == (6,)
    if _pep695_supported():
        assert _lines("def generic[runtime]():\n    runtime.print('type parameter')\n") == ()


@pytest.mark.parametrize(
    "binding",
    [
        "(first, [print]) = values",
        "print: object = values",
        "print += values",
        "(print := values)",
        "for print in values: pass",
        "with values as print: pass",
        "with values, values as print: pass",
        "try: pass\nexcept ValueError as print: pass",
        "match values:\n    case [*print]: pass",
        "match values:\n    case {'a': 1, **print}: pass",
        "def print(): pass",
        "class print: pass",
        "import runtime as print",
        "import print.parts",
        "from runtime import output as print",
        "del print",
    ],
)
def test_every_binding_of_a_scope_hides_the_builtin(binding: str) -> None:
    """A module or function that binds the name in any way no longer calls the builtin."""
    call = "print('local')"
    function = "def output(values):\n" + textwrap.indent(f"{binding}\n{call}", "    ")
    assert _lines(f"{binding}\n{call}\n") == ()
    assert _lines(function) == ()
    assert _lines(f"{binding.replace('print', 'other')}\n{call}\n") == (binding.count("\n") + 2,)


def test_assignment_to_an_attribute_or_an_item_binds_no_name() -> None:
    """Only a plain name hides the builtin; ``values.print`` and ``values['print']`` do not."""
    assert _lines("values.print = str\nvalues['print'] = str\nprint('builtin')\n") == (3,)


def test_global_outweighs_an_import_in_the_same_function() -> None:
    """A name declared ``global`` is looked up in the module, whatever the function imports."""
    source = (
        "def output():\n    global show\n    from builtins import print as show\n    show(1)\n"
    )
    assert _lines(source) == ()
    assert _lines("from builtins import print as show\n" + source) == (5,)


def test_import_beside_another_binding_and_in_an_outer_scope() -> None:
    """One other binding outweighs an import, and ``nonlocal`` hands an import outwards."""
    assert _lines("from builtins import print as show\nshow = str\nshow('local')\n") == ()
    assert _lines(
        """
            def output():
                from builtins import print as show
                show('explicit')
            def replaced():
                from builtins import print as show
                show = str
                show('local')
            def parameter(show):
                from builtins import print as show
                show('parameter')
            def outer():
                show = str
                def inner():
                    nonlocal show
                    from builtins import print as show
                    show('handed outwards')
                def reader():
                    nonlocal show
                    show('closure')
            """
    ) == (4, 17)


def _visited_children(source: str) -> int:
    """Count how often the analysis asks for the children of a syntax node."""
    profile = cProfile.Profile()
    assert profile.runcall(print_lines, SyntaxNodes(ast.parse(source)))
    return sum(
        entry.callcount
        for entry in profile.getstats()
        if entry.code is ast.iter_child_nodes.__code__
    )


def test_work_grows_with_the_file_and_not_with_calls_times_scope() -> None:
    """Twice the calls in one large function cost about twice the work, not four times."""
    source = "def output(values):\n" + "    print(values)\n" * 200
    assert _visited_children(source + "    print(values)\n" * 200) < 3 * _visited_children(source)
