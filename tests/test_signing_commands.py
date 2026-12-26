# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — the commands that a signing job may run
"""Read scripts that a signing job may run, and refuse everything else.

One test starts the accepted scripts in the real Bash and compares what ran with what
was read, so the reader's idea of a command is Bash's own.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest
from hang_guard import HANG_GUARD_SECONDS

from rigor_foundry.signing_commands import (
    UnreadableCommandsError,
    lies_below,
    read_signing_commands,
    sets_how_programs_load,
)

BUNDLE = frozenset({"BUNDLE"})

COMPARED = r"""set -euo pipefail
# The names first, then every digest.
built="$(find dist -maxdepth 1 -type f \( -name '*.whl' -o -name '*.tar.gz' \) -printf '%f\n' | sort)"
rebuilt="$(sed -E 's/^[0-9a-f]{64}  //' again/SHA256SUMS | sort)"
if [ "$built" != "$rebuilt" ]; then
  printf 'built: %s\nrebuilt: %s\n' "$built" "$rebuilt" >&2
  exit 1
fi
status=0
while IFS= read -r line; do
  digest="${line%%  *}"
  name="${line#*  }"
  found="$(sha256sum -- "dist/$name" | cut -d' ' -f1)"
  echo "$name $found $digest"
  if ! test "$found" = "$digest"; then status=1; fi
done < again/SHA256SUMS
exit "$status"
"""

READ: dict[str, tuple[str, bool, tuple[str, ...]]] = {
    "a comparison of two builds": (
        COMPARED,
        False,
        (
            *("set", "find", "sort", "sed", "sort", "[", "printf", "exit", "read"),
            *("sha256sum", "cut", "echo", "test", "exit"),
        ),
    ),
    "two lists in one difference": (
        "diff -u \\\n  <(sed 's/x/y/g' again/SHA256SUMS | sort) \\\n"
        "  <(find dist -type f ! -name SHA256SUMS -printf '%f\\n' | sort)",
        False,
        ("sed", "sort", "find", "sort", "diff"),
    ),
    "files after the signature": (
        'mkdir -p out/signed\ncp "$BUNDLE" "out/signed/demo-${GITHUB_REF_NAME}.json"\n'
        "cp -r -- dist out/copy && echo done > out/note.txt",
        True,
        ("mkdir", "cp", "cp", "echo"),
    ),
    "outputs of the runner and of the shell": (
        'echo a > /dev/null; echo b 2>&1; echo c >> "$GITHUB_OUTPUT"\n'
        "printf '%s: %5.1f%%\\n' x 1 > \"$GITHUB_STEP_SUMMARY\"",
        False,
        ("echo", "echo", "echo", "printf"),
    ),
    "loops and blocks": (
        'for name in a \'b c\' "$HOME"; do echo "$name"; done\n'
        "until false; do break; done\n{ true; } || { :; }\nif true; then false || true\n"
        "elif false; then exit 3; else exit 4; fi",
        False,
        (
            *("echo", "false", "break", "true", ":", "true", "false", "true", "false"),
            *("exit", "exit"),
        ),
    ),
    "names in the place of commands": (
        'echo if then eval source; echo \'eval x\' "$(echo "$(echo in)")" # eval y',
        False,
        ("echo", "echo", "echo", "echo"),
    ),
    "characters that need no quotes": (
        'echo a#b x=y %1 \\$HOME \\\n  c\\ d "\\$x \\q $ " | sort -t, -k2,2n -u',
        False,
        ("echo", "sort"),
    ),
    "a list that ends every name with a zero byte": (
        "find dist -type f -print0 | while IFS= read -r -d '' name; do echo \"${name##*/}\"; done",
        False,
        ("find", "read", "echo"),
    ),
    "a list from a search": (
        "while read -r name; do echo \"$name\"; done < <(find dist -name '*.whl')",
        False,
        ("read", "echo", "find"),
    ),
    "values of the shell and an empty name": (
        "echo $? \"$#\"; test ! -f x; sort '' dist/*.whl",
        False,
        ("echo", "test", "sort"),
    ),
    "names of files that no shell expands": (
        'sort \'*\' "*" \\* && test "\\*" = x || test a = b',
        False,
        ("sort", "test", "test"),
    ),
    "a loop over nothing": ("for name in; do echo; done", False, ("echo",)),
    "more substitutions than may be nested": (
        "echo " + "$(true)" * 17,
        False,
        (*("true",) * 17, "echo"),
    ),
    "a folder after two dashes": ("mkdir -p -- out", True, ("mkdir",)),
    "nothing": ("\n  # only a remark\n", False, ()),
}


@pytest.mark.parametrize(("script", "signed", "commands"), READ.values(), ids=READ)
def test_a_known_script_is_read(script: str, signed: bool, commands: tuple[str, ...]) -> None:
    """Every command is found, also inside a substitution, in the order of its end."""
    assert read_signing_commands(script, signed=signed, bundle_paths=BUNDLE) == commands


@pytest.mark.parametrize(("script", "commands"), [(row[0], row[2]) for row in READ.values()])
def test_bash_starts_only_what_was_read(
    tmp_path: Path, script: str, commands: tuple[str, ...]
) -> None:
    """Each program on the search path writes its name before it runs."""
    programs, work = tmp_path / "bin", tmp_path / "work"
    programs.mkdir()
    for folder in ("dist", "again"):
        (work / folder).mkdir(parents=True)
    (work / "dist" / "demo.whl").write_bytes(b"demo\n")
    (work / "again" / "SHA256SUMS").write_text(f"{'0' * 64}  demo.whl\n", encoding="utf-8")
    log = tmp_path / "log"
    log.touch()
    for name in ("sha256sum", "find", "sort", "sed", "cut", "diff", "cp", "mkdir"):
        real = shutil.which(name)
        assert real is not None
        program = programs / name
        program.write_text(f'#!/bin/sh\necho {name} >> "{log}"\nexec {real} "$@"\n')
        program.chmod(0o755)
    environment = {
        "PATH": str(programs),
        "HOME": str(tmp_path),
        "BUNDLE": str(work / "dist" / "demo.whl"),
        "GITHUB_REF_NAME": "v1.0.0",
        "GITHUB_OUTPUT": str(tmp_path / "output"),
        "GITHUB_STEP_SUMMARY": str(tmp_path / "summary"),
    }
    bash = shutil.which("bash")
    assert bash is not None
    done = subprocess.run(
        [bash, "--noprofile", "--norc", "-c", script],
        cwd=work,
        env=environment,
        capture_output=True,
        text=True,
        timeout=HANG_GUARD_SECONDS,
        check=False,
    )
    assert "not found" not in done.stderr and "syntax error" not in done.stderr
    started = log.read_text(encoding="utf-8").split()
    assert set(started) == set(commands) & set(os.listdir(programs))


REFUSED: dict[str, tuple[str, str]] = {
    "an interpreter": ("python -m build", "the command python"),
    "a script of the build": ("dist/check.sh", "the command dist/check.sh"),
    "git": ("git status", "the command git"),
    "eval": ("eval echo", "the command eval"),
    "exec": ("exec sort", "the command exec"),
    "source": ("source dist/a", "the command source"),
    "a dot": (". dist/a", r"the command \."),
    "command": ("command sort", "the command command"),
    "builtin": ("builtin echo", "the command builtin"),
    "trap": ("trap 'x' EXIT", "the command trap"),
    "coproc": ("coproc sort", "the command coproc"),
    "case": ("case x in esac", "the command case"),
    "double brackets": ("[[ -n x ]]", r"the command \[\["),
    "one bracket and more": ("[a x ]", "the command from an expansion"),
    "a change of the folder": ("cd dist", "the command cd"),
    "a wrapper around a command": ("xargs sort", "the command xargs"),
    "a command in a pipe": ("echo x | sh", "the command sh"),
    "a command after a test": ("true && sh", "the command sh"),
    "a command right after a test": ("true &&sh", "the command sh"),
    "a command after an escaped letter": ("\\sh x", "the command sh"),
    "a command after a condition": ("if true; then sh; fi", "the command sh"),
    "a command after an exclamation mark": ("! sh", "the command sh"),
    "a command behind a value": ("LC_ALL=C sh", "the command sh"),
    "a command in a substitution": ('echo "$(sh)"', "the command sh"),
    "a command in a file substitution": ("diff <(sh) x", "the command sh"),
    "a command in a list of a loop": ("for x in $(sh); do true; done", "the command sh"),
    "a quoted word of the shell": ("'if' true", "the command if"),
    "a value for a quoted name": ("'x'=1", "the command x=1"),
    "a value after an empty quote": ('""x=1', "the command x=1"),
    "a value for an expansion": ("$x=1", "the command from an expansion"),
    "a command from a pattern": ("/usr/bin/so?t x", "the command from an expansion"),
    "a command from a variable": ("$tool x", "the command from an expansion"),
    "a command from a substitution": ("$(echo sh)", "the command from an expansion"),
    "a function": ("sort() { true; }", "a parenthesis"),
    "a subshell": ("(true)", "a parenthesis"),
    "a parenthesis too many": ("true)", "a parenthesis"),
    "a substitution without an end": ("echo $(true", "a parenthesis"),
    "an array": ("x=(a b)", "a parenthesis"),
    "arithmetic": ("echo $((1 + 1))", "arithmetic"),
    "old arithmetic": ("echo $[1 + 1]", "an expansion that this reader does not know"),
    "an indirect name": ("echo ${!x}", "an expansion that this reader does not know"),
    "a value for a missing name": ("echo ${x:=y}", "an expansion that this reader does not know"),
    "a transformed value": ("echo ${x@P}", "an expansion that this reader does not know"),
    "a length": ("echo ${#x}", "an expansion that this reader does not know"),
    "escapes in a quote": ("echo $'\\x41'", "an expansion that this reader does not know"),
    "a translated quote": ('echo $"x"', "an expansion that this reader does not know"),
    "backquotes": ("echo `sh`", "a backquote"),
    "backquotes in quotes": ('echo "`sh`"', "a backquote"),
    "a brace expansion": ("sort {-o,x}", "a brace expansion"),
    "a job in the background": ("true & sh", "in the background"),
    "both outputs in a pipe": ("sh |& sort", "in the background"),
    "both outputs in a file": ("true &> /dev/null", "in the background"),
    "a here document": ("sort << X\nX", "a here document"),
    "a here string": ("sort <<< x", "a here document"),
    "a file for reading and writing": ("sort <> x", "a here document"),
    "a file against the protection": ("echo x >| y", "a here document"),
    "a file into a command": ("echo x > >(sort)", "a missing word"),
    "a redirection to another output": ("echo x >&3", "other than the two outputs"),
    "a file without a name": ("echo x >", "a brace expansion or a missing word"),
    "an open quote": ("echo 'x", "a quote that nothing closes"),
    "an open double quote": ('echo "x', "a quote that nothing closes"),
    "a line that goes on in a word": ("echo x\\\ny", "a line that continues inside a word"),
    "a joined substitution": ('echo "$\\\n(sh)"', "a line that continues inside a word"),
    "a joined name": ("sort $\\\nX", "a line that continues inside a word"),
    "a zero byte before a substitution": ('echo "$\0(sh)"', "an unusual character"),
    "a deleting character in a remark": ("true # \x7f", "an unusual character"),
    "a control character": ("echo \x01", "an unusual character"),
    "a space that is none": ("echo\u00a0x", "an unusual character"),
    "a carriage return": ("echo x\r", "an unusual character"),
    "a workflow expression": ("echo ${{ github.actor }}", "a workflow expression"),
    "an expression in a quote": ("echo '${{ inputs.x }}'", "a workflow expression"),
    "words after a block": ("if true; then true; fi sh", "words after the end of a block"),
    "a loop without a list": ("for x; do true; done", "a loop without a list"),
    "a loop with nothing": ("for x", "a loop without a list"),
    "a loop over the search path": ("for PATH in dist; do true; done", "a value for PATH"),
    "a loop over no name": ("for $x in a; do true; done", "no plain name"),
    "the search path": ("PATH=dist sort x", "a value for PATH"),
    "more of the search path": ("PATH+=:dist", "a value for PATH"),
    "a start file": ("BASH_ENV=dist/x true", "a value for BASH_ENV"),
    "a start file of sh": ("ENV=dist/x", "a value for ENV"),
    "a library": ("LD_PRELOAD=dist/x.so sort y", "a value for LD_PRELOAD"),
    "a name of the runner": ("GITHUB_OUTPUT=x", "a value for GITHUB_OUTPUT"),
    "the place of the bundle": ("BUNDLE=x", "a value for BUNDLE"),
    "the search path from a file": ("read -r PATH < x", "a value for PATH"),
    "the search path after a delimiter": ("read -r -d '' PATH < x", "a value for PATH"),
    "a name from a variable": ("read -r -d '' $x", "no plain name"),
    "a delimiter from a pattern": ("read -r -d * x", "that could be several words"),
    "a delimiter from split words": ("read -d $x y", "that could be several words"),
    "an element of an array": ("read -r 'x[$(sh)]'", "no plain name"),
    "the environment of later steps": ('echo x >> "$GITHUB_ENV"', "the file behind GITHUB_ENV"),
    "the path of later steps": ('echo "${GITHUB_PATH}"', "the file behind GITHUB_PATH"),
    "another format": ('printf "$x"', "a printf whose format"),
    "a value from printf": ("printf -v PATH dist", "a printf whose format"),
    "a value from a format": ("printf 'dist%n' PATH", "a printf whose format"),
    "a format from a pattern": ("printf %*s PATH", "a printf whose format"),
    "a printf of nothing": ("printf", "a printf whose format"),
    "another switch": ("set -m", "a switch of the shell"),
    "a switch from a variable": ('set "$x"', "a switch of the shell"),
    "a test of a variable's name": ("test -v 'x[$(sh)]'", "a test that this reader"),
    "a test with an open bracket": ("[ -n x", "a test that nothing closes"),
    "a test of nothing": ("[ ]", "a test that this reader"),
    "a test of two things": ("test a = b -a c = d", "a test that this reader"),
    "a test of names of files": ("[ * ]", "a test that this reader"),
    "a test of names in a folder": ("test -f dist/*.whl", "a test that this reader"),
    "a test of split words": ("test $x", "a test that this reader"),
    "an unknown comparison": ("test a '<' b", "a test that this reader"),
    "a comparison with a backslash": ('test a "\\=" b', "a test that this reader"),
    "find and a command": ("find dist -exec sh {} +", "a brace expansion"),
    "find with a command": ("find dist -execdir sh ';'", "an action of find"),
    "find and ask": ("find dist -ok sh ';'", "an action of find"),
    "find and delete": ("find dist -delete", "an action of find"),
    "find into a file": ("find dist -fprintf x y", "an action of find"),
    "find from a variable": ('find dist "$x"', "that could be an action"),
    "find from split words": ("find dist$x", "that could be an action"),
    "find from a pattern": ("find *", "that could be an action"),
    "sed that runs": ("sed 's/x/sh/e' y", "a sed script"),
    "sed that writes": ("sed 's/x/y/w z' y", "a sed script"),
    "sed that writes a line": ("sed 'w z' y", "a sed script"),
    "sed that runs a line": ("sed 'e sh' y", "a sed script"),
    "sed with two commands": ("sed 'p;e' y", "a sed script"),
    "sed with a script from a variable": ('sed "s/x/$y/" z', "a sed script"),
    "sed with a script from a pattern": ("sed s/[ab]*/x/ y", "a sed script"),
    "sed without a script": ("sed", "a sed script"),
    "sed in place": ("sed -i 's/x/y/' z", "an option of sed"),
    "sed from a file": ("sed -f x y", "an option of sed"),
    "sort with a program": ("sort --compress-program=dist/x y", "an option of sort"),
    "sort into a file": ("sort -o x y", "an option of sort"),
    "sort into a file, joined": ("sort -uo x y", "an option of sort"),
    "sort with an option from a variable": ('sort "$x"', "that could be an option"),
    "sort with split words": ("sort y$x", "that could be an option"),
    "sort with a pattern": ("sort *", "that could be an option"),
    "sort with a home": ("sort ~x", "that could be an option"),
    "sort with an expanded option": ('sort "-k$x"', "an option of sort"),
    "diff through a pager": ("diff -l x y", "an option of diff"),
    "a file of the system": ("sort < /etc/passwd", "outside the working directory"),
    "a file above": ("sort < ../x", "outside the working directory"),
    "a file from a variable": ('sort < "$x"', "a file whose place is not known"),
    "a network address": ("read -r x < /dev/tcp/a/80", "outside the working directory"),
}


@pytest.mark.parametrize(("script", "reason"), REFUSED.values(), ids=REFUSED)
@pytest.mark.parametrize("signed", [False, True])
def test_anything_else_is_refused(script: str, reason: str, signed: bool) -> None:
    """The signature changes nothing about what a command could run."""
    with pytest.raises(UnreadableCommandsError, match=reason):
        read_signing_commands(script, signed=signed, bundle_paths=BUNDLE)


WRITTEN: dict[str, tuple[str, str]] = {
    "a file of the system": ("echo x > /usr/local/bin/sort", "outside the working directory"),
    "a file above": ("echo x > a/../../y", "outside the working directory"),
    "a file in a home": ("echo x > ~/y", "outside the working directory"),
    "a file from a variable": ('echo x > "$y"', "a file whose place is not known"),
    "a file from a trimmed name": ('echo x > "a${GITHUB_REF_NAME#v}"', "place is not known"),
    "a file from split words": ("echo x > a$GITHUB_SHA", "place is not known"),
    "a copy over a program": ('cp "$BUNDLE" /usr/bin/sort', "outside the working directory"),
    "a copy with its target first": ("cp -t /usr/bin dist/sort", "an option of cp"),
    "a copy of another variable": ('cp "$other" x', "that could be an option"),
    "a copy of a longer name": ('cp "${BUNDLE}x" y', "that could be an option"),
    "a copy of split words": ("cp $BUNDLE y", "that could be an option"),
    "a copy of an empty name": ("cp '' /x", "outside the working directory"),
    "an output of the runner and more": ('echo x > "${GITHUB_OUTPUT}x"', "place is not known"),
    "a folder after two dashes": ("mkdir -- /usr/b a", "outside the working directory"),
    "a copy of nothing": ("cp -r", "names no target"),
    "a folder of the system": ("mkdir a /usr/b", "outside the working directory"),
}


@pytest.mark.parametrize(("script", "reason"), WRITTEN.values(), ids=WRITTEN)
def test_after_the_signature_files_stay_below_the_working_directory(
    script: str, reason: str
) -> None:
    """A file elsewhere could take the place of a program."""
    with pytest.raises(UnreadableCommandsError, match=reason):
        read_signing_commands(script, signed=True, bundle_paths=BUNDLE)


@pytest.mark.parametrize("script", ["echo x > dist/a", "mkdir out", "cp dist/a dist/b"])
def test_nothing_is_written_before_the_signature(script: str) -> None:
    """What is signed has to be what the build made."""
    with pytest.raises(UnreadableCommandsError, match="written before the signature"):
        read_signing_commands(script, signed=False)
    assert read_signing_commands(script, signed=True)


@pytest.mark.parametrize(
    ("script", "refusal"),
    [
        ("true\necho a \\\n; sh", "line 3: the command sh"),
        ("\nsh", "line 2: the command sh"),
        ("\n${{ x }}", "line 2: a workflow expression"),
        ("if true; then true; fi \\\n sh", "line 1: words after the end of a block"),
        ("for \\\n x", "line 1: a loop without a list"),
        ("for PATH \\\n in a; do true; done", "line 1: a value for PATH"),
    ],
)
def test_a_refusal_names_the_line(script: str, refusal: str) -> None:
    """A reader of the report finds the command without counting."""
    with pytest.raises(UnreadableCommandsError) as refused:
        read_signing_commands(script, signed=False)
    assert str(refused.value) == refusal


def test_sixteen_substitutions_may_be_nested() -> None:
    """The limit keeps a hostile script from exhausting the reader."""
    for depth, known in ((16, True), (17, False)):
        script = "echo " + "$(echo " * depth + ")" * depth
        if known:
            assert read_signing_commands(script, signed=False) == ("echo",) * 17
        else:
            for before in ("", "true $(true)\n"):
                with pytest.raises(UnreadableCommandsError, match="nested too deeply"):
                    read_signing_commands(before + script, signed=False)


@pytest.mark.parametrize(
    ("path", "below"),
    [
        ("dist", True),
        ("./dist/a b", True),
        (".hidden/..x", True),
        ("", False),
        ("/dist", False),
        ("..", False),
        ("a/..", False),
        ("a/$X", False),
        ("a${{ inputs.x }}", False),
        ("~/x", False),
    ],
)
def test_a_path_is_below_only_when_its_text_shows_it(path: str, below: bool) -> None:
    """An expansion could hold anything."""
    assert lies_below(path) is below


@pytest.mark.parametrize(
    ("name", "changes"),
    [
        ("PATH", True),
        ("BASH_ENV", True),
        ("BASH_FUNC_sort%%", True),
        ("HOME", True),
        ("LOCPATH", True),
        ("GLIBC_TUNABLES", True),
        ("OPENSSL_CONF", True),
        ("INPUT_RUN-ID", True),
        ("STATE_x", True),
        ("LD_LIBRARY_PATH", True),
        ("NODE_OPTIONS", True),
        ("GCONV_PATH", True),
        ("GITHUB_ENV", True),
        ("MY_PATH", False),
        ("ENVIRONMENT", False),
        ("LC_ALL", False),
    ],
)
def test_some_variables_change_what_runs(name: str, changes: bool) -> None:
    """Node.js runs the actions, so its own variables count too."""
    assert sets_how_programs_load(name) is changes
