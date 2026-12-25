# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — the shell commands of a job that signs a release
r"""Read the shell commands of a signing job, or refuse to read them.

A job that signs a build may look at files and compare them. It may not run
anything that the build brought along. This module holds the ``run`` steps of
such a job to a small part of Bash and to a closed list of commands. Whatever is
outside is refused, also when it would be harmless: a construct that this reader
does not know proves nothing.

What is read: simple commands joined by ``|``, ``&&``, ``||``, ``;`` and line
ends; ``if``, ``while``, ``until``, ``for NAME in`` and ``{ }``; quotes, ``$NAME``,
``${NAME}``, ``${NAME#pattern}`` and ``${NAME%pattern}``; ``$( )`` and ``<( )``,
whose commands are read the same way.

What is refused, besides every other command: functions, subshells, ``case``,
arithmetic, arrays, brace expansion, here documents, background jobs, backquotes,
``[[``, a command whose name comes from a variable, an assignment that changes how
programs are found or loaded, and any use of the files behind ``GITHUB_ENV`` and
``GITHUB_PATH``. An argument that begins with an expansion could be an option, so it
stands only behind ``--``. A name pattern counts as an expansion, because the build
chose the names of its files. Bash joins a continued line before it reads a word, so
``\\`` at the end of a line stands only between words.

Nothing in the workspace may change before the signature. After it, files may be
written below the working directory. That is judged by the text of a path; a link
that an artefact holds is not seen here.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import Final, Literal, NamedTuple

_NAME: Final = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_BRACED: Final = re.compile(
    r"\{(?P<name>[A-Za-z_][A-Za-z0-9_]*|[0-9?#@*$!-])"
    r"(?P<trim>(?:##?|%%?)[^}$`'\"\\{\n]*)?\}"
)
_ASSIGNMENT: Final = re.compile(r"(?P<name>[A-Za-z_][A-Za-z0-9_]*)\+?=")
_SPECIAL: Final = frozenset("?#@*$!-0123456789")
_CONTROL: Final = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]|\$\{\{")
_PATTERN: Final = re.compile(r"[*?\[]|^~")
_PLAIN_TEXT: Final = re.compile(r"[!#%*+,./0-9:=?@A-Z\[\]^_a-z{}~-]+")
_QUOTED_TEXT: Final = re.compile(r"[^$`\"\\]+")
_FORMAT: Final = re.compile(r"(?:[^%]|%%|%[-+ #0-9.*]*[bcdeEfgGiosuxXq])+")
_MAX_DEPTH: Final = 16
_WORD_ENDS: Final = frozenset(" \t\n;|&()<>")
_BEFORE_A_COMMAND: Final = frozenset(
    {"if", "then", "elif", "else", "while", "until", "do", "!", "{"}
)
_AFTER_COMMANDS: Final = frozenset({"fi", "done", "}"})
_RUNNER_FILES: Final = frozenset({"GITHUB_ENV", "GITHUB_PATH"})
_LOADING: Final = re.compile(
    r"PATH|ENV|SHELLOPTS|PS4|HOME|GCONV_PATH|LOCPATH|GLIBC_TUNABLES"
    r"|(?:BASH|LD_|NODE_|OPENSSL_|GITHUB_|RUNNER_|ACTIONS_|INPUT_|STATE_).*",
    re.DOTALL,
)
_NAMES_OF_THE_RUN: Final = frozenset(
    {
        "GITHUB_REF_NAME",
        "GITHUB_RUN_ATTEMPT",
        "GITHUB_RUN_ID",
        "GITHUB_RUN_NUMBER",
        "GITHUB_SHA",
    }
)
_SED_COMMAND: Final = re.compile(
    r"(?:[0-9]+|\$|/(?:[^/\\\n]|\\.)*/)?"
    r"(?:[pdq]|s(?P<mark>[#%,/:;@|!+=~])(?:(?!(?P=mark))[^\\\n]|\\.)*(?P=mark)"
    r"(?:(?!(?P=mark))[^\\\n]|\\.)*(?P=mark)[gpIi0-9]*)"
)
_FIND_WORDS: Final = frozenset(
    {
        "-a",
        "-and",
        "-depth",
        "-empty",
        "-iname",
        "-ipath",
        "-maxdepth",
        "-mindepth",
        "-name",
        "-newer",
        "-not",
        "-o",
        "-or",
        "-path",
        "-print",
        "-print0",
        "-printf",
        "-size",
        "-type",
        "-xdev",
    }
)
_ONE_FILE: Final = frozenset({"-z", "-n", "-e", "-f", "-d", "-s", "-r", "-L", "-h", "-x"})
_TWO_VALUES: Final = frozenset({"=", "==", "!=", "-eq", "-ne", "-lt", "-le", "-gt", "-ge"})
_SET: Final = re.compile(r"[-+][eux]*o?|errexit|nounset|pipefail|xtrace")
_OPTIONS: Final = {
    "sha256sum": re.compile(
        r"-[bctwz]+|--(?:binary|check|tag|text|zero|ignore-missing|quiet|status|strict|warn)"
    ),
    "sort": re.compile(
        r"-[bdfgiMhnRrVcCmsuz]+|-k[0-9][0-9.,A-Za-z]*|-t."
        r"|--(?:check|numeric-sort|reverse|stable|unique|version-sort|zero-terminated)"
    ),
    "cut": re.compile(r"-[bcdf].*|-[sz]+|--(?:complement|only-delimited|zero-terminated)"),
    "diff": re.compile(
        r"-[abBdiNqrstuwy]+|-U[0-9]+|--(?:brief|recursive|report-identical-files|text|unified)"
    ),
    "sed": re.compile(
        r"-[Enrsuz]+"
        r"|--(?:null-data|posix|quiet|regexp-extended|sandbox|separate|silent|unbuffered)"
    ),
    "cp": re.compile(r"-[fnprRv]+|--(?:force|no-clobber|recursive|verbose)"),
    "mkdir": re.compile(r"-[pv]+|--(?:parents|verbose)"),
}
"""The options of each command that neither write a file nor start a program."""


class UnreadableCommandsError(ValueError):
    """The commands of a signing job are not the ones that this reader knows."""

    def __init__(self, reason: str, line: int) -> None:
        super().__init__(f"line {line}: {reason}")


class _Part(NamedTuple):
    """One piece of a word: its text, or the name of what the shell puts there."""

    kind: Literal["text", "variable", "trimmed", "output", "file"]
    value: str
    quoted: bool


class _Word(NamedTuple):
    """One word of a command, before the shell expands it."""

    parts: tuple[_Part, ...]
    place: int

    def literal(self) -> str | None:
        """Return the word when nothing in it is expanded, also no name pattern."""
        text = "".join(part.value for part in self.parts)
        if any(part.kind != "text" for part in self.parts):
            return None
        return None if self.pattern() and text.strip("[") else text

    def plain(self) -> str | None:
        """Return the word when nothing in it is expanded or quoted."""
        return None if any(part.quoted for part in self.parts) else self.literal()

    def splits(self) -> bool:
        """Tell whether the shell can make several words of an expansion in it."""
        return any(
            part.kind in ("variable", "trimmed", "output") and not part.quoted
            for part in self.parts
        )

    def pattern(self) -> bool:
        """Tell whether the shell can put names of files in the place of the word."""
        return any(not part.quoted and _PATTERN.search(part.value) for part in self.parts)

    def start(self) -> str:
        """Return the text at the start, or nothing when an expansion or a pattern is there."""
        first = next((part for part in self.parts if part.value), None)
        if first is None:
            return '""'
        if first.kind == "file":
            return "/"
        if first.kind != "text" or (not first.quoted and first.value[0] in "*?[~"):
            return ""
        return first.value

    def only_variable(self) -> str | None:
        """Return the name of a quoted variable that is the whole word."""
        parts = [part for part in self.parts if part.value]
        if len(parts) == 1 and parts[0].kind == "variable" and parts[0].quoted:
            return parts[0].value
        return None


@dataclass
class _Reader:
    """Reads one script and checks each command where it ends."""

    text: str
    signed: bool
    bundle_paths: frozenset[str]
    place: int = 0
    depth: int = 0
    found: list[str] = field(default_factory=list)

    def refuse(self, reason: str, word: _Word | None = None) -> UnreadableCommandsError:
        """Return the refusal of a word, or of what stands here."""
        place = self.place if word is None else word.place
        return UnreadableCommandsError(reason, self.text.count("\n", 0, place) + 1)

    def next(self, length: int = 1) -> str:
        """Return the characters that follow, without taking them."""
        return self.text[self.place : self.place + length]

    def blanks(self) -> None:
        """Take blanks, continued lines and a remark."""
        while True:
            if self.next() in (" ", "\t"):
                self.place += 1
            elif self.next(2) == "\\\n":
                self.place += 2
            elif self.next() == "#":
                end = self.text.find("\n", self.place)
                self.place = len(self.text) if end < 0 else end
            else:
                return

    def inner(self) -> None:
        """Take the commands of a substitution."""
        self.depth += 1
        if self.depth > _MAX_DEPTH:
            raise self.refuse("substitutions nested too deeply")
        self.commands(")")
        self.depth -= 1

    def commands(self, end: str) -> None:
        """Take commands up to a closing parenthesis, or to the end of the script."""
        words: list[_Word] = []
        while True:
            self.blanks()
            here = self.next()
            if here == end:
                self.command(words)
                self.place += 1
                return
            if here == "" or here in "()":
                raise self.refuse("a parenthesis that this reader does not know")
            if here in "\n;|&":
                self.separator(here)
                self.command(words)
                words = []
            elif here in "<>" and self.next(2) != "<(":
                self.redirection()
            else:
                word = self.word()
                if (word.plain() or "x").isdigit() and self.next() in ("<", ">"):
                    self.redirection()
                else:
                    words.append(word)

    def separator(self, here: str) -> None:
        """Take what ends a command."""
        if self.next(2) in ("&&", "||"):
            self.place += 2
        elif here == "&" or self.next(2) == "|&":
            raise self.refuse("a command in the background, or an ampersand in a redirection")
        else:
            self.place += 1

    def redirection(self) -> None:
        """Take a redirection and check the file that it names."""
        sign = ">>" if self.next(2) == ">>" else self.next()
        self.place += len(sign)
        if self.next() == "&" and sign == ">":
            self.place += 1
            if self.word().plain() not in ("1", "2"):
                raise self.refuse("a redirection to something other than the two outputs")
            return
        if self.next() in ("<", ">", "&", "|", "("):
            raise self.refuse("a here document or a redirection that this reader does not know")
        self.blanks()
        word = self.word()
        if word.literal() == "/dev/null":
            return
        if sign == "<":
            if [part.kind for part in word.parts] != ["file"]:
                self.below_the_workspace(word)
        elif word.only_variable() not in ("GITHUB_OUTPUT", "GITHUB_STEP_SUMMARY"):
            self.written(word)

    def word(self) -> _Word:
        """Take one word."""
        place = self.place
        parts: list[_Part] = []
        while (here := self.next()) and (here not in _WORD_ENDS or self.next(2) == "<("):
            if here == "'":
                end = self.text.find("'", self.place + 1)
                if end < 0:
                    raise self.refuse("a quote that nothing closes")
                parts.append(_Part("text", self.text[self.place + 1 : end], True))
                self.place = end + 1
            elif here == '"':
                self.place += 1
                parts.extend(self.quoted())
            elif here == "<":
                self.place += 2
                self.inner()
                parts.append(_Part("file", "<", True))
            else:
                parts.append(self.unquoted(here))
        word = _Word(tuple(parts), place)
        bare = "".join(part.value for part in parts if part.kind == "text" and not part.quoted)
        if not parts or ("{" in bare and word.plain() != "{"):
            raise self.refuse("a brace expansion or a missing word", word)
        return word

    def unquoted(self, here: str) -> _Part:
        """Take a run of plain characters, one escaped character or one expansion."""
        if here == "$":
            return self.expansion(quoted=False)
        plain = _PLAIN_TEXT.match(self.text, self.place)
        if plain is not None:
            self.place = plain.end()
            return _Part("text", plain[0], False)
        if here == "\\":
            return self.escaped()
        raise self.refuse("a backquote or an unusual character outside quotes")

    def escaped(self) -> _Part:
        """Take a backslash and the character after it, which is no line end."""
        character = self.next(2)[1:]
        if character in ("", "\n"):
            raise self.refuse("a line that continues inside a word")
        self.place += 2
        return _Part("text", character, True)

    def quoted(self) -> Iterable[_Part]:
        """Take the rest of a text in double quotes."""
        yield _Part("text", "", True)
        while (here := self.next()) != '"':
            if here == "$":
                yield self.expansion(quoted=True)
                continue
            if here in ("", "`"):
                raise self.refuse("a backquote, or a quote that nothing closes")
            plain = _QUOTED_TEXT.match(self.text, self.place)
            if plain is not None:
                self.place = plain.end()
                yield _Part("text", plain[0], True)
                continue
            escaped = self.escaped()
            kept = "" if escaped.value in ("$", "`", '"', "\\") else "\\"
            yield _Part("text", kept + escaped.value, True)
        self.place += 1

    def expansion(self, *, quoted: bool) -> _Part:
        """Take what a dollar sign begins."""
        self.place += 1
        here = self.next()
        if here == "(":
            if self.next(2) == "((":
                raise self.refuse("arithmetic")
            self.place += 1
            self.inner()
            return _Part("output", "$", quoted)
        braced = _BRACED.match(self.text, self.place)
        named = _NAME.match(self.text, self.place)
        if braced is not None:
            self.place = braced.end()
            return self.variable(braced["name"], quoted=quoted, trimmed=bool(braced["trim"]))
        if named is not None:
            self.place = named.end()
            return self.variable(named[0], quoted=quoted, trimmed=False)
        if here and here in _SPECIAL:
            self.place += 1
            return _Part("variable", here, quoted)
        if here in ("{", "[") or (here in ("'", '"') and not quoted):
            raise self.refuse("an expansion that this reader does not know")
        return _Part("text", "$", quoted)

    def variable(self, name: str, *, quoted: bool, trimmed: bool) -> _Part:
        """Return the value of a variable, unless it names a file that sets the environment."""
        if name in _RUNNER_FILES:
            raise self.refuse(f"the file behind {name}")
        return _Part("trimmed" if trimmed else "variable", name, quoted)

    def command(self, words: list[_Word]) -> None:
        """Check one command with all its words."""
        rest = list(words)
        while rest and rest[0].plain() in _BEFORE_A_COMMAND:
            rest.pop(0)
        if not rest:
            return
        if rest[0].plain() in _AFTER_COMMANDS:
            if len(rest) > 1:
                raise self.refuse("words after the end of a block", rest[0])
            return
        if rest[0].plain() == "for":
            if len(rest) < 3 or rest[2].plain() != "in":
                raise self.refuse("a loop without a list", rest[0])
            self.assigned(rest[1].plain(), rest[1])
            return
        while rest and (name := self.assignment(rest[0])) is not None:
            self.assigned(name, rest[0])
            rest.pop(0)
        if not rest:
            return
        called = rest[0].literal()
        rule = None if called is None else _RULES.get(called)
        if called is None or rule is None:
            shown = "from an expansion" if called is None else called
            raise self.refuse(f"the command {shown}", rest[0])
        self.found.append(called)
        rule(self, rest[0], rest[1:])

    @staticmethod
    def assignment(word: _Word) -> str | None:
        """Return the name that a word gives a value to."""
        bare = ""
        for part in word.parts:
            if part.kind != "text" or part.quoted:
                break
            bare += part.value
        found = _ASSIGNMENT.match(bare)
        return None if found is None else found["name"]

    def assigned(self, name: str | None, word: _Word) -> None:
        """Refuse a variable that a script may not set."""
        if name is None or _NAME.fullmatch(name) is None:
            raise self.refuse("a value for something that is no plain name", word)
        if _LOADING.fullmatch(name) or name in self.bundle_paths:
            raise self.refuse(f"a value for {name}", word)

    def operands(self, command: _Word, words: list[_Word]) -> list[_Word]:
        """Return the arguments that are no options, and refuse an unknown option."""
        called = command.literal() or ""
        found: list[_Word] = []
        for position, word in enumerate(words):
            if word.literal() == "--":
                return found + words[position + 1 :]
            if called == "cp" and word.only_variable() in self.bundle_paths:
                found.append(word)
                continue
            start = word.start()
            if word.splits() or not start:
                raise self.refuse(f"an argument of {called} that could be an option", word)
            if not start.startswith("-"):
                found.append(word)
            elif _OPTIONS[called].fullmatch(word.literal() or "") is None:
                raise self.refuse(f"an option of {called} that this reader does not know", word)
        return found

    def below_the_workspace(self, word: _Word) -> None:
        """Refuse a file that may lie outside the working directory."""
        shown = ""
        for part in word.parts:
            if part.kind == "variable" and part.quoted and part.value in _NAMES_OF_THE_RUN:
                shown += "x"
            elif part.kind == "text":
                shown += part.value
            else:
                raise self.refuse("a file whose place is not known", word)
        if not lies_below(shown):
            raise self.refuse("a file outside the working directory", word)

    def written(self, word: _Word) -> None:
        """Refuse to write a file before the signature, or outside the working directory."""
        if not self.signed:
            raise self.refuse("a file that is written before the signature", word)
        self.below_the_workspace(word)


def _any(reader: _Reader, command: _Word, words: list[_Word]) -> None:
    """Accept every argument of a command that only prints, or ends something."""


def _options(reader: _Reader, command: _Word, words: list[_Word]) -> None:
    """Accept a command that reads files, with its known options."""
    reader.operands(command, words)


def _printf(reader: _Reader, command: _Word, words: list[_Word]) -> None:
    """Accept a format of its own that sets no variable."""
    form = words[0].literal() if words else None
    if form is None or form.startswith("-") or _FORMAT.fullmatch(form) is None:
        raise reader.refuse("a printf whose format this reader does not know", command)


def _set(reader: _Reader, command: _Word, words: list[_Word]) -> None:
    """Accept the switches that make a script stricter."""
    if not all(_SET.fullmatch(word.literal() or "") for word in words):
        raise reader.refuse("a switch of the shell that this reader does not know", command)


def _read(reader: _Reader, command: _Word, words: list[_Word]) -> None:
    """Accept ``read -r`` into plain names, with an optional delimiter."""
    texts = [word.literal() for word in words]
    if texts[:1] == ["-r"]:
        texts = texts[1:]
    if texts[:1] == ["-d"]:
        if None in texts[:2]:
            raise reader.refuse("a delimiter that could be several words", command)
        texts = texts[2:]
    for name in texts:
        reader.assigned(name, command)


def _test(reader: _Reader, command: _Word, words: list[_Word]) -> None:
    """Accept one comparison or one question about a file."""
    rest = list(words)
    if command.literal() == "[" and (not rest or rest.pop().literal() != "]"):
        raise reader.refuse("a test that nothing closes", command)
    if rest and rest[0].literal() == "!":
        rest.pop(0)
    known = (
        len(rest) == 1
        or (len(rest) == 2 and rest[0].literal() in _ONE_FILE)
        or (len(rest) == 3 and rest[1].literal() in _TWO_VALUES)
    )
    if not known or any(word.splits() or word.pattern() for word in rest):
        raise reader.refuse("a test that this reader does not know", command)


def _find(reader: _Reader, command: _Word, words: list[_Word]) -> None:
    """Accept a search that prints what it finds."""
    for word in words:
        start = word.start()
        if word.splits() or not start:
            raise reader.refuse("an argument of find that could be an action", command)
        if start.startswith("-") and word.literal() not in _FIND_WORDS:
            raise reader.refuse("an action of find that this reader does not know", command)


def _sed(reader: _Reader, command: _Word, words: list[_Word]) -> None:
    """Accept one ``p``, ``d``, ``q`` or ``s`` command that neither runs nor writes."""
    script, *_files = reader.operands(command, words) or [_Word((), command.place)]
    if _SED_COMMAND.fullmatch(script.literal() or "") is None:
        raise reader.refuse("a sed script that this reader does not know", command)


def _write(reader: _Reader, command: _Word, words: list[_Word]) -> None:
    """Accept ``cp`` and ``mkdir`` below the working directory after the signature."""
    operands = reader.operands(command, words)
    targets = operands[-1:] if command.literal() == "cp" else operands
    if not targets:
        raise reader.refuse("a command that names no target", command)
    for target in targets:
        reader.written(target)


_RULES: Final[dict[str, Callable[[_Reader, _Word, list[_Word]], None]]] = {
    **dict.fromkeys(("echo", "exit", "true", "false", ":", "break", "continue"), _any),
    **dict.fromkeys(("sha256sum", "sort", "cut", "diff"), _options),
    **dict.fromkeys(("test", "["), _test),
    **dict.fromkeys(("cp", "mkdir"), _write),
    "find": _find,
    "printf": _printf,
    "read": _read,
    "sed": _sed,
    "set": _set,
}
"""Every command that a signing job may run, with the rule for its arguments."""


def lies_below(path: str) -> bool:
    """Tell whether a plain path stays below the directory in which it is used.

    Parameters
    ----------
    path : str
        The path as a workflow or a command writes it.

    Returns
    -------
    bool
        ``False`` for an absolute path, for one with an expansion or a workflow
        expression in it, and for one with a segment ``..``.
    """
    plain = re.match(r"[A-Za-z0-9_.]", path) is not None and "$" not in path
    return plain and ".." not in path.split("/")


def sets_how_programs_load(name: str) -> bool:
    """Tell whether an environment variable changes which programs or libraries run.

    Parameters
    ----------
    name : str
        The name of a variable that a workflow sets.

    Returns
    -------
    bool
        ``True`` for the search path, the start files of the shell, the variables of
        the loader, of the C library, of OpenSSL and of Node.js, which runs the
        actions, and for every name that the runner keeps for itself. Node.js also
        looks for modules below ``HOME``.
    """
    return _LOADING.fullmatch(name) is not None


def read_signing_commands(
    script: str, *, signed: bool, bundle_paths: frozenset[str] = frozenset()
) -> tuple[str, ...]:
    """Return the commands that a ``run`` step of a signing job starts.

    Parameters
    ----------
    script : str
        The text of the step.
    signed : bool
        Whether an earlier step of the job made the signature. Only then may the
        step write files, below the working directory.
    bundle_paths : frozenset[str], default=frozenset()
        Environment variables of the step that hold the place of the signed bundle, as
        the signing action reported it. ``cp`` may name such a file.

    Returns
    -------
    tuple[str, ...]
        The names of the commands in the order in which they end in the text.

    Raises
    ------
    UnreadableCommandsError
        If the step holds a workflow expression, a control character, or anything that
        this reader does not know.
    """
    foreign = _CONTROL.search(script)
    if foreign is not None:
        reason = "a workflow expression" if foreign[0] == "${{" else "an unusual character"
        raise UnreadableCommandsError(reason, script.count("\n", 0, foreign.start()) + 1)
    reader = _Reader(script + "\n", signed, bundle_paths)
    reader.commands("")
    return tuple(reader.found)
