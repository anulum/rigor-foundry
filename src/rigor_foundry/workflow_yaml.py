# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2027 Miroslav Šotek. All rights reserved.
# © Code 2020–2027 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — bounded GitHub Actions YAML representation
"""Read YAML events into immutable source-located values without construction."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from functools import lru_cache
from typing import Literal, cast

from yaml import SafeLoader
from yaml.error import Mark, MarkedYAMLError, YAMLError
from yaml.events import (
    AliasEvent,
    DocumentStartEvent,
    Event,
    MappingEndEvent,
    MappingStartEvent,
    ScalarEvent,
    SequenceEndEvent,
    SequenceStartEvent,
    StreamEndEvent,
)

from .line_numbers import LineNumbers

MAX_WORKFLOW_BYTES = 1_048_576
MAX_WORKFLOW_EVENTS = 8_192
MAX_WORKFLOW_DEPTH = 32
MAX_WORKFLOW_ALIASES = 128
_TAGS = frozenset(
    f"tag:yaml.org,2002:{name}" for name in ("str", "null", "bool", "int", "float", "seq", "map")
)


@dataclass(frozen=True)
class YamlLimits:
    """The bounds one kind of YAML document is read under.

    Parameters
    ----------
    max_bytes : int
        The largest UTF-8 document size read.
    max_events : int
        The most parser events read before refusing.
    references_and_tags : bool
        Whether anchors, aliases and explicit tags may appear at all.
    """

    max_bytes: int
    max_events: int
    references_and_tags: bool


WORKFLOW_YAML_LIMITS = YamlLimits(MAX_WORKFLOW_BYTES, MAX_WORKFLOW_EVENTS, True)


class WorkflowFormatError(ValueError):
    """Report a fixed reason and physical line without retaining source text."""

    def __init__(self, reason: str, line: int = 1) -> None:
        """Store a source-free diagnostic for an incomplete YAML analysis."""
        super().__init__(reason)
        self.reason = reason
        self.line = line


@dataclass(frozen=True)
class WorkflowValue:
    """One scalar, sequence or mapping with its original inclusive line span."""

    kind: Literal["scalar", "sequence", "mapping"]
    line: int
    end_line: int
    text: str = ""
    items: tuple[WorkflowValue, ...] = ()
    pairs: tuple[tuple[str, WorkflowValue], ...] = ()

    def mapping(self) -> dict[str, WorkflowValue]:
        """Return mapping entries or refuse a structurally different value."""
        if self.kind != "mapping":
            raise WorkflowFormatError("expected-mapping", self.line)
        return dict(self.pairs)

    def sequence(self) -> tuple[WorkflowValue, ...]:
        """Return sequence entries or refuse a structurally different value."""
        if self.kind != "sequence":
            raise WorkflowFormatError("expected-sequence", self.line)
        return self.items

    def scalar(self) -> str:
        """Return literal scalar text without YAML 1.1 boolean coercion."""
        if self.kind != "scalar":
            raise WorkflowFormatError("expected-scalar", self.line)
        return self.text


class _EventReader:
    """Consume a bounded single YAML document with backward acyclic aliases."""

    def __init__(self, text: str, limits: YamlLimits = WORKFLOW_YAML_LIMITS) -> None:
        """Open a parser only; never call a YAML object constructor."""
        self.loader = SafeLoader(text)
        self.numbers = LineNumbers(text)
        self.limits = limits
        self.events = 0
        self.aliases = 0
        self.anchors: dict[str, WorkflowValue] = {}
        self.anchor_names: set[str] = set()

    def line(self, event: Event, *, end: bool = False) -> int:
        """Return an inclusive source line from a native parser event mark.

        The parser's own number also counts U+0085, U+2028 and U+2029, which YAML 1.1 takes for
        the end of a line.
        """
        # SafeLoader's native events always carry the pure-Python source Mark.
        mark = cast(Mark, event.end_mark if end else event.start_mark)
        return self.numbers.at(mark.index - (1 if end and mark.column == 0 else 0))

    def event(self) -> Event:
        """Read one event and enforce the allocation budget before building nodes."""
        # PyYAML's parser stubs omit the documented Event return annotation.
        read_event = cast(Callable[[], Event], self.loader.get_event)
        event = read_event()
        self.events += 1
        if self.events > self.limits.max_events:
            raise WorkflowFormatError("yaml-event-limit", self.line(event))
        if not self.limits.references_and_tags and (
            isinstance(event, AliasEvent)
            or getattr(event, "anchor", None) is not None
            or getattr(event, "tag", None) is not None
        ):
            raise WorkflowFormatError("unsupported-yaml-reference-or-tag", self.line(event))
        return event

    def value(self, event: Event, depth: int = 0) -> WorkflowValue:
        """Build one typed value while checking depth, tags, keys and aliases."""
        if depth > MAX_WORKFLOW_DEPTH:
            raise WorkflowFormatError("yaml-depth-limit", self.line(event))
        if isinstance(event, AliasEvent):
            self.aliases += 1
            if self.aliases > MAX_WORKFLOW_ALIASES:
                raise WorkflowFormatError("yaml-alias-limit", self.line(event))
            if event.anchor not in self.anchors:
                raise WorkflowFormatError("unresolved-or-cyclic-alias", self.line(event))
            return self.anchors[event.anchor]
        # PyYAML's parser gives a node where one belongs, or raises an error of its own.
        if not isinstance(
            event, (ScalarEvent, MappingStartEvent, SequenceStartEvent)
        ):  # pragma: no cover
            raise WorkflowFormatError("expected-yaml-value", self.line(event))
        if event.tag is not None and event.tag not in _TAGS:
            raise WorkflowFormatError("unsupported-yaml-tag", self.line(event))
        if event.anchor is not None:
            if event.anchor in self.anchor_names:
                raise WorkflowFormatError("duplicate-yaml-anchor", self.line(event))
            self.anchor_names.add(event.anchor)
        if event.tag is not None:
            expected = (
                {"tag:yaml.org,2002:seq"}
                if isinstance(event, SequenceStartEvent)
                else {"tag:yaml.org,2002:map"}
                if isinstance(event, MappingStartEvent)
                else _TAGS.difference({"tag:yaml.org,2002:seq", "tag:yaml.org,2002:map"})
            )
            if event.tag not in expected:
                raise WorkflowFormatError("yaml-tag-shape-mismatch", self.line(event))
        line = self.line(event)
        if isinstance(event, ScalarEvent):
            result = WorkflowValue("scalar", line, self.line(event, end=True), text=event.value)
        elif isinstance(event, SequenceStartEvent):
            items: list[WorkflowValue] = []
            child = self.event()
            while not isinstance(child, SequenceEndEvent):
                items.append(self.value(child, depth + 1))
                child = self.event()
            result = WorkflowValue(
                "sequence", line, self.line(child, end=True), items=tuple(items)
            )
        else:
            pairs: dict[str, WorkflowValue] = {}
            child = self.event()
            while not isinstance(child, MappingEndEvent):
                key = self.value(child, depth + 1)
                name = key.scalar()
                if name == "<<":
                    raise WorkflowFormatError("unsupported-yaml-merge", key.line)
                if name in pairs:
                    raise WorkflowFormatError("duplicate-yaml-key", key.line)
                pairs[name] = self.value(self.event(), depth + 1)
                child = self.event()
            result = WorkflowValue(
                "mapping", line, self.line(child, end=True), pairs=tuple(pairs.items())
            )
        if event.anchor is not None:
            self.anchors[event.anchor] = result
        return result

    def document(self) -> WorkflowValue:
        """Require one complete document and dispose the parser on every outcome."""
        try:
            self.event()  # Native parser's mandatory StreamStartEvent.
            if not isinstance(self.event(), DocumentStartEvent):
                raise WorkflowFormatError("missing-yaml-document")
            result = self.value(self.event())
            self.event()  # Native parser's mandatory DocumentEndEvent.
            if not isinstance(self.event(), StreamEndEvent):
                raise WorkflowFormatError("multiple-yaml-documents")
            return result
        finally:
            self.loader.dispose()


@lru_cache(maxsize=64)
def _remembered(text: str) -> WorkflowValue:
    """Read one workflow text. Its value cannot change, so every later reader can have it."""
    return _EventReader(text, WORKFLOW_YAML_LIMITS).document()


def parse_workflow_yaml(text: str, limits: YamlLimits = WORKFLOW_YAML_LIMITS) -> WorkflowValue:
    """Parse one bounded YAML document without constructing or executing objects.

    Literal keys, including on, and scalar contents retain their spelling.
    Aliases refer to completed immutable values at their definition locations.
    Merge keys, custom tags, cycles and duplicate keys refuse explicitly. Other limits, such
    as a lockfile's, can also refuse every anchor, alias and explicit tag.

    Several checks read the same workflow, so the last 64 texts that the limits of a workflow
    admitted are read once. A lockfile can be far larger and is not kept.
    """
    if len(text.encode("utf-8")) > limits.max_bytes:
        raise WorkflowFormatError("yaml-byte-limit")
    try:
        if limits == WORKFLOW_YAML_LIMITS:
            return _remembered(text)
        return _EventReader(text, limits).document()
    except MarkedYAMLError as exc:
        mark = exc.problem_mark
        line = 1 if mark is None else LineNumbers(text).at(mark.index)
        raise WorkflowFormatError("invalid-yaml", line) from None
    except YAMLError:
        raise WorkflowFormatError("invalid-yaml") from None
