"""Read an instructor question file: parts, solutions, notes and atoms.

The file is Quarto markdown marked up with fenced divs:

    :::::{.question options="q:some-id"}
    :::{.subquestion}  ...  :::                      parts, lettered in order
    ::::{.soln}  :::{.subsoln} ... :::  ::::         solutions, in the same order
    :::{.notes part="a"}  ...  :::                   marking notes; no part = general
    :::{.atom part="a" label="axis-labels" marks="1" see="a,b"}  ...  :::
    :::::

Authoring mistakes are errors, all reported together with line numbers. A
skipped atom would silently change what the assignment is marked out of.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from pydantic import BaseModel, ConfigDict

_FENCE = re.compile(r"^\s{0,3}(:{3,})\s*(.*?)\s*:*\s*$")
_CODE = re.compile(r"^\s*(`{3,}|~{3,})(.*)$")
_ATTR = re.compile(r"""([\w-]+)\s*=\s*(?:"([^"]*)"|'([^']*)')""")
_CLASS = re.compile(r"(?:^|\s)\.([\w-]+)")
_PARTIAL = re.compile(r"accept\s+partially\s*\(\s*(\d*\.?\d+)\s*\)", re.I)
_MARKS_TAG = re.compile(r"\*{0,2}\[\s*(?:(\d*\.?\d+)|`[^`]*`)\s*marks?\s*\]\*{0,2}", re.I)
_MARKS_VECTOR = re.compile(r"^\s*marks_q\s*(?:<-|=)\s*c\(([\d.,\s]+)\)", re.M)


class QuestionError(ValueError):
    """The question file has authoring mistakes; the message lists them all."""


class _Frozen(BaseModel):
    model_config = ConfigDict(frozen=True)


class Atom(_Frozen):
    """One separable marking decision."""

    part: str
    label: str
    marks: float
    criterion: str
    see: tuple[str, ...]  # parts whose work the grader is shown; always includes `part`
    levels: tuple[float, ...]  # marks a grader may award: 0, any partial level, full

    @property
    def key(self) -> str:
        return f"{self.part}/{self.label}"


class Part(_Frozen):
    label: str
    marks: float
    text: str
    solution: str = ""
    notes: str = ""
    atoms: tuple[Atom, ...] = ()


class Question(_Frozen):
    id: str
    text: str  # what precedes the parts
    parts: tuple[Part, ...]
    notes: str = ""  # apply to every part

    @property
    def atoms(self) -> dict[str, Atom]:
        return {atom.key: atom for part in self.parts for atom in part.atoms}


@dataclass
class _Div:
    line: int
    classes: tuple[str, ...] = ()
    attrs: dict[str, str] = field(default_factory=dict)
    children: list[_Div | str] = field(default_factory=list)

    def text(self) -> str:
        """Own lines, without those of nested divs."""
        return "\n".join(c for c in self.children if isinstance(c, str)).strip()

    def full_text(self) -> str:
        lines = (c if isinstance(c, str) else c.full_text() for c in self.children)
        return "\n".join(lines).strip()

    def find(self, name: str) -> list[_Div]:
        """Divs with this class, in order, not looking inside a match."""
        out = []
        for child in self.children:
            if isinstance(child, _Div):
                out += [child] if name in child.classes else child.find(name)
        return out


def _blank_comments(text: str) -> str:
    """Remove HTML comments outside code, keeping line numbers."""
    out, code, commented = [], None, False
    for line in text.splitlines():
        if not commented and (m := _CODE.match(line)):
            code = _toggle(code, m)
        elif code is None:
            kept = ""
            while line:
                before, mark, line = line.partition("-->" if commented else "<!--")
                kept += "" if commented else before
                if mark:
                    commented = not commented
            line = kept
        out.append(line)
    return "\n".join(out)


def _toggle(code: str | None, match: re.Match) -> str | None:
    """The code fence that is open after seeing this fence line."""
    ticks, rest = match.groups()
    if code is None:
        return ticks
    closes = ticks[0] == code[0] and len(ticks) >= len(code) and not rest.strip()
    return None if closes else code


def _parse_divs(text: str, errors: list[str]) -> _Div:
    root = _Div(0)
    stack, code = [root], None
    for n, line in enumerate(_blank_comments(text).splitlines(), 1):
        if m := _CODE.match(line):
            code = _toggle(code, m)
        elif code is None and (m := _FENCE.match(line)):
            head = m.group(2)
            if head:
                inner = head[1:-1] if head.startswith("{") and head.endswith("}") else f".{head}"
                attrs = {k: a or b for k, a, b in _ATTR.findall(inner)}
                div = _Div(n, tuple(_CLASS.findall(_ATTR.sub("", inner))), attrs)
                stack[-1].children.append(div)
                stack.append(div)
            elif len(stack) > 1:
                stack.pop()  # as in Pandoc, any closing fence ends the innermost div
            else:
                errors.append(f"line {n}: closing fence with nothing open")
            continue
        stack[-1].children.append(line)
    errors += [f"line {d.line}: div .{'.'.join(d.classes)} is never closed" for d in stack[1:]]
    if code:
        errors.append("a code chunk is never closed")
    return root


def _parse_atom(div: _Div, parts: set[str], errors: list[str]) -> Atom | None:
    def bad(problem: str) -> None:
        errors.append(f"line {div.line}: atom {label or '(no label)'}: {problem}")

    part = div.attrs.get("part", "").strip().lower()
    label = div.attrs.get("label", "").strip()
    criterion = div.full_text()
    before = len(errors)
    if not label:
        bad("needs a label")
    if part not in parts:
        bad(f"part {part!r} is not a part of this question")
    if not criterion:
        bad("has no criterion text")
    see = [p.strip().lower() for p in div.attrs.get("see", "").split(",") if p.strip()]
    for other in see:
        if other not in parts:
            bad(f"see={other!r} is not a part of this question")
    raw = div.attrs.get("marks", "")
    marks = float(raw) if re.fullmatch(r"\d*\.?\d+", raw) else 0.0
    if marks <= 0:
        bad(f"marks={raw!r} is not a positive number")
    partial = [float(x) for x in _PARTIAL.findall(criterion)]
    for level in partial:
        if not 0 < level < marks:
            bad(f"partial credit of {level:g} is not between 0 and {marks:g}")
    if re.search(r"accept\s+partially", criterion, re.I) and not partial:
        bad("partial credit needs its mark, e.g. 'Accept partially (0.5)'")
    if len(errors) > before:
        return None
    return Atom(part=part, label=label, marks=marks, criterion=criterion,
                see=tuple(sorted({part, *see})), levels=tuple(sorted({0.0, *partial, marks})))


def parse_question(text: str, default_id: str = "question") -> Question:
    errors: list[str] = []
    root = _parse_divs(text, errors)
    wrappers = root.find("question")
    if len(wrappers) > 1:
        errors.append("more than one .question div; use one file per question")
    body = wrappers[0] if wrappers else root

    subquestions = body.find("subquestion")
    labels = [chr(ord("a") + i) for i in range(len(subquestions))]
    if not subquestions:
        errors.append("no .subquestion divs")
    solutions = [s for soln in body.find("soln") for s in soln.find("subsoln")]
    if solutions and len(solutions) != len(subquestions):
        errors.append(f"{len(subquestions)} parts but {len(solutions)} .subsoln divs")

    notes: dict[str, list[str]] = {}
    for div in body.find("notes"):
        part = div.attrs.get("part", "").strip().lower()
        if part and part not in labels:
            errors.append(f"line {div.line}: notes for part {part!r}, which does not exist")
        notes.setdefault(part, []).append(div.full_text())

    atoms: dict[str, Atom] = {}
    for div in body.find("atom"):
        if atom := _parse_atom(div, set(labels), errors):
            if atom.key in atoms:
                errors.append(f"line {div.line}: atom {atom.label} appears twice in part {atom.part}")
            atoms[atom.key] = atom

    vector = _MARKS_VECTOR.search(text)
    by_position = [float(x) for x in vector.group(1).split(",") if x.strip()] if vector else []
    parts = []
    for i, (label, div) in enumerate(zip(labels, subquestions)):
        raw = div.full_text()
        tag = _MARKS_TAG.search(raw)
        own = tuple(a for a in atoms.values() if a.part == label)
        if tag and tag.group(1):
            marks = float(tag.group(1))
        elif i < len(by_position):
            marks = by_position[i]
        else:
            errors.append(f"line {div.line}: cannot tell how many marks part {label} is worth")
            continue
        total = sum(a.marks for a in own)
        if atoms and abs(total - marks) > 1e-9:
            errors.append(f"part {label} is worth {marks:g} but its atoms add to {total:g}")
        parts.append(Part(
            label=label, marks=marks, text=_MARKS_TAG.sub("", raw, count=1).strip(),
            solution=solutions[i].full_text() if i < len(solutions) else "",
            notes="\n\n".join(notes.get(label, [])), atoms=own,
        ))
    if errors:
        raise QuestionError("\n".join(errors))

    options = re.search(r"\bq:([\w-]+)", body.attrs.get("options", ""))
    stem = re.sub(r"```\{r\}\n(?:(?!```).*\n)*?#\|\s*include:\s*false\n(?:(?!```).*\n)*?```", "", body.text())
    return Question(id=options.group(1) if options else default_id, text=stem.strip(),
                    parts=tuple(parts), notes="\n\n".join(notes.get("", [])))


def load_question(path: Path) -> Question:
    try:
        return parse_question(path.read_text(encoding="utf-8"), path.stem)
    except QuestionError as exc:
        raise QuestionError(f"{path.name}:\n{exc}") from None
