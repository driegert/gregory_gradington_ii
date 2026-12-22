"""Invented answers with known mistakes, so the right marks are known in advance.

A case set is a directory holding

    question.qmd    the question and its atoms
    answer.qmd      an invented answer that earns every mark
    mistakes.toml   edits to that answer, each with the marks it should cost

Each mistake replaces text that occurs exactly once in the answer. Atoms it
does not list must still earn full marks, so over-penalising shows up too.
"""

from __future__ import annotations

import tomllib
from dataclasses import dataclass
from pathlib import Path

from gg2.questions import Question, load_question


@dataclass(frozen=True)
class Case:
    name: str
    answer: str
    expected: dict[str, float]  # atom key ("a/axis-labels") -> correct mark
    why: str = ""


def load_cases(directory: Path) -> tuple[Question, list[Case]]:
    question = load_question(directory / "question.qmd")
    correct = (directory / "answer.qmd").read_text(encoding="utf-8")
    full = {key: atom.marks for key, atom in question.atoms.items()}
    cases = [Case("correct", correct, full)]
    mistakes = tomllib.loads((directory / "mistakes.toml").read_text(encoding="utf-8"))
    for name, spec in mistakes.items():
        answer = correct
        for edit in spec["edits"]:
            if (count := answer.count(edit["find"])) != 1:
                raise ValueError(f"{name}: text to replace occurs {count} times, not once: {edit['find']!r}")
            answer = answer.replace(edit["find"], edit["replace"])
        for key, mark in spec["marks"].items():
            if key not in full:
                raise ValueError(f"{name}: no atom {key!r}")
            if mark not in question.atoms[key].levels:
                raise ValueError(f"{name}: {key} cannot be given {mark:g}")
        cases.append(Case(name, answer, full | spec["marks"], spec["why"]))
    return question, cases
