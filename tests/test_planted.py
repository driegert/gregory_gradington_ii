from pathlib import Path

import pytest

from gg2.bench.planted import load_cases

BENCH = Path(__file__).resolve().parents[1] / "bench"


@pytest.mark.parametrize("directory", sorted(p.parent for p in BENCH.glob("*/question.qmd")), ids=lambda p: p.name)
def test_case_sets_load(directory):
    question, cases = load_cases(directory)
    assert cases[0].expected == {k: a.marks for k, a in question.atoms.items()}
    for case in cases[1:]:
        assert case.answer != cases[0].answer and case.why
        assert sum(case.expected.values()) < sum(cases[0].expected.values())


def test_every_atom_is_failed_by_some_mistake():
    question, cases = load_cases(BENCH / "one_sample_mean")
    failed = {k for c in cases for k, mark in c.expected.items() if mark < question.atoms[k].marks}
    assert set(question.atoms) - failed == set()


def test_bad_edits_are_refused(tmp_path):
    source = BENCH / "one_sample_mean"
    for name in ("question.qmd", "answer.qmd"):
        (tmp_path / name).write_text((source / name).read_text())
    for spec, message in (
        ('edits = [{ find = "nowhere in it", replace = "" }]\nmarks = {}', "0 times"),
        ('edits = []\nmarks = { "a/nope" = 0 }', "no atom"),
        ('edits = []\nmarks = { "a/figure-caption" = 0.5 }', "cannot be given"),
    ):
        (tmp_path / "mistakes.toml").write_text(f'[m]\nwhy = "w"\n{spec}\n')
        with pytest.raises(ValueError, match=message):
            load_cases(tmp_path)
