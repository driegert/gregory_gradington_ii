import pytest

from gg2.questions import QuestionError, parse_question

ATOM = ':::{.atom part="a" label="x" marks="1"}\nAccept fully: yes.\n:::\n'


def question(atoms=ATOM, parts=":::{.subquestion}\n**[1 mark]** Do it.\n:::\n", extra=""):
    return f':::::{{.question options="q:demo"}}\nStem text.\n\n{parts}\n{extra}\n{atoms}\n:::::\n'


def test_reads_everything():
    q = parse_question(question(
        parts=":::{.subquestion}\n**[1 mark]** First.\n:::\n:::{.subquestion}\n**[2 marks]** Second.\n:::\n",
        extra='::::{.soln .content-visible when-profile="solutions"}\nIntro.\n'
              ":::{.subsoln}\nS1\n:::\n:::{.subsoln}\nS2\n:::\n::::\n"
              ':::{.notes part="b"}\nFor b.\n:::\n:::{.notes}\nFor all.\n:::\n',
        atoms=ATOM + ':::{.atom part="b" label="y" marks="2" see="a"}\nFull: x.\nAccept partially (0.5): z.\n:::\n',
    ))
    assert (q.id, q.text, q.notes) == ("demo", "Stem text.", "For all.")
    assert [(p.label, p.marks, p.text, p.solution, p.notes) for p in q.parts] == [
        ("a", 1, "First.", "S1", ""), ("b", 2, "Second.", "S2", "For b.")]
    assert q.atoms["a/x"].levels == (0, 1) and q.atoms["a/x"].see == ("a",)
    assert q.atoms["b/y"].levels == (0, 0.5, 2) and q.atoms["b/y"].see == ("a", "b")


def test_marks_from_template_vector():
    parts = ":::{.subquestion}\n**[`r qi <- qi + 1; marks_q[qi]` marks]** Do it.\n:::\n"
    q = parse_question(question(parts=parts, extra="```{r}\n#| include: false\nmarks_q <- c(1)\n```\n"))
    assert q.parts[0].marks == 1 and q.parts[0].text == "Do it."
    assert q.text == "Stem text."


def test_fences_in_code_and_comments_are_ignored():
    chunk = "```{r}\n:::\n# <!-- not a comment\n```"
    q = parse_question(question(atoms=ATOM + "<!--\n" + ATOM.replace('"x"', '"old"') + "-->\n",
                                extra=f"::::{{.soln}}\n:::{{.subsoln}}\n{chunk}\nafter\n:::\n::::\n"))
    assert list(q.atoms) == ["a/x"]
    assert q.parts[0].solution == f"{chunk}\nafter"


@pytest.mark.parametrize("change, message", [
    (('label="x"', ""), "needs a label"),
    (('part="a"', 'part="c"'), "not a part"),
    (('marks="1"', 'marks="one"'), "not a positive number"),
    (('marks="1"', 'marks="2"'), "atoms add to 2"),
    (('marks="1"', 'marks="1" see="q"'), "see='q'"),
    (("Accept fully: yes.", ""), "no criterion"),
    (("yes.", "yes.\nAccept partially: some."), "needs its mark"),
    (("yes.", "yes.\nAccept partially (1.5): some."), "not between"),
    ((ATOM, ATOM + ATOM), "appears twice"),
    (("yes.\n:::", "yes.\n"), "never closed"),
])
def test_authoring_mistakes_are_errors(change, message):
    with pytest.raises(QuestionError, match=message):
        parse_question(question(atoms=ATOM.replace(*change)))


def test_all_mistakes_reported_together_with_lines():
    with pytest.raises(QuestionError) as exc:
        parse_question(question(atoms=ATOM.replace('label="x"', "") + ATOM.replace('part="a"', 'part="z"')))
    assert "needs a label" in str(exc.value) and "'z'" in str(exc.value) and "line " in str(exc.value)
