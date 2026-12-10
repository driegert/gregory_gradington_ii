# Gregory Gradington II — agent reference

Atom-based grader for Quarto (`.qmd`) statistics assignments using local LLMs. This repository is intended to be public. See [README.md](README.md).

## Hard rules

- **Student work is local-only.** Any call that carries student content must pass `gg2.config.assert_local_host()` first. Do not add a code path that sends student content to a cloud provider, and do not weaken the check to substring or prefix matching.
- **Instructor material may go to cloud models** (questions, reference solutions, rubrics, atoms) for authoring. Keep that client separate from the grading client so it cannot be handed student content.
- **Nothing private in the tree.** No machine names, private paths, API keys, course rosters, student names/IDs/emails, or student text — in code, tests, fixtures, docs, comments or commit messages. Hosts and paths come from `.env` (git-ignored); examples use invented names.
- **No data in the repo.** `GG_DATA_DIR` must resolve outside the repository; `Settings` refuses otherwise. Test fixtures are synthetic.
- **Don't read student data yourself.** If it needs investigating, use a script that prints only counts/scores, or a local model briefed to report without PII or verbatim student text.
- Before any commit, check the staged diff for the items above.

## Design

- **Atoms only.** An atom is one separable marking decision (`:::{.atom part="a" label="..." marks="N"}` in the instructor question file). One focused model call per atom; results aggregate deterministically, capped at the part's marks. A failed call is an unresolved result, not an exception and not a zero: it leaves the part's total unfinalised and goes to instructor review. Call them "atoms".
- **Two graders, arbiter on disagreement.** Each atom is marked independently by two models; a third is consulted only when they differ.
- **Random-sample verifier** reports an error rate per atom. A high rate usually means the atom is badly written.
- **Part location by model**, returning verbatim quotes or line ranges that are checked deterministically against the student's file.
- **Inputs:** markdown of the rendered PDF (evaluated output) for correctness atoms; page images for presentation atoms.
- **Learning loop:** instructor corrections become a regression set. Fix bad grading by editing the atom, then re-run the set.
- **Storage:** SQLite only, under `GG_DATA_DIR`.
- **Order of work:** test bench first, UI second. Design questions are settled by experiment on the bench.

## Commands

```bash
uv sync
uv run pytest
```

Python tooling is `uv` only.
