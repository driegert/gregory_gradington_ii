# Gregory Gradington II

Grades Quarto (`.qmd`) statistics assignments with local LLMs, one **atom** at a time. An atom is a single separable marking decision written by the instructor; each gets its own focused model call, and results are combined deterministically.

Status: early. The current work is a test bench for comparing graders; there is no UI yet.

## Principles

- **Student work stays local.** It is only ever sent to hosts on an explicit allowlist. Instructor material (questions, solutions, rubrics) may be sent to a cloud model for drafting atoms; that path never receives student work.
- **No data in the repository.** The data directory is set by configuration and must be outside the repo.
- **Measured, not assumed.** Grader choices are settled on the bench, against instructor-labelled verdicts.

## Setup

```bash
uv sync
cp .env.example .env   # then edit
git config core.hooksPath hooks   # privacy scan on every commit and push
mkdir -p ~/.config/gg2 && touch ~/.config/gg2/privacy.conf   # your private patterns; see scripts/privacy_scan.py
uv run pytest
```

## Bench

`bench/` holds invented questions and answers with planted mistakes, so the correct mark for every atom is known in advance. Each mistake lists the marks it should cost; every other atom must still earn full marks. The format is described in `src/gg2/bench/planted.py`.

MIT licensed.
