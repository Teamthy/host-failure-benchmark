# Contributing

`CONTRIBUTION.md` is a different file. It is the authors' record of who wrote and proposed what. This file is for anyone else who wants to report a problem or propose a change.

## Report a run that should have failed

The most useful report is a counterexample: a run that `verify.py` accepts and should refuse. Open an issue with:

- the commit you ran,
- the change you made to the artifacts, as a short script or exact steps,
- what `verify.py` printed, and what you think it should have printed.

Counterexamples that hold are added to `audit/regressions.py` as a named mode, so they are caught from then on.

## Report a wrong claim

If the README or `TECHNICAL-NOTE.md` claims more than the code shows, open an issue that quotes the sentence and says what the code does.

## Propose a change

Before you open a pull request, run:

```
python check_all.py
```

Rules for a change:

- Standard library only, Python 3.9 or newer, no network beyond loopback.
- A new check is written as a claim paired with the counterclaim that would refute it, and comes with a mutation in `challenge.py` or `audit/regressions.py` that it has to catch.
- `example/run/` and the files under `audit/evidence/` and `review/` are published records. Do not edit them. If a change alters what a run writes, say so in the pull request and regenerate `example/run/` in its own commit.
- Report real results only.
