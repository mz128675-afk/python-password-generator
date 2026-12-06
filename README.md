# Python Password Generator (CLI)

A terminal program that creates strong passwords, checks how strong a
password is, and explains what makes a password strong — using Python's
secure `secrets` module, not `random`.

## Features

- **Generate one password** — length 4–64 (default 16), choose which
  character sets to use: lowercase, UPPERCASE, digits, symbols
- **Generate several passwords** — 1–20 at once, all different
- **Guaranteed character coverage** — every generated password contains
  at least one character from each set you chose (never "all letters"
  by bad luck)
- **Exclude confusing characters** — option to leave out `l 1 I O 0`,
  which are easy to misread
- **Strength meter** — every password is shown with its entropy in
  bits and a label: Very Weak / Weak / Fair / Good / Strong / Very
  Strong, plus a `[####------]` bar
- **Check my password's strength** — type any password and see its
  length, the character classes it uses, its entropy, and tips to
  improve it (typed passwords are never saved)
- **What makes a password strong?** — a plain-English guide to entropy,
  length vs character set, and the rules that matter
- **Save to file** — optionally append generated passwords to
  `passwords.txt` with a label (e.g. `Gmail: ...`)
- **Validation on every input** — wrong menu choice, non-number length,
  out-of-range length or a bad y/n answer is re-asked, never crashes

## Why `secrets` and not `random`?

`random` is made for games and simulations — its output can be
predicted if someone knows how it started. `secrets` uses the
operating system's secure random source, which is what passwords need.

## Strength = entropy

Entropy is measured in bits: `length × log₂(size of character set)`.
More bits = harder to guess.

| Password | Entropy | Strength |
|----------|---------|----------|
| 12 lowercase letters only | 56.4 bits | Fair |
| 12 letters + digits | 71.5 bits | Good |
| 12 letters + digits + symbols | 77.5 bits | Good |
| 16 letters + digits + symbols | 103.4 bits | Very Strong |

## Tech used

- Python 3 — standard library only (`secrets`, `math`, `string`, `os`),
  no extra packages to install
- Functions, lists, dictionaries, loops and conditionals

## How to run

```bash
python3 password_generator.py
```

Pick from the menu: 1 to generate one password, 2 for several at once,
3 to check a password you already have, 4 to learn what makes a
password strong.

To check the code works:

```bash
python3 test_password_generator.py
```

## Sample run

A 16-character password with all four character sets is
**Very Strong — 103.4 bits of entropy**. Full terminal output is in
[`sample_run.txt`](sample_run.txt).

```
$ python3 password_generator.py

Welcome to the Password Generator!
It makes strong passwords with Python's secure `secrets` module.

  1. Generate one password
  2. Generate several passwords
  3. Check my password's strength
  4. What makes a password strong?
  0. Exit

--- Generate one password ---
  Password:  <generated, e.g. k7#Qm9$vX2@nR5!>
  Length: 16 characters | Character set: 88 possible characters
  Strength: Very Strong (103.4 bits of entropy) [####################]

--- Check my password's strength ---
  Type the password to check: abc123
  Length: 6 characters
  Uses: lowercase letters, digits
  Strength: Weak (31.0 bits) [######--------------]
  Tips:
    - Make it at least 8 characters long — 12 or more is much better.
    - Add some UPPERCASE letters (A-Z).
    - Add some symbols (! @ # $ ...).
```

## Files

| File | What it is |
|------|-----------|
| `password_generator.py` | The program — menu, generation, strength meter, checker, guide |
| `sample_run.txt` | Real terminal output of a full sample run |
| `test_password_generator.py` | 50 checks: length, guaranteed sets, entropy maths, labels, analysis |
| `README.md` | This file |
