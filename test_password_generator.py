#!/usr/bin/env python3
"""Quick checks for password_generator.py — run: python3 test_password_generator.py

Checks password length, guaranteed character sets, ambiguous-character
exclusion, entropy maths, strength labels, password analysis, and
that generated passwords are unique. Exits 0 only if every check passes.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from password_generator import (  # noqa: E402
    AMBIGUOUS,
    DIGITS,
    LOWER,
    SYMBOLS,
    UPPER,
    analyse_password,
    build_charset,
    generate_password,
    password_entropy,
    strength_label,
)

passed = 0
failed = 0


def check(description, actual, expected):
    global passed, failed
    if actual == expected:
        passed += 1
        print(f"  PASS  {description}")
    else:
        failed += 1
        print(f"  FAIL  {description} — got {actual!r}, expected {expected!r}")


def check_true(description, condition):
    global passed, failed
    if condition:
        passed += 1
        print(f"  PASS  {description}")
    else:
        failed += 1
        print(f"  FAIL  {description}")


def check_raises(description, function, *args, **kwargs):
    global passed, failed
    try:
        function(*args, **kwargs)
    except ValueError:
        passed += 1
        print(f"  PASS  {description}")
    else:
        failed += 1
        print(f"  FAIL  {description} — no error was raised")


print("1) Character sets — build_charset:")
charset, sets = build_charset()
check("all 4 sets -> 88 characters", len(charset), 88)
check("all 4 sets -> 4 sets returned", len(sets), 4)
charset, sets = build_charset(use_upper=False, use_digits=False,
                              use_symbols=False)
check("lowercase only -> 26 characters", len(charset), 26)
charset, _ = build_charset(exclude_ambiguous=True)
check("ambiguous excluded -> 83 characters", len(charset), 83)
check_true("ambiguous excluded -> no l, 1, I, O, 0 left",
            not any(ch in AMBIGUOUS for ch in charset))

print("2) Length — generate_password:")
for length in (4, 8, 12, 16, 32, 64):
    check(f"length {length} password is {length} long",
          len(generate_password(length)), length)
check_raises("length 3 rejected", generate_password, 3)
check_raises("length 65 rejected", generate_password, 65)

print("3) Guaranteed characters — 50 passwords, all 4 sets:")
ok = True
for _ in range(50):
    pw = generate_password(12)
    if not (any(c in LOWER for c in pw)
            and any(c in UPPER for c in pw)
            and any(c in DIGITS for c in pw)
            and any(c in SYMBOLS for c in pw)):
        ok = False
        break
check_true("every password has lower + UPPER + digit + symbol", ok)

print("4) One set only — 20 passwords, digits only:")
ok = True
for _ in range(20):
    pw = generate_password(10, use_upper=False, use_lower=False,
                           use_symbols=False)
    if not all(c in DIGITS for c in pw):
        ok = False
        break
check_true("digits-only passwords contain digits only", ok)

print("5) Ambiguous characters excluded — 50 passwords:")
ok = True
for _ in range(50):
    pw = generate_password(16, exclude_ambiguous=True)
    if any(c in AMBIGUOUS for c in pw):
        ok = False
        break
check_true("no l, 1, I, O, 0 in any password", ok)

print("6) Short length vs many sets:")
check_raises("length 3 with 4 sets rejected",
             generate_password, 3,
             use_upper=True, use_lower=True, use_digits=True,
             use_symbols=True)

print("7) Entropy maths — password_entropy:")
check("12 lowercase letters", password_entropy(12, 26), 56.4)
check("12 letters + digits (62)", password_entropy(12, 62), 71.5)
check("12 letters + digits + symbols (88)", password_entropy(12, 88),
      77.5)
check("16 letters + digits + symbols (88)", password_entropy(16, 88),
      103.4)
check("0 length -> 0 bits", password_entropy(0, 88), 0.0)
check("charset of 1 -> 0 bits", password_entropy(16, 1), 0.0)

print("8) Strength labels — every boundary:")
boundaries = [
    (0, "Very Weak"), (27.9, "Very Weak"), (28, "Weak"),
    (35.9, "Weak"), (36, "Fair"), (59.9, "Fair"), (60, "Good"),
    (79.9, "Good"), (80, "Strong"), (99.9, "Strong"),
    (100, "Very Strong"), (200, "Very Strong"),
]
for entropy, expected in boundaries:
    check(f"{entropy} bits -> {expected}",
          strength_label(entropy), expected)

print("9) Password analysis — analyse_password:")
weak = analyse_password("abc")
check("'abc' length", weak["length"], 3)
check("'abc' classes", weak["classes"], ["lowercase letters"])
check("'abc' charset size", weak["charset_size"], 26)
check("'abc' entropy", weak["entropy"], 14.1)
check("'abc' label", weak["label"], "Very Weak")
check_true("'abc' tips mention length",
            any("8 characters" in tip for tip in weak["tips"]))

strong = analyse_password("Abc123!@")
check("'Abc123!@' length", strong["length"], 8)
check("'Abc123!@' uses all 4 classes", len(strong["classes"]), 4)
check("'Abc123!@' charset size", strong["charset_size"], 88)
check("'Abc123!@' entropy", strong["entropy"], 51.7)
check("'Abc123!@' label", strong["label"], "Fair")
check_true("'Abc123!@' is 8 characters, so no length tip — "
            "it gets the good-password note",
            len(strong["tips"]) == 1
            and "Good password" in strong["tips"][0])

long_pw = analyse_password("Kx9#mQ2$vL8@nR5!pT")
check("20-char mixed password label", long_pw["label"], "Very Strong")
check_true("20-char mixed password has no improvement tips "
            "except the good-password note",
            len(long_pw["tips"]) == 1
            and "Good password" in long_pw["tips"][0])

print("10) Uniqueness — 20 generated passwords:")
passwords = [generate_password(16) for _ in range(20)]
check("all 20 passwords are different", len(set(passwords)), 20)

print()
print(f"{passed} checks passed, {failed} failed.")
sys.exit(1 if failed else 0)
