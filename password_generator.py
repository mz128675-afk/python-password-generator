#!/usr/bin/env python3
"""Password Generator (CLI) — Mirza Zubair, Project #18

Generates strong passwords in the terminal, checks how strong a
password is, and can save generated passwords to a file.

Why `secrets` and not `random`?
    `random` is made for games and simulations — its output can be
    predicted. `secrets` uses the operating system's secure random
    source, which is what passwords need.

Every generated password is GUARANTEED to contain at least one
character from every character set you chose — a password is never
"all letters" just because the random draw was unlucky.

Strength is measured in bits of entropy:
    entropy = length x log2(size of character set)
More bits = harder to guess. 80+ bits is strong, 100+ is very strong.

Run it:
    python3 password_generator.py

Check the code works:
    python3 test_password_generator.py
"""

import math
import os
import secrets
import string

MIN_LENGTH = 4
MAX_LENGTH = 64
DEFAULT_LENGTH = 16
SAVE_FILE = "passwords.txt"

LOWER = string.ascii_lowercase          # a-z (26)
UPPER = string.ascii_uppercase          # A-Z (26)
DIGITS = string.digits                  # 0-9 (10)
SYMBOLS = "!@#$%^&*()-_=+[]{};:,.<>?/"   # 26 symbols
AMBIGUOUS = "l1IO0"                     # easy to misread: l, 1, I, O, 0


# ----------------------------------------------------------------------
# Pure logic — these functions do the real work and are covered by tests
# ----------------------------------------------------------------------

def build_charset(use_upper=True, use_lower=True, use_digits=True,
                  use_symbols=True, exclude_ambiguous=False):
    """Return (full charset, list of chosen sets).

    Each chosen set is returned separately too, so generate_password()
    can guarantee at least one character from every set.
    """
    sets = []
    if use_lower:
        sets.append(LOWER)
    if use_upper:
        sets.append(UPPER)
    if use_digits:
        sets.append(DIGITS)
    if use_symbols:
        sets.append(SYMBOLS)
    if not sets:                       # nothing chosen -> letters only
        sets = [LOWER]
    charset = "".join(sets)
    if exclude_ambiguous:
        charset = "".join(ch for ch in charset if ch not in AMBIGUOUS)
        sets = ["".join(ch for ch in s if ch not in AMBIGUOUS)
                for s in sets]
    return charset, sets


def generate_password(length=DEFAULT_LENGTH, use_upper=True,
                      use_lower=True, use_digits=True, use_symbols=True,
                      exclude_ambiguous=False):
    """Generate one password of `length` characters.

    Guarantees at least one character from every chosen set, then
    shuffles the result so the guaranteed characters are not always
    sitting at the front.
    """
    if length < MIN_LENGTH or length > MAX_LENGTH:
        raise ValueError(f"length must be {MIN_LENGTH}-{MAX_LENGTH}")
    charset, sets = build_charset(use_upper, use_lower, use_digits,
                                  use_symbols, exclude_ambiguous)
    if length < len(sets):
        raise ValueError(
            f"length {length} is too short for {len(sets)} chosen sets — "
            f"need at least {len(sets)} characters")
    # One guaranteed character from each chosen set ...
    chars = [secrets.choice(s) for s in sets]
    # ... then fill the rest from the whole charset ...
    chars += [secrets.choice(charset) for _ in range(length - len(chars))]
    # ... and shuffle, so the guaranteed characters are spread out.
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


def password_entropy(length, charset_size):
    """Bits of entropy: length x log2(charset size), rounded to 1 decimal."""
    if length <= 0 or charset_size <= 1:
        return 0.0
    return round(length * math.log2(charset_size), 1)


def strength_label(entropy):
    """Strength label for an entropy value (bits)."""
    if entropy < 28:
        return "Very Weak"
    if entropy < 36:
        return "Weak"
    if entropy < 60:
        return "Fair"
    if entropy < 80:
        return "Good"
    if entropy < 100:
        return "Strong"
    return "Very Strong"


def strength_bar(entropy, width=20):
    """A simple [####------] bar: full at 100 bits and above."""
    filled = min(width, int(entropy / 100 * width))
    return "[" + "#" * filled + "-" * (width - filled) + "]"


def analyse_password(password):
    """Analyse a password the user typed in.

    Returns a dictionary: length, which character classes it uses,
    the size of the character set an attacker would have to try,
    its entropy, its strength label, and tips to improve it.
    """
    classes = []
    charset_size = 0
    if any(ch.islower() for ch in password):
        classes.append("lowercase letters")
        charset_size += 26
    if any(ch.isupper() for ch in password):
        classes.append("UPPERCASE letters")
        charset_size += 26
    if any(ch.isdigit() for ch in password):
        classes.append("digits")
        charset_size += 10
    if any(ch in SYMBOLS for ch in password):
        classes.append("symbols")
        charset_size += len(SYMBOLS)
    other = [ch for ch in password
             if not ch.isalnum() and ch not in SYMBOLS]
    if other:
        classes.append("other characters")
        charset_size += len(set(other)) or 1

    entropy = password_entropy(len(password), charset_size)
    tips = []
    if len(password) < 8:
        tips.append("Make it at least 8 characters long — "
                    "12 or more is much better.")
    if "lowercase letters" not in classes:
        tips.append("Add some lowercase letters (a-z).")
    if "UPPERCASE letters" not in classes:
        tips.append("Add some UPPERCASE letters (A-Z).")
    if "digits" not in classes:
        tips.append("Add some digits (0-9).")
    if "symbols" not in classes:
        tips.append("Add some symbols (! @ # $ ...).")
    if len(set(password)) < len(password) / 2:
        tips.append("Too many repeated characters — use more variety.")
    if not tips:
        tips.append("Good password — keep it secret and don't reuse it "
                    "on other sites.")
    return {
        "length": len(password),
        "classes": classes,
        "charset_size": charset_size,
        "entropy": entropy,
        "label": strength_label(entropy),
        "tips": tips,
    }


# ----------------------------------------------------------------------
# Input helpers — wrong input is re-asked, the program never crashes
# ----------------------------------------------------------------------

def ask_int(prompt, minimum, maximum, default):
    """Ask for a whole number between minimum and maximum.

    Pressing Enter takes the default. Anything else that is not a
    number in range is re-asked with a clear message.
    """
    while True:
        answer = input(f"{prompt} [{default}]: ").strip()
        if answer == "":
            return default
        try:
            value = int(answer)
        except ValueError:
            print(f"  That is not a whole number — try again "
                  f"({minimum}-{maximum}).")
            continue
        if value < minimum or value > maximum:
            print(f"  Must be between {minimum} and {maximum} — try again.")
            continue
        return value


def ask_yes_no(prompt, default=True):
    """Ask a yes/no question. Enter takes the default (Y or N shown)."""
    hint = "Y/n" if default else "y/N"
    while True:
        answer = input(f"{prompt} ({hint}): ").strip().lower()
        if answer == "":
            return default
        if answer in ("y", "yes"):
            return True
        if answer in ("n", "no"):
            return False
        print("  Please answer y or n.")


def ask_password_options():
    """Ask which character sets to use and return them as a dictionary."""
    print("\nWhat should the password contain?")
    use_lower = ask_yes_no("  Lowercase letters (a-z)", True)
    use_upper = ask_yes_no("  UPPERCASE letters (A-Z)", True)
    use_digits = ask_yes_no("  Digits (0-9)", True)
    use_symbols = ask_yes_no("  Symbols (! @ # $ ...)", True)
    if not (use_lower or use_upper or use_digits or use_symbols):
        print("  Nothing chosen — using lowercase letters only.")
        use_lower = True
    exclude = ask_yes_no(
        "  Exclude confusing characters (l, 1, I, O, 0)", False)
    length = ask_int("  Length", MIN_LENGTH, MAX_LENGTH, DEFAULT_LENGTH)
    # Length must fit at least one character per chosen set.
    sets_chosen = sum([use_lower, use_upper, use_digits, use_symbols])
    while length < sets_chosen:
        print(f"  Length {length} is too short for {sets_chosen} chosen "
              f"sets — need at least {sets_chosen} characters.")
        length = ask_int("  Length", MIN_LENGTH, MAX_LENGTH,
                         max(DEFAULT_LENGTH, sets_chosen))
    return {
        "length": length,
        "use_upper": use_upper,
        "use_lower": use_lower,
        "use_digits": use_digits,
        "use_symbols": use_symbols,
        "exclude_ambiguous": exclude,
    }


def show_password(password, options):
    """Print a generated password with its strength."""
    charset, _ = build_charset(options["use_upper"], options["use_lower"],
                               options["use_digits"], options["use_symbols"],
                               options["exclude_ambiguous"])
    entropy = password_entropy(len(password), len(charset))
    label = strength_label(entropy)
    print()
    print(f"  Password:  {password}")
    print(f"  Length: {len(password)} characters | "
          f"Character set: {len(charset)} possible characters")
    print(f"  Strength: {label} ({entropy} bits of entropy) "
          f"{strength_bar(entropy)}")


def save_passwords(passwords, label):
    """Append generated passwords to passwords.txt (with a label)."""
    with open(SAVE_FILE, "a", encoding="utf-8") as f:
        for pw in passwords:
            f.write(f"{label}: {pw}\n")
    print(f"  Saved {len(passwords)} password(s) to {SAVE_FILE}.")


# ----------------------------------------------------------------------
# Menu actions
# ----------------------------------------------------------------------

def generate_one():
    print("\n--- Generate one password ---")
    options = ask_password_options()
    password = generate_password(**options)
    show_password(password, options)
    if ask_yes_no("\n  Save this password to passwords.txt?", False):
        label = input("  Label for it (e.g. Gmail): ").strip() or "password"
        save_passwords([password], label)


def generate_many():
    print("\n--- Generate several passwords ---")
    options = ask_password_options()
    count = ask_int("  How many passwords", 1, 20, 5)
    passwords = [generate_password(**options) for _ in range(count)]
    print()
    for i, pw in enumerate(passwords, 1):
        print(f"  {i}. {pw}")
    charset, _ = build_charset(options["use_upper"], options["use_lower"],
                               options["use_digits"], options["use_symbols"],
                               options["exclude_ambiguous"])
    entropy = password_entropy(options["length"], len(charset))
    print(f"\n  Each one: {strength_label(entropy)} "
          f"({entropy} bits of entropy)")
    if ask_yes_no("\n  Save these passwords to passwords.txt?", False):
        label = input("  Label for them (e.g. test accounts): ").strip() \
            or "password"
        save_passwords(passwords, label)


def check_strength():
    print("\n--- Check my password's strength ---")
    print("  (Typed passwords are NOT saved anywhere.)")
    password = input("  Type the password to check: ")
    if password == "":
        print("  Nothing typed — back to the menu.")
        return
    result = analyse_password(password)
    print()
    print(f"  Length: {result['length']} characters")
    print("  Uses: " + (", ".join(result["classes"])
                         if result["classes"] else "nothing?"))
    print(f"  Character set an attacker must try: "
          f"{result['charset_size']} characters")
    print(f"  Strength: {result['label']} ({result['entropy']} bits) "
          f"{strength_bar(result['entropy'])}")
    print("  Tips:")
    for tip in result["tips"]:
        print(f"    - {tip}")


def show_guide():
    print("""
  --- What makes a password strong? ---
  A password's strength is its ENTROPY — how many guesses an
  attacker needs on average. It depends on TWO things:

    1. LENGTH — every extra character multiplies the guesses.
       A 16-character password is far stronger than an 8-character
       one, even with the same character types.

    2. CHARACTER SET — more kinds of characters = more guesses.
       Lowercase only: 26 possibilities per character.
       Lower + UPPER + digits + symbols: 88 per character.

  Examples (same length, different sets):
    12 lowercase letters only  ->  56.4 bits  (Fair)
    12 letters + digits        ->  71.5 bits  (Good)
    12 letters + digits + symbols -> 77.5 bits (Good)
    16 letters + digits + symbols -> 103.4 bits (Very Strong)

  Rules that matter more than cleverness:
    - Use a DIFFERENT password for every site. If one leaks,
      the others stay safe.
    - Never reuse your email password anywhere else.
    - Length beats tricks: "correct horse battery staple"
      (4 random words) is stronger than "P@ssw0rd!".
    - A password manager remembers them for you — you only
      remember one master password.
    """)


def show_menu():
    print()
    print("=" * 50)
    print("  PASSWORD GENERATOR  —  Mirza Zubair")
    print("  Strong passwords, made in your terminal")
    print("=" * 50)
    print("  1. Generate one password")
    print("  2. Generate several passwords")
    print("  3. Check my password's strength")
    print("  4. What makes a password strong?")
    print("  0. Exit")
    print("-" * 50)


def main():
    print()
    print("Welcome to the Password Generator!")
    print("It makes strong passwords with Python's secure `secrets` module.")
    if os.path.exists(SAVE_FILE):
        print(f"(Note: {SAVE_FILE} already exists — new passwords "
              f"will be added to it.)")
    while True:
        show_menu()
        choice = input("Your choice (0-4): ").strip()
        if choice == "1":
            generate_one()
        elif choice == "2":
            generate_many()
        elif choice == "3":
            check_strength()
        elif choice == "4":
            show_guide()
        elif choice == "0":
            print("\nGoodbye — stay safe, and never share your passwords!")
            break
        else:
            print("  Please choose 0, 1, 2, 3 or 4.")


if __name__ == "__main__":
    main()
