"""strength.py: rates a password the way an attacker would try to guess it.

Done for you: loading the practice files, spotting common words, keyboard rows, repeats, years and
breached passwords, turning bits into a time, and analyse(), which puts every step together.
Yours: TODO 1 to TODO 6. Run "python check.py" after each one.
"""
from __future__ import annotations

import math
from dataclasses import dataclass, field
from pathlib import Path

DATA = Path(__file__).resolve().parent / 'data'

POLICY = {
    'min_length': 12,          # characters
    'need_lower': True,        # a to z
    'need_upper': True,        # A to Z
    'need_digit': True,        # 0 to 9
    'need_symbol': True,       # anything else, such as ! # @ or a space
    'passphrase_length': 20,   # a password this long does not need the four kinds above
}

# Guesses a second: offline is about one graphics card against a fast hash such as MD5; online is a login
# form that locks the account for 15 minutes after 5 wrong tries (20 tries an hour).
RATES = {'offline': 1e11, 'online': 20 / 3600}

CLASSES = [(80, 'Exceptional'), (60, 'Strong'), (40, 'Moderate'), (0, 'Weak')]


@dataclass
class Match:
    """One part of a password and how many guesses that part costs an attacker."""
    start: int                 # index of its first character
    end: int                   # index just after its last character, as in password[start:end]
    kind: str                  # word, sequence, repeat, keyboard, year, breached or brute force
    guesses: float
    detail: str = ''           # for example 'swapped' when a word had look-alike symbols in it


@dataclass
class Report:
    """What analyse() found. It never keeps the password itself."""
    length: int
    charset_bits: float
    bits: float
    strength: str
    breached: bool
    problems: list[str]
    parts: list[Match]
    advice: list[str] = field(default_factory=list)


# ------------------------------------------------------------------------------ practice files (done)
def _lines(path: Path) -> list[str]:
    return [line.strip() for line in path.read_text(encoding='utf-8').splitlines()
            if line.strip() and not line.startswith('#')]


def load_ranked(path: Path) -> dict[str, int]:
    """{entry: rank}: the first line is rank 1, the most likely guess."""
    ranked: dict[str, int] = {}
    for rank, entry in enumerate(_lines(path), 1):
        ranked.setdefault(entry, rank)
    return ranked


WORDS = load_ranked(DATA / 'common-words.txt')
BREACHED = load_ranked(DATA / 'breached-sample.txt')


def char_kind(ch: str) -> tuple[str, int]:
    """The kind of one character and how many characters that kind has."""
    if 'a' <= ch <= 'z':
        return 'lower', 26
    if 'A' <= ch <= 'Z':
        return 'upper', 26
    if '0' <= ch <= '9':
        return 'digit', 10
    if ' ' <= ch <= '~':
        return 'symbol', 33
    return 'other', 100        # letters and signs beyond plain ASCII, such as é or ₹


# ------------------------------------------------------------------------------ TODO 1: the policy
def check_policy(password: str, username: str = '', policy: dict = POLICY) -> list[str]:
    """Every rule the password breaks, as advice a person can act on. An empty list means it meets the
    policy. A password of policy['passphrase_length'] characters or more skips the four kinds."""
    problems: list[str] = []
    minimum = int(policy.get('min_length', 12))
    passphrase_length = int(policy.get('passphrase_length', 20))

    if len(password) < minimum:
        problems.append(f'Use at least {minimum} characters.')

    if username and username.casefold() in password.casefold():
        problems.append('Do not include your user name.')

    # Long passphrases are allowed to use words without forced character mixes.
    if len(password) < passphrase_length:
        kinds = {char_kind(ch)[0] for ch in password}
        if policy.get('need_lower', False) and 'lower' not in kinds:
            problems.append('Add a lowercase letter.')
        if policy.get('need_upper', False) and 'upper' not in kinds:
            problems.append('Add an uppercase letter.')
        if policy.get('need_digit', False) and 'digit' not in kinds:
            problems.append('Add a digit.')
        if policy.get('need_symbol', False) and not kinds.intersection({'symbol', 'other'}):
            problems.append('Add a special character or space.')

    return problems


# ------------------------------------------------------------------------------ TODO 2: the naive estimate

def charset_bits(password: str) -> float:
    if not password:
        return 0.0

    pool = 0

    kinds = {char_kind(ch)[0] for ch in password}

    if 'lower' in kinds:
        pool += 26

    if 'upper' in kinds:
        pool += 26

    if 'digit' in kinds:
        pool += 10

    if 'symbol' in kinds:
        pool += 33

    if 'other' in kinds:
        pool += 100

    return len(password) * math.log2(pool)



# ------------------------------------------------------------------------------ patterns (done)
LEET = {'4': 'a', '@': 'a', '8': 'b', '3': 'e', '6': 'g', '1': 'il', '!': 'i', '0': 'o', '$': 's', '5': 's',
        '7': 't', '+': 't', '2': 'z'}
KEY_ROWS = ['`1234567890-=', 'qwertyuiop[]\\', "asdfghjkl;'", 'zxcvbnm,./']


def _plain_forms(piece: str) -> list[str]:
    """piece in lowercase with look-alike symbols turned back into letters ('1' can be i or l)."""
    forms = ['']
    for ch in piece.lower():
        options = LEET.get(ch, ch)
        forms = [f + o for f in forms for o in options][:16]
    return forms


def _case_variants(piece: str) -> int:
    upper = sum(ch.isupper() for ch in piece)
    if upper == 0:
        return 1
    if upper == len(piece) or (upper == 1 and piece[0].isupper()):
        return 2
    return min(2 ** upper, 1024)


def find_words(password: str, words: dict[str, int] = WORDS) -> list[Match]:
    """Common words anywhere in the password, in any case, with look-alike symbols such as @ for a."""
    found = []
    for i in range(len(password)):
        for j in range(i + 3, len(password) + 1):
            piece = password[i:j]
            for form in _plain_forms(piece):
                if form in words:
                    swapped = sum(ch.lower() not in 'abcdefghijklmnopqrstuvwxyz' for ch in piece)
                    guesses = words[form] * _case_variants(piece) * 2 ** min(swapped, 4)
                    found.append(Match(i, j, 'word', guesses, 'swapped' if swapped else ''))
                    break
    return found


def find_keyboard(password: str) -> list[Match]:
    """Four or more neighbouring keys from one row, either way: qwer, poiu, asdf, 7890."""
    found, low = [], password.lower()
    for i in range(len(low)):
        best = 0
        for row in KEY_ROWS:
            for line in (row, row[::-1]):
                j = i
                while j < len(low) and low[i:j + 1] in line:
                    j += 1
                best = max(best, j - i)
        if best >= 4:
            found.append(Match(i, i + best, 'keyboard', 100 * best))
    return found


def find_repeats(password: str) -> list[Match]:
    """One character three or more times in a row: aaa, 1111, !!!."""
    found, i = [], 0
    while i < len(password):
        j = i
        while j < len(password) and password[j] == password[i]:
            j += 1
        if j - i >= 3:
            found.append(Match(i, j, 'repeat', char_kind(password[i])[1] * (j - i)))
        i = j
    return found


def find_years(password: str) -> list[Match]:
    """Four digits that read as a year from 1900 to 2039."""
    return [Match(i, i + 4, 'year', 140) for i in range(len(password) - 3)
            if password[i:i + 4].isdigit() and 1900 <= int(password[i:i + 4]) <= 2039]


# ------------------------------------------------------------------------------ TODO 3: sequences
def find_sequences(password: str) -> list[Match]:
    """Runs of three or more characters that go up or down by one each time, inside one kind: abc, 4321,
    XYZ. A run that starts at a, z, 0, 1 or 9 (or A, Z) has 4 likely starts; other digits 10, other
    letters 26. guesses = starts x length, doubled for a run that goes down. The last character of one
    run may start the next: 1234321 holds 1234 and 4321."""
    found: list[Match] = []
    i = 0
    while i < len(password) - 2:
        first = password[i]
        kind, _ = char_kind(first)
        if kind not in {'lower', 'upper', 'digit'}:
            i += 1
            continue

        # Only compare characters from the same alphabet/digit set.
        direction = 0
        j = i + 1
        if j < len(password):
            next_kind, _ = char_kind(password[j])
            delta = ord(password[j]) - ord(first)
            if next_kind == kind and abs(delta) == 1:
                direction = delta

        if direction == 0:
            i += 1
            continue

        j = i + 2
        while j < len(password):
            current_kind, _ = char_kind(password[j])
            previous_delta = ord(password[j]) - ord(password[j - 1])
            if current_kind != kind or previous_delta != direction:
                break
            j += 1

        run_length = j - i
        if run_length >= 3:
            boundary_starts = {
                'lower': {'a', 'z'},
                'upper': {'A', 'Z'},
                'digit': {'0', '1', '9'},
            }[kind]
            starts = 4 if first in boundary_starts else (10 if kind == 'digit' else 26)
            guesses = starts * run_length * (2 if direction < 0 else 1)
            found.append(Match(i, j, 'sequence', guesses))
            # Keep the final character available to begin an overlapping run.
            i = j - 1
        else:
            i += 1

    return found


def all_matches(password: str) -> list[Match]:
    found = find_words(password) + find_keyboard(password) + find_repeats(password) + find_years(password)
    found += find_sequences(password)
    if password in BREACHED:
        found.append(Match(0, len(password), 'breached', BREACHED[password]))
    return found


# ------------------------------------------------------------------------------ TODO 4: the cheapest cover
def cheapest_cover(password: str, matches: list[Match]) -> tuple[float, list[Match]]:
    """The cheapest way to guess the whole password: a chain of matches and single characters (each
    costs char_kind()[1] guesses, as "brute force") from the first character to the last.
    Returns (bits, parts): bits = log2 of the total guesses (the product of the parts' guesses), and the
    parts in order. Join neighbouring brute-force characters into one part."""
    if not password:
        return 0.0, []

    # Dynamic programming: best[i] is the lowest log2 guess cost for password[i:].
    n = len(password)
    best = [float('inf')] * (n + 1)
    choice: list[Match | None] = [None] * n
    best[n] = 0.0
    matches_at: dict[int, list[Match]] = {}
    for match in matches:
        if 0 <= match.start < match.end <= n and match.guesses > 0:
            matches_at.setdefault(match.start, []).append(match)

    for i in range(n - 1, -1, -1):
        # Default option: guess this one character by brute force.
        _, pool = char_kind(password[i])
        best[i] = math.log2(pool) + best[i + 1]
        choice[i] = Match(i, i + 1, 'brute force', pool)

        for match in matches_at.get(i, []):
            cost = math.log2(match.guesses) + best[match.end]
            if cost < best[i]:
                best[i] = cost
                choice[i] = match

    parts: list[Match] = []
    i = 0
    while i < n:
        part = choice[i]
        assert part is not None
        if part.kind == 'brute force' and parts and parts[-1].kind == 'brute force':
            previous = parts[-1]
            parts[-1] = Match(previous.start, part.end, 'brute force',
                              previous.guesses * part.guesses)
        else:
            parts.append(part)
        i = part.end

    return best[0], parts


# ------------------------------------------------------------------------------ TODO 5: the strength class
def classify(bits: float, breached: bool = False) -> str:
    """Weak below 40 bits, Moderate from 40, Strong from 60, Exceptional from 80 (see CLASSES).
    A password on the breach list is always Weak, whatever its bits."""
    if breached:
        return 'Weak'
    for threshold, name in CLASSES:
        if bits >= threshold:
            return name
    return 'Weak'


# ------------------------------------------------------------------------------ TODO 6: advice
def advice(report: Report) -> list[str]:
    """At most four pieces of advice, the most important first:
      1. on the breach list;  2. shorter than POLICY['min_length'];
      3. only for a Weak or Moderate password, one line for each kind of pattern in its parts (common
         words only when they make up half the password or more, and a line for look-alike swaps);
      4. nothing so far: praise for Strong or Exceptional, otherwise a nudge to make it longer.
    Never put the password, or any piece of it, in the advice."""
    tips: list[str] = []

    if report.breached:
        tips.append('This credential appears on the breach list. Replace it with a new, unique one.')

    minimum = int(POLICY['min_length'])
    if report.length < minimum:
        missing = minimum - report.length
        tips.append(f'add {missing} more character' + ('s' if missing != 1 else '') +
                    f' to reach the {minimum}-character minimum.')

    if report.strength in {'Weak', 'Moderate'}:
        kinds = {part.kind for part in report.parts}
        if 'word' in kinds and any(
            part.kind == 'word' and (part.end - part.start) * 2 >= report.length
            for part in report.parts
        ):
            tips.append('Avoid common words; use a longer, less predictable passphrase.')
        if any(part.kind == 'word' and part.detail == 'swapped' for part in report.parts):
            tips.append('Do not rely on look-alike symbol substitutions.')
        if 'year' in kinds:
            tips.append('Avoid years and other predictable date patterns.')
        if 'sequence' in kinds:
            tips.append('Avoid alphabetic or numeric sequences.')
        if 'keyboard' in kinds:
            tips.append('Avoid neighbouring keyboard-key patterns.')
        if 'repeat' in kinds:
            tips.append('Avoid repeated characters.')
        if 'brute force' not in kinds and not tips:
            tips.append('Use a longer, unique passphrase that is not based on familiar patterns.')

    if not tips:
        if report.strength in {'Strong', 'Exceptional'}:
            tips.append('Good work: this is a strong, hard-to-guess credential.')
        else:
            tips.append('Make it longer and less predictable to improve its strength.')

    return tips[:4]


# ------------------------------------------------------------------------------ putting it together (done)
def time_to_guess(bits: float, rate: float) -> str:
    """How long trying 2**bits guesses takes at rate guesses a second, in plain words."""
    seconds = 2 ** min(bits, 200) / rate
    for size, unit in [(31_557_600 * 1e6, None), (31_557_600, 'year'), (86_400, 'day'), (3_600, 'hour'),
                       (60, 'minute'), (1, 'second')]:
        if seconds >= size:
            if unit is None:
                return 'over a million years'
            count = round(seconds / size)
            return f'{count:,} {unit}{"s" if count != 1 else ""}'
    return 'instantly'


def analyse(password: str, username: str = '') -> Report:
    breached = password in BREACHED
    bits, parts = cheapest_cover(password, all_matches(password))
    naive = charset_bits(password)
    bits = min(bits, naive)
    report = Report(len(password), naive, bits, classify(bits, breached), breached,
                    check_policy(password, username), parts)
    report.advice = advice(report)
    return report
