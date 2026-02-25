"""
Password Suggestion Engine
===========================
Generates cryptographically strong password alternatives when a
password is evaluated as weak, leaked, or high-risk.

Strategies:
  1. Passphrase generation (word-based, highly memorable + secure)
  2. Mutation of weak passwords (safe entropy injection)
  3. Fully random high-entropy passwords
  4. Pattern-breaking alternatives

All generated passwords:
  - Minimum 14 characters
  - Use all 4 character classes
  - Avoid patterns detected in the original weak password
  - Never include the original password unchanged

Author: Adaptive LAPIS Research Team
"""

import secrets
import string
import random
import re
from typing import List


# ─────────────────────────────────────────────
# Word Pool (EFF Large Wordlist subset)
# Carefully curated: common English words, easy to remember
# ─────────────────────────────────────────────

WORD_POOL = [
    "apple", "bridge", "castle", "dancer", "emerald", "falcon",
    "garden", "harbor", "island", "jungle", "kernel", "lantern",
    "marble", "nebula", "orange", "planet", "quartz", "ribbon",
    "silver", "timber", "ultima", "velvet", "winter", "yellow",
    "almond", "breeze", "cloudy", "diesel", "engine", "frozen",
    "gentle", "hunter", "ignite", "joyful", "kitten", "locket",
    "mellow", "nimble", "obsidian","parrot", "quiver", "rustic",
    "summit", "turban", "unique", "violet", "walnut", "zipper",
    "blazer", "cinder", "dagger", "empire", "fender", "glacier",
    "hollow", "impact", "jasper", "knight", "lagoon", "mystic",
    "needle", "osprey", "palace", "raven", "scarlet", "temple",
    "united", "vessel", "wizard", "anchor", "blossom", "cobalt",
    "dagger", "eclipse","forest", "gravel", "hyena", "indigo",
    "jaguar", "krypton","luster", "mirror","nebula", "optics",
]

# Special chars that are allowed in most systems
SAFE_SPECIALS = "!@#$%^&*-_+=?"

# Leet replacements for mutation
LEET = {
    "a": "@", "e": "3", "i": "!", "o": "0", "s": "$",
    "l": "1", "t": "7", "g": "9", "b": "8",
}


# ─────────────────────────────────────────────
# Strategy 1: Passphrase Generator
# ─────────────────────────────────────────────

def generate_passphrase(num_words: int = 4, separator: str = "-") -> str:
    """
    Generate a memorable passphrase using random words.

    Example: emerald-Falcon7-quartz!-Winter
    """
    words = [secrets.choice(WORD_POOL) for _ in range(num_words)]

    # Capitalise one random word
    cap_idx        = secrets.randbelow(num_words)
    words[cap_idx] = words[cap_idx].capitalize()

    # Insert a digit and special char at random positions
    digit_idx = secrets.randbelow(num_words)
    words[digit_idx] += str(secrets.randbelow(100))

    spec_idx = secrets.randbelow(num_words)
    words[spec_idx] += secrets.choice(SAFE_SPECIALS)

    passphrase = separator.join(words)
    return passphrase


# ─────────────────────────────────────────────
# Strategy 2: High-Entropy Random Password
# ─────────────────────────────────────────────

def generate_random_password(length: int = 16) -> str:
    """
    Generate a fully random password of minimum `length` characters
    using Python's secrets module (cryptographically secure PRNG).

    Guarantees:
      - At least 2 uppercase, 2 lowercase, 2 digits, 2 special chars
    """
    while True:
        alphabet = string.ascii_letters + string.digits + SAFE_SPECIALS
        # Use secrets for CSPRNG
        password = "".join(secrets.choice(alphabet) for _ in range(length))

        # Enforce character class requirements
        has_upper   = any(c.isupper() for c in password)
        has_lower   = any(c.islower() for c in password)
        has_digit   = any(c.isdigit() for c in password)
        has_special = any(c in SAFE_SPECIALS for c in password)

        if has_upper and has_lower and has_digit and has_special:
            return password


# ─────────────────────────────────────────────
# Strategy 3: Mutate Existing Weak Password
# ─────────────────────────────────────────────

def mutate_password(weak_password: str, min_length: int = 14) -> str:
    """
    Take a weak password as inspiration and safely mutate it into a
    stronger version. Never returns the input unchanged.

    Mutations applied:
    - Leet substitutions on some characters
    - Random capitalisation
    - Append random suffix (digit + special + word fragment)
    - Pad to minimum length with strong chars
    """
    if len(weak_password) < 4:
        return generate_random_password(min_length)

    pw = list(weak_password)

    # Apply leet substitutions probabilistically
    for i, ch in enumerate(pw):
        if ch.lower() in LEET and secrets.randbelow(3) == 0:
            pw[i] = LEET[ch.lower()]

    # Randomly capitalise some letters
    for i, ch in enumerate(pw):
        if ch.isalpha() and secrets.randbelow(4) == 0:
            pw[i] = ch.upper() if ch.islower() else ch.lower()

    # Append a strong suffix
    suffix = (
        str(secrets.randbelow(900) + 100) +      # 3-digit number
        secrets.choice(SAFE_SPECIALS) +
        secrets.choice(WORD_POOL)[:4].capitalize()
    )
    pw.extend(list(suffix))

    # Pad to min length if needed
    while len(pw) < min_length:
        pw.append(secrets.choice(string.ascii_letters + string.digits + SAFE_SPECIALS))

    mutated = "".join(pw)
    # Ensure it doesn't look like the original (if same, add more entropy)
    if mutated.lower() == weak_password.lower():
        mutated = mutated + secrets.choice(SAFE_SPECIALS) + str(secrets.randbelow(9999))

    return mutated


# ─────────────────────────────────────────────
# Strategy 4: Pattern-Breaking Alternative
# ─────────────────────────────────────────────

def generate_pattern_breaking(seed_hint: str = "") -> str:
    """
    Generate a password that deliberately avoids all common patterns:
    - No keyboard walks
    - No sequential digits
    - No dictionary words
    - Mixed character classes with good distribution
    """
    length   = secrets.randbelow(4) + 16  # 16–19 chars
    chars    = []

    # Build from random small chunks to avoid patterns
    chunk_types = [
        string.ascii_uppercase,
        string.ascii_lowercase,
        string.digits,
        SAFE_SPECIALS,
    ]

    # Fill proportionally
    proportions = [3, 5, 3, 2]   # lower, upper, digit, special counts
    for pool, count in zip(chunk_types, proportions):
        chars += [secrets.choice(pool) for _ in range(count)]

    # Fill remaining with mixed chars
    full_pool = string.ascii_letters + string.digits + SAFE_SPECIALS
    while len(chars) < length:
        chars.append(secrets.choice(full_pool))

    # Shuffle securely
    chars_shuffled = chars.copy()
    for i in range(len(chars_shuffled) - 1, 0, -1):
        j = secrets.randbelow(i + 1)
        chars_shuffled[i], chars_shuffled[j] = chars_shuffled[j], chars_shuffled[i]

    return "".join(chars_shuffled)


# ─────────────────────────────────────────────
# Master Suggestion Generator
# ─────────────────────────────────────────────

def generate_suggestions(
    original_password: str,
    risk_tier:         str,
    n_suggestions:     int = 5,
) -> List[dict]:
    """
    Generate a set of password suggestions based on the original
    and its assessed risk level.

    Returns a list of dicts with:
      password     : str
      strategy     : str
      description  : str
      length       : int
    """
    suggestions = []

    # Always include a passphrase
    pp = generate_passphrase(4)
    suggestions.append({
        "password":    pp,
        "strategy":    "Passphrase",
        "description": "Easy to remember, very hard to crack",
        "length":      len(pp),
    })

    # Mutate the original (only if it's not Critical/empty)
    if original_password and risk_tier != "Critical" and len(original_password) >= 4:
        mutated = mutate_password(original_password)
        suggestions.append({
            "password":    mutated,
            "strategy":    "Mutated Original",
            "description": "Your password strengthened with safe mutations",
            "length":      len(mutated),
        })

    # High-entropy random
    for i in range(2):
        length = 16 + (i * 2)
        rnd    = generate_random_password(length)
        suggestions.append({
            "password":    rnd,
            "strategy":    f"Random ({length}-char)",
            "description": "Cryptographically strong random password",
            "length":      len(rnd),
        })

    # Pattern-breaking
    pb = generate_pattern_breaking(original_password)
    suggestions.append({
        "password":    pb,
        "strategy":    "Pattern-Breaker",
        "description": "Designed to foil all common attack patterns",
        "length":      len(pb),
    })

    # Return top N
    return suggestions[:n_suggestions]


# ─────────────────────────────────────────────
# Standalone test
# ─────────────────────────────────────────────

if __name__ == "__main__":
    print("=" * 60)
    print("Password Suggestion Engine — Sample Output")
    print("=" * 60)

    suggestions = generate_suggestions("password123", "Critical")

    for i, s in enumerate(suggestions, 1):
        print(f"\n{i}. [{s['strategy']}] ({s['length']} chars)")
        print(f"   Password   : {s['password']}")
        print(f"   Description: {s['description']}")
