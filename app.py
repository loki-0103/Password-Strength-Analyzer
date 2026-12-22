# ==============================================
#        PASSWORD STRENGTH ANALYZER
# ==============================================
# Indha program enna pannum:
#   1. Password length check pannum
#   2. Complexity check pannum (small, capital, number, symbol)
#   3. Entropy (bits) calculate pannum
#   4. Common password a nu check pannum (uniqueness)
#   5. Weak password ku strong suggestions kudukum
#   6. Old passwords a database la save panni, reuse pannaama thadukum
#
# Run panna:  python password_analyzer.py
# Extra install edhuvum thevai illa.
# ==============================================

import hashlib   # password a hash panna (cryptography)
import math      # entropy calculate panna (log2)
import secrets   # safe aana random values generate panna
import sqlite3   # chinna database (Python kooda varum)
import string    # letters, digits list ready a kidaikum


# ---------- Romba common aana passwords ----------
COMMON_PASSWORDS = [
    "123456", "password", "12345678", "qwerty", "123456789",
    "12345", "1234", "111111", "1234567", "abc123",
    "password1", "password123", "admin", "admin123", "welcome",
    "iloveyou", "letmein", "monkey", "dragon", "football",
    "qwerty123", "000000", "passw0rd", "india123", "test123",
]

SYMBOLS = "!@#$%^&*?"

WORDS = [
    "tiger", "mango", "river", "cloud", "rocket",
    "silver", "planet", "garden", "falcon", "candle",
]


# ==============================================
# PART 1: PASSWORD CHECK PANNURADHU
# ==============================================

def calculate_entropy(password):
    # Entropy = password evlo guess panna kashtam nu kaatum (bits la)
    # Formula: length x log2(possible characters count)
    pool = 0
    has_small = False
    has_capital = False
    has_number = False
    has_symbol = False

    for ch in password:
        if ch.islower():
            has_small = True
        elif ch.isupper():
            has_capital = True
        elif ch.isdigit():
            has_number = True
        else:
            has_symbol = True

    if has_small:
        pool = pool + 26     # a-z
    if has_capital:
        pool = pool + 26     # A-Z
    if has_number:
        pool = pool + 10     # 0-9
    if has_symbol:
        pool = pool + 32     # symbols

    if pool == 0:
        return 0

    entropy = len(password) * math.log2(pool)
    return round(entropy, 2)


def is_common_password(password):
    # "P@ssw0rd" maadhiri letter maathuna passwords um pudikka,
    # symbols/numbers a normal letters a maathi check pannuvom
    simple = password.lower()
    simple = simple.replace("@", "a")
    simple = simple.replace("$", "s")
    simple = simple.replace("0", "o")
    simple = simple.replace("1", "i")
    simple = simple.replace("3", "e")

    if password.lower() in COMMON_PASSWORDS or simple in COMMON_PASSWORDS:
        return True
    return False


def score_password(password):
    score = 0
    tips = []

    # ----- 1. Length check (max 40 points) -----
    length = len(password)
    if length >= 16:
        score = score + 40
    elif length >= 12:
        score = score + 30
    elif length >= 8:
        score = score + 20
        tips.append("Use 12 or more characters for better security.")
    else:
        score = score + 5
        tips.append("Too short. Use at least 8 characters.")

    # ----- 2. Complexity check (ovvonnum 15 points = max 60) -----
    has_small = False
    has_capital = False
    has_number = False
    has_symbol = False

    for ch in password:
        if ch.islower():
            has_small = True
        elif ch.isupper():
            has_capital = True
        elif ch.isdigit():
            has_number = True
        else:
            has_symbol = True

    if has_small:
        score = score + 15
    else:
        tips.append("Add lowercase letters (a-z).")

    if has_capital:
        score = score + 15
    else:
        tips.append("Add uppercase letters (A-Z).")

    if has_number:
        score = score + 15
    else:
        tips.append("Add numbers (0-9).")

    if has_symbol:
        score = score + 15
    else:
        tips.append("Add symbols like ! @ # $.")

    # ----- 3. Uniqueness check -----
    if is_common_password(password):
        score = 0
        tips.append("This is a very common password. Hackers try these first!")

    # ----- Verdict -----
    if score < 40:
        verdict = "Weak"
    elif score < 70:
        verdict = "Medium"
    else:
        verdict = "Strong"

    entropy = calculate_entropy(password)

    return length, entropy, score, verdict, tips


# ==============================================
# PART 2: STRONG PASSWORD SUGGESTIONS
# ==============================================

def make_random_password(length):
    all_chars = string.ascii_letters + string.digits + SYMBOLS

    # Ovvoru type layum oru character kandippa irukkanum
    password = ""
    password = password + secrets.choice(string.ascii_lowercase)
    password = password + secrets.choice(string.ascii_uppercase)
    password = password + secrets.choice(string.digits)
    password = password + secrets.choice(SYMBOLS)

    # Meedhi characters random a
    while len(password) < length:
        password = password + secrets.choice(all_chars)

    # Characters a mix pannuradhu
    char_list = list(password)
    secrets.SystemRandom().shuffle(char_list)
    return "".join(char_list)


def make_passphrase():
    # Nyabagam vechukka easy aana password
    # 3 vera vera words edukkurom (repeat aagaadhu)
    three_words = secrets.SystemRandom().sample(WORDS, 3)
    word1 = three_words[0].capitalize()
    word2 = three_words[1].capitalize()
    word3 = three_words[2].capitalize()
    number = secrets.randbelow(90) + 10      # 10 to 99
    symbol = secrets.choice(SYMBOLS)
    return word1 + "-" + word2 + "-" + word3 + str(number) + symbol


def show_suggestions():
    print("\n--- Stronger Password Suggestions ---")
    print("1.", make_random_password(12))
    print("2.", make_random_password(16))
    print("3.", make_passphrase())


# ==============================================
# PART 3: DATABASE - OLD PASSWORD REUSE THADUKKA
# ==============================================
# Password a appadiye save panna maatom (adhu unsafe).
# Salt + SHA-256 hash dhaan save pannuvom.

DB_NAME = "passwords.db"


def setup_database():
    conn = sqlite3.connect(DB_NAME)
    conn.execute(
        "CREATE TABLE IF NOT EXISTS history ("
        "salt TEXT, hash TEXT)"
    )
    conn.commit()
    conn.close()


def make_hash(password, salt):
    text = salt + password
    return hashlib.sha256(text.encode()).hexdigest()


def is_old_password(password):
    conn = sqlite3.connect(DB_NAME)
    rows = conn.execute("SELECT salt, hash FROM history").fetchall()
    conn.close()

    for row in rows:
        salt = row[0]
        saved_hash = row[1]
        if make_hash(password, salt) == saved_hash:
            return True
    return False


def save_password(password):
    salt = secrets.token_hex(8)          # ovvoru password kum pudhu salt
    hashed = make_hash(password, salt)
    conn = sqlite3.connect(DB_NAME)
    conn.execute(
        "INSERT INTO history (salt, hash) VALUES (?, ?)",
        (salt, hashed),
    )
    conn.commit()
    conn.close()


# ==============================================
# MAIN PROGRAM
# ==============================================

def main():
    print("Password Strength Checker")
    print("=========================")

    setup_database()

    while True:
        print()
        password = input("Enter a password to check (q to quit): ")

        if password == "q":
            print("Bye!")
            break

        if password == "":
            print("Password cannot be empty. Try again.")
            continue

        length, entropy, score, verdict, tips = score_password(password)

        print("\n--- Password Analysis ---")
        print("Length:  ", length)
        print("Entropy: ", entropy, "bits")
        print("Score:   ", score, "/ 100")
        print("Verdict: ", verdict)

        if len(tips) > 0:
            print("\n--- Tips ---")
            for tip in tips:
                print("-", tip)

        # Old password a nu check pannu
        if is_old_password(password):
            print("\n[!] You already used this password before. Choose a new one.")
            continue

        # Weak / Medium na suggestions kaatu, Strong na save pannalama nu kelu
        if verdict != "Strong":
            show_suggestions()
        else:
            answer = input("\nSave this password to history? (y/n): ")
            if answer.lower() == "y":
                save_password(password)
                print("Saved! (Only the hash is stored, not the real password.)")


# Program start aagura idam
if __name__ == "__main__":
    main()
