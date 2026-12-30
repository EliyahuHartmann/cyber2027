from collections import Counter
import random


ENGLISH_FREQ = {
    "A": 0.08167, "B": 0.01492, "C": 0.02782, "D": 0.04253,
    "E": 0.12702, "F": 0.02228, "G": 0.02015, "H": 0.06094,
    "I": 0.06966, "J": 0.00153, "K": 0.00772, "L": 0.04025,
    "M": 0.02406, "N": 0.06749, "O": 0.07507, "P": 0.01929,
    "Q": 0.00095, "R": 0.05987, "S": 0.06327, "T": 0.09056,
    "U": 0.02758, "V": 0.00978, "W": 0.02360, "X": 0.00150,
    "Y": 0.01974, "Z": 0.00074,
}

COMMON_WORDS = set("""
THE BE TO OF AND A IN THAT HAVE I IT FOR NOT ON WITH HE AS YOU DO AT
THIS BUT HIS BY FROM THEY WE SAY HER SHE OR AN WILL MY ONE ALL WOULD
THERE THEIR WHAT SO UP OUT IF ABOUT WHO GET WHICH GO ME WHEN MAKE CAN
LIKE TIME NO JUST HIM KNOW TAKE PEOPLE INTO YEAR YOUR GOOD SOME COULD
THEM SEE OTHER THAN THEN NOW LOOK ONLY COME ITS OVER THINK ALSO BACK
AFTER USE TWO HOW OUR WORK FIRST WELL WAY EVEN NEW WANT BECAUSE ANY
THESE GIVE DAY MOST US MUSEUM OPENED EXHIBITION HISTORY CODES CIPHERS
LIGHTS WENT OUT CHILDREN TOLD STORIES AFTERNOON WIND CHANGED DIRECTION
CLOUDS MOVED TOWARD SEA COMMITTEE WILL MEET THURSDAY DISCUSS NEW BUDGET
SCHOOL
""".split())


def english_score(text):
    """Higher is better: combines letter-frequency fit and common English words."""
    upper = text.upper()
    letters = [c for c in upper if c.isalpha()]
    if not letters:
        return -1e9

    counts = Counter(letters)
    total = len(letters)
    chi_square = 0.0
    for letter, expected in ENGLISH_FREQ.items():
        observed = counts[letter] / total
        chi_square += (observed - expected) ** 2 / expected

    words = "".join(c if c.isalpha() or c.isspace() else " " for c in upper).split()
    word_score = sum(4 * len(word) + 20 for word in words if word in COMMON_WORDS)

    compact = upper.replace(" ", "")
    common_bigrams = ("TH", "HE", "IN", "ER", "AN", "RE", "ON", "AT", "EN", "ND")
    bigram_score = sum(compact.count(pair) for pair in common_bigrams)
    return word_score + bigram_score - chi_square * 100


def caesar_encrypt(text, shift):
    return "".join(
        chr((ord(c) - ord("A") + shift) % 26 + ord("A"))
        if "A" <= c <= "Z"
        else chr((ord(c) - ord("a") + shift) % 26 + ord("a"))
        if "a" <= c <= "z"
        else c
        for c in text
    )


def decrypt_caesar(text, shift):
    return caesar_encrypt(text, -shift)


def break_caesar(ciphertext):
    candidates = (
        (english_score(decrypt_caesar(ciphertext, shift)), shift,
         decrypt_caesar(ciphertext, shift))
        for shift in range(26)
    )
    _, shift, plaintext = max(candidates, key=lambda candidate: candidate[0])
    return shift, plaintext


def decrypt_transposition(ciphertext, key_length):
    """Undo row-wise reading from columns written in column order."""
    rows, remainder = divmod(len(ciphertext), key_length)
    column_lengths = [
        rows + (1 if column < remainder else 0)
        for column in range(key_length)
    ]

    columns = []
    position = 0
    for length in column_lengths:
        columns.append(ciphertext[position:position + length])
        position += length

    plaintext = []
    for row in range(max(column_lengths)):
        for column in range(key_length):
            if row < len(columns[column]):
                plaintext.append(columns[column][row])
    return "".join(plaintext)


def break_transposition(ciphertext):
    best = None
    # The 1-column and n-column cases do not perform a real transposition.
    for key_length in range(2, len(ciphertext)):
        plaintext = decrypt_transposition(ciphertext, key_length)
        candidate = (english_score(plaintext), key_length, plaintext)
        if best is None or candidate[0] > best[0]:
            best = candidate
    return best[1], best[2]


def run_experiment(seed=2027):
    rng = random.Random(seed)
    corpus = (
        "THE QUICK BROWN FOX JUMPS OVER THE LAZY DOG "
        "CRYPTOGRAPHY IS THE PRACTICE AND STUDY OF TECHNIQUES "
        "FOR SECURE COMMUNICATION BETWEEN PEOPLE AND MACHINES "
        "THE MUSEUM OPENED A NEW EXHIBITION ABOUT THE HISTORY "
        "OF CODES AND CIPHERS WHEN THE LIGHTS WENT OUT"
    )
    lengths = [5, 10, 20, 50, 100]
    trials = 30
    accuracies = {}

    print("=== Caesar Breaker Accuracy Experiment ===")
    for length in lengths:
        correct = 0
        for _ in range(trials):
            start = rng.randint(0, len(corpus) - length)
            original = corpus[start:start + length]
            true_shift = rng.randint(1, 25)
            ciphertext = caesar_encrypt(original, true_shift)
            predicted_shift, _ = break_caesar(ciphertext)
            if predicted_shift == true_shift:
                correct += 1
        accuracy = correct / trials * 100
        accuracies[length] = accuracy
        print(f"Length {length:3d}: {accuracy:.1f}% ({correct}/{trials})")
    return accuracies


def main():
    base = __file__
    import os
    data_path = os.path.join(os.path.dirname(base), "hw1.txt")
    with open(data_path, "r", encoding="utf-8") as handle:
        data = handle.read()

    caesar_text = data.split("caesar:", 1)[1].split("transposition:", 1)[0].strip()
    transposition_text = data.split("transposition:", 1)[1].strip()

    caesar_shift, caesar_plaintext = break_caesar(caesar_text)
    key_length, transposition_plaintext = break_transposition(transposition_text)

    print("=== Decryption Results ===")
    print(f"Caesar shift: {caesar_shift}")
    print(caesar_plaintext)
    print(f"\nTransposition key length: {key_length}")
    print(transposition_plaintext)
    print()
    accuracies = run_experiment()

    try:
        import matplotlib.pyplot as plt

        lengths = list(accuracies)
        values = [accuracies[length] for length in lengths]
        plt.figure(figsize=(8, 5))
        plt.plot(lengths, values, marker="o")
        plt.xticks(lengths)
        plt.ylim(0, 105)
        plt.xlabel("Text length (characters)")
        plt.ylabel("Correct Caesar shifts (%)")
        plt.title("Caesar breaker accuracy (30 trials per length)")
        plt.grid(True, alpha=0.3)
        plt.tight_layout()
        import os
        plt.savefig(os.path.join(os.path.dirname(__file__), "graph.png"), dpi=160)
        plt.close()
    except ImportError:
        pass
    return accuracies


if __name__ == "__main__":
    main()
