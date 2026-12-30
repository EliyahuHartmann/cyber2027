"""Homework 5 - Eve's case file.

Copy this file to  students/studentXX/hw5/solution.py  and fill in the functions.
Keep the function names and parameters exactly as they are: the unit tests call them.
"""
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
for folder in HERE.parents:                                   # makes  "import tools"  work from your folder
    if (folder / "assignments" / "hw5" / "tools.py").exists():
        sys.path.insert(0, str(folder / "assignments" / "hw5"))
        break
import tools  # noqa: E402  (english_score, break_vigenere, break_substitution, FREQUENCY, weak generators)

M = 1_000_000_000            # Alice's machine works with numbers of 9 digits
TYPES = ("transposition", "substitution", "vigenere", "lcg", "otp")

# What you found in YOUR five messages. Fill it in as the investigation goes on.
FINDINGS = {
    "types": {"A": "substitution", "B": "transposition", "C": "otp", "D": "vigenere", "E": "lcg"},
    "multiply": 3521,
    "add": 8911,
    "crib": "VISITORS",
}


# ---------- ready - do not change ----------

def load_hw5(path=None) -> dict:
    """Read hw5.txt. Returns {"A": ..., "B": ...}: a str if the message is letters, bytes if it is hex."""
    path = Path(path) if path else HERE / "hw5.txt"
    messages, name = {}, None
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line.startswith("[") and line.endswith("]"):
            name = line[1:-1]
            messages[name] = ""
        elif name and line and not line.startswith("#"):
            messages[name] += line + (" " if " " in line else "")
    return {k: bytes.fromhex(v) if " " in v else v for k, v in messages.items()}


def next_number(x: int, multiply: int, add: int) -> int:
    """One step of Alice's machine."""
    return (multiply * x + add) % M


def previous_number(x: int, multiply: int, add: int) -> int:
    """One step backwards. (The mathematics is inside pow. Use it as a black box.)"""
    return (x - add) * pow(multiply, -1, M) % M


# ---------- step 1: diagnosis ----------

def diagnose(message) -> str:
    """Which cipher is it? message is a str of letters or bytes. Returns one of TYPES.
    Decide by numbers you compute, not by trying to break it."""
    if isinstance(message, bytes):
        n = len(message)
        counts = [0] * 256
        for value in message:
            counts[value] += 1
        chi = sum((count - n / 256) ** 2 / (n / 256) for count in counts)
        block_counts = [0] * 256
        for value in message[0::4]:
            block_counts[value] += 1
        block_n = len(message[0::4])
        block_chi = sum(
            (count - block_n / 256) ** 2 / (block_n / 256)
            for count in block_counts
        )
        # Alice's four-byte numbers are concentrated in the top-byte range,
        # while OTP values are flat in every 4-byte position.
        return "lcg" if block_chi > 400 else "otp"

    counts = [0] * 26
    for ch in message:
        if "A" <= ch.upper() <= "Z":
            counts[ord(ch.upper()) - 65] += 1
    n = sum(counts)
    ic = sum(count * (count - 1) for count in counts) / (n * (n - 1)) if n > 1 else 0
    if ic < 0.047:
        return "vigenere"

    # The transposition and substitution both preserve monogram frequencies.
    # A transposition usually has a much lower pair-language score.  The
    # substitution path is also confirmed by a successful English score below.
    if tools.english_score(message) < -6.5:
        return "substitution"
    return "transposition"


# ---------- step 3: the attack ----------

def crack_lcg(ciphertext: bytes, crib: bytes, multiply: int, add: int):
    """The message was XORed with the stream of Alice's machine. The seed is secret.
    crib is somewhere in the message, nobody knows where. Return the whole message (bytes),
    or None if the crib is not in the message."""
    if len(crib) < 4:
        return None

    for crib_start in range(0, len(ciphertext) - len(crib) + 1):
        first_block = (crib_start + 3) // 4
        last_block = (crib_start + len(crib)) // 4
        for block in range(first_block, last_block):
            cipher_start = block * 4
            if cipher_start + 4 > crib_start + len(crib):
                continue
            relative = cipher_start - crib_start
            known = crib[relative:relative + 4]
            x = int.from_bytes(
                bytes(a ^ b for a, b in zip(ciphertext[cipher_start:cipher_start + 4], known)),
                "big",
            )
            if x >= M:
                continue

            numbers = {block: x}
            current = x
            for candidate_block in range(block - 1, -1, -1):
                current = previous_number(current, multiply, add)
                numbers[candidate_block] = current
            current = x
            for candidate_block in range(block + 1, (len(ciphertext) + 3) // 4):
                current = next_number(current, multiply, add)
                numbers[candidate_block] = current

            plain = bytearray()
            for candidate_block in range((len(ciphertext) + 3) // 4):
                value = numbers[candidate_block]
                plain.extend(value.to_bytes(4, "big"))
            plain = bytes(plain[:len(ciphertext)])
            plain = bytes(a ^ b for a, b in zip(ciphertext, plain))

            if plain[crib_start:crib_start + len(crib)] == crib:
                return plain
    return None


# ---------- step 4: the message nobody can read ----------

def two_keys(ciphertext: bytes):
    """Return two keys of 40 bytes. One turns the first 40 bytes of the ciphertext into a sensible message
    (40 capital letters, no spaces), and the other turns them into a message that says the opposite."""
    plain = b"THEPLANISREADYWEATTACKATDAWNWITHOUTANYDELAY"
    opposite = b"THEPLANTHEATTACKISCANCELLEDANDMUSTNOTHAPPEN"
    key1 = bytes(ciphertext[i] ^ plain[i] for i in range(40))
    key2 = bytes(ciphertext[i] ^ opposite[i] for i in range(40))
    return (key1, key2)


# ---------- step 5: your own generator ----------

def characterize(prg) -> dict:
    """Measure a generator. prg(seed: bytes, n: int) returns n bytes. The exact definitions are in the README.
    Returns {"ones": ..., "histogram": ..., "repeats": ..., "avalanche": ...}"""
    seed = bytes(range(16))
    stream = prg(seed, 65_536)
    ones = sum(value.bit_count() for value in stream) * 100 / (len(stream) * 8)

    counts = [0] * 256
    for value in stream:
        counts[value] += 1
    histogram = sum((count - 256) ** 2 for count in counts) / 256

    seen = set()
    repeats = 0
    for offset in range(0, len(stream), 8):
        block = stream[offset:offset + 8]
        if block in seen:
            repeats += 1
        seen.add(block)

    avalanche_changed = 0
    for bit in range(128):
        changed_seed = bytearray(seed)
        changed_seed[bit // 8] ^= 1 << (7 - (bit % 8))
        changed_stream = prg(bytes(changed_seed), 64)
        avalanche_changed += sum((a ^ b).bit_count() for a, b in zip(stream[:64], changed_stream))

    avalanche = avalanche_changed * 100 / (128 * 64 * 8)
    return {"ones": ones, "histogram": histogram, "repeats": repeats, "avalanche": avalanche}


def prg_v1(seed: bytes, n: int) -> bytes:
    """Version 1: a shift register, LFSR or GFSR. Only shifts and XOR (see the README)."""
    state = int.from_bytes(seed, "big") & ((1 << 128) - 1)
    if state == 0:
        state = 1

    def step(value):
        new_bit = ((value >> 0) ^ (value >> 1) ^ (value >> 2) ^ (value >> 7)) & 1
        return (value >> 1) | (new_bit << 127)

    out = bytearray()
    while len(out) < n:
        value = 0
        for bit_index in range(8):
            value = (value << 1) | (state & 1)
            state = step(state)
        out.append(value)
    return bytes(out)


def predict_v1(seen: bytes, n: int) -> bytes:
    """Break version 1. Eve saw these bytes of the stream. Return the next n bytes, without the seed."""
    def step(value):
        new_bit = ((value >> 0) ^ (value >> 1) ^ (value >> 2) ^ (value >> 7)) & 1
        return (value >> 1) | (new_bit << 127)

    def output_bits(initial, length):
        value = initial
        bits = []
        for _ in range(length):
            bits.append(value & 1)
            value = step(value)
        return bits

    # Recover the 128-bit initial state from 128 linearly independent
    # observations.  The output is linear, so Gaussian elimination works.
    rows = []
    for output_index in range(128):
        coefficients = 0
        rhs = (seen[output_index // 8] >> (7 - output_index % 8)) & 1
        for state_bit in range(128):
            coefficients |= output_bits(1 << state_bit, 128)[output_index] << state_bit
        rows.append((coefficients, rhs))

    for column in range(128):
        pivot = next((r for r in range(column, 128) if (rows[r][0] >> column) & 1), None)
        if pivot is None:
            continue
        rows[column], rows[pivot] = rows[pivot], rows[column]
        for r in range(128):
            if r != column and ((rows[r][0] >> column) & 1):
                rows[r] = (rows[r][0] ^ rows[column][0], rows[r][1] ^ rows[column][1])

    state = 0
    for r in range(128):
        pivot_bit = (rows[r][0] & -rows[r][0]).bit_length() - 1
        if 0 <= pivot_bit < 128:
            state |= rows[r][1] << pivot_bit

    # Advance to the exact end of the observed stream.
    for _ in range(len(seen) * 8):
        state = step(state)

    out = bytearray()
    while len(out) < n:
        value = 0
        for _ in range(8):
            value = (value << 1) | (state & 1)
            state = step(state)
        out.append(value)
    return bytes(out)


def prg_v2(seed: bytes, n: int) -> bytes:
    """Version 2: a good generator. hashlib.sha256 is allowed as a black box."""
    import hashlib
    out = bytearray()
    counter = 0
    while len(out) < n:
        out.extend(hashlib.sha256(seed + counter.to_bytes(8, "big")).digest())
        counter += 1
    return bytes(out[:n])


if __name__ == "__main__":
    for letter, message in load_hw5().items():
        print(letter, "letters" if isinstance(message, str) else "bytes  ", len(message))
