"""Educational AES-128 single-block encryption written from scratch (FIPS-197).

!!! EDUCATIONAL ONLY — NOT USED FOR REAL TRAFFIC !!!
This file exists to show *how* the block cipher inside AES-GCM works. It encrypts and decrypts
exactly one 16-byte block (no mode of operation, no side-channel protection: table lookups indexed
by secret data leak timing). All real encryption in SCS goes through ``block_cipher.py``.

AES-128 in one paragraph
    The 16-byte block is viewed as a 4x4 byte matrix, the *state*, filled column by column. The
    128-bit key is expanded into 11 round keys. After an initial AddRoundKey, 9 full rounds apply
    SubBytes (non-linear S-box substitution — confusion), ShiftRows and MixColumns (spread every byte
    over the whole block — diffusion) and AddRoundKey (XOR the round key). The 10th round omits
    MixColumns. All arithmetic on bytes is in the finite field GF(2^8) with the polynomial
    x^8 + x^4 + x^3 + x + 1 (0x11B). Decryption runs the inverse steps in reverse order
    (InvShiftRows, InvSubBytes, AddRoundKey, InvMixColumns) with the round keys used backwards.

Verified in ``tests/test_aes_from_scratch.py`` against FIPS-197 Appendix C.1 (both directions) and
against pycryptodome's AES-ECB on random blocks.
"""
from __future__ import annotations

State = list[list[int]]  # state[row][col]


def _xtime(b: int) -> int:
    """Multiply by x (i.e. by 2) in GF(2^8): shift left, reduce by 0x11B if the top bit overflowed."""
    b <<= 1
    return (b ^ 0x11B) if b & 0x100 else b


def _gmul(a: int, b: int) -> int:
    """Multiply two bytes in GF(2^8) (shift-and-add / "Russian peasant" multiplication)."""
    result = 0
    while b:
        if b & 1:
            result ^= a
        a = _xtime(a)
        b >>= 1
    return result


def _build_sbox() -> list[int]:
    """Compute the AES S-box instead of hard-coding it (FIPS-197 §5.1.1).

    S(b) = affine(b^-1), where b^-1 is the multiplicative inverse in GF(2^8) (0 maps to 0) and the
    affine map XORs the byte with four rotations of itself and the constant 0x63.
    """
    sbox = []
    for b in range(256):
        inv = next((c for c in range(1, 256) if _gmul(b, c) == 1), 0) if b else 0
        s = inv
        for shift in range(1, 5):
            s ^= ((inv << shift) | (inv >> (8 - shift))) & 0xFF
        sbox.append(s ^ 0x63)
    return sbox


SBOX = _build_sbox()
INV_SBOX = [0] * 256
for _i, _s in enumerate(SBOX):
    INV_SBOX[_s] = _i  # the S-box is a permutation, so it can be inverted by a lookup table
RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36]  # x^(i-1) in GF(2^8)


def key_expansion(key16: bytes) -> list[list[int]]:
    """Expand a 16-byte key into 44 four-byte words = 11 round keys (FIPS-197 §5.2).

    w[i] = w[i-4] XOR temp, where for every 4th word temp = SubWord(RotWord(w[i-1])) XOR Rcon.
    """
    words = [list(key16[4 * i:4 * i + 4]) for i in range(4)]
    for i in range(4, 44):
        temp = list(words[i - 1])
        if i % 4 == 0:
            temp = temp[1:] + temp[:1]  # RotWord: cyclic left shift of the 4 bytes
            temp = [SBOX[b] for b in temp]  # SubWord
            temp[0] ^= RCON[i // 4 - 1]
        words.append([a ^ b for a, b in zip(words[i - 4], temp)])
    return words


def _bytes_to_state(block: bytes) -> State:
    """Fill the 4x4 state column by column: byte k goes to row k % 4, column k // 4."""
    return [[block[row + 4 * col] for col in range(4)] for row in range(4)]


def _state_to_bytes(state: State) -> bytes:
    return bytes(state[row][col] for col in range(4) for row in range(4))


def add_round_key(state: State, words: list[list[int]], rnd: int) -> None:
    """XOR column c of the state with word w[4*rnd + c] of the expanded key."""
    for col in range(4):
        word = words[4 * rnd + col]
        for row in range(4):
            state[row][col] ^= word[row]


def sub_bytes(state: State) -> None:
    """Replace every byte by its S-box value — the only non-linear step (confusion)."""
    for row in range(4):
        state[row] = [SBOX[b] for b in state[row]]


def shift_rows(state: State) -> None:
    """Rotate row r left by r positions so each column mixes bytes from four different columns."""
    for row in range(1, 4):
        state[row] = state[row][row:] + state[row][:row]


def mix_columns(state: State) -> None:
    """Multiply every column by the fixed matrix [[2,3,1,1],[1,2,3,1],[1,1,2,3],[3,1,1,2]] in GF(2^8).

    Each output byte depends on all four input bytes of the column (diffusion).
    """
    for col in range(4):
        a = [state[row][col] for row in range(4)]
        state[0][col] = _gmul(a[0], 2) ^ _gmul(a[1], 3) ^ a[2] ^ a[3]
        state[1][col] = a[0] ^ _gmul(a[1], 2) ^ _gmul(a[2], 3) ^ a[3]
        state[2][col] = a[0] ^ a[1] ^ _gmul(a[2], 2) ^ _gmul(a[3], 3)
        state[3][col] = _gmul(a[0], 3) ^ a[1] ^ a[2] ^ _gmul(a[3], 2)


def inv_sub_bytes(state: State) -> None:
    """Undo SubBytes with the inverse S-box."""
    for row in range(4):
        state[row] = [INV_SBOX[b] for b in state[row]]


def inv_shift_rows(state: State) -> None:
    """Undo ShiftRows: rotate row r right by r positions."""
    for row in range(1, 4):
        state[row] = state[row][-row:] + state[row][:-row]


def inv_mix_columns(state: State) -> None:
    """Multiply every column by the inverse matrix [[14,11,13,9],[9,14,11,13],[13,9,14,11],[11,13,9,14]]."""
    for col in range(4):
        a = [state[row][col] for row in range(4)]
        state[0][col] = _gmul(a[0], 14) ^ _gmul(a[1], 11) ^ _gmul(a[2], 13) ^ _gmul(a[3], 9)
        state[1][col] = _gmul(a[0], 9) ^ _gmul(a[1], 14) ^ _gmul(a[2], 11) ^ _gmul(a[3], 13)
        state[2][col] = _gmul(a[0], 13) ^ _gmul(a[1], 9) ^ _gmul(a[2], 14) ^ _gmul(a[3], 11)
        state[3][col] = _gmul(a[0], 11) ^ _gmul(a[1], 13) ^ _gmul(a[2], 9) ^ _gmul(a[3], 14)


def aes128_encrypt_block(block16: bytes, key16: bytes) -> bytes:
    """Encrypt one 16-byte block with AES-128 (10 rounds). Educational only."""
    if len(block16) != 16 or len(key16) != 16:
        raise ValueError("AES-128 needs a 16-byte block and a 16-byte key")
    words = key_expansion(key16)
    state = _bytes_to_state(block16)

    add_round_key(state, words, 0)
    for rnd in range(1, 10):
        sub_bytes(state)
        shift_rows(state)
        mix_columns(state)
        add_round_key(state, words, rnd)
    sub_bytes(state)  # final round: no MixColumns
    shift_rows(state)
    add_round_key(state, words, 10)
    return _state_to_bytes(state)


def aes128_decrypt_block(block16: bytes, key16: bytes) -> bytes:
    """Decrypt one 16-byte block with AES-128 (inverse cipher, FIPS-197 §5.3). Educational only."""
    if len(block16) != 16 or len(key16) != 16:
        raise ValueError("AES-128 needs a 16-byte block and a 16-byte key")
    words = key_expansion(key16)
    state = _bytes_to_state(block16)

    add_round_key(state, words, 10)
    for rnd in range(9, 0, -1):
        inv_shift_rows(state)
        inv_sub_bytes(state)
        add_round_key(state, words, rnd)
        inv_mix_columns(state)
    inv_shift_rows(state)  # final round: no InvMixColumns
    inv_sub_bytes(state)
    add_round_key(state, words, 0)
    return _state_to_bytes(state)
