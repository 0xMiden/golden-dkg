"""Independent transcript vector for the order-233 group modulo 467.

Run with --check to compare with transcript_roots.txt, or without it to print
the vector. This uses only Python's standard library and no Golden code.
The fixed seed bytes are test inputs, not a source of protocol randomness.
"""

import hashlib
from pathlib import Path
import sys


BACKEND = b"test-mod467-order233"
N, M = 250, 30
RECIPIENTS = [(2, 17), (3, 23), (7, 31)]


def uint(n, size=8):
    return n.to_bytes(size, "big")


def point(n):
    return uint(pow(4, n % 233, 467), 2)


def field(label, data):
    return uint(len(label)) + label + uint(len(data)) + data


def transcript(role, *fields):
    return b"golden-vess-v1" + uint(len(role)) + role + b"".join(fields)


def root(role, *fields):
    return hashlib.sha256(transcript(role, *fields)).digest()


def xof(role, *fields):
    # hashlib returns prefixes, so use an iterator to consume each byte once.
    return iter(hashlib.shake_256(transcript(role, *fields)).digest(8192))


def scalar(stream):
    for value in stream:
        if value < 233:
            return value
    raise AssertionError("reference stream exhausted")


def vector():
    lines = []

    def record(name, value):
        lines.append(f"{name} {value.hex() if isinstance(value, bytes) else value}")

    setup = root(
        b"setup", field(b"backend", BACKEND), field(b"repetitions", uint(N)),
        field(b"selected", uint(M)), field(b"threshold", uint(2)),
        field(b"recipients", uint(3)),
        *(field(b"recipient", uint(j, 4)) + field(b"key", point(key))
          for j, key in RECIPIENTS),
    )
    predecessor = root(
        b"predecessor", field(b"backend", BACKEND), field(b"threshold", uint(2)),
        field(b"kind", uint(0, 4)), field(b"key", point(42)),
        field(b"completion", bytes([1]) * 32), field(b"participants", uint(3)),
        *(field(b"participant", uint(j, 4)) + field(b"share", point(42 + 19 * j))
          for j in [1, 2, 3]),
    )
    config = root(
        b"reshare-config", field(b"transition", bytes([9]) * 32),
        field(b"old-epoch", bytes([1]) * 32), field(b"new-epoch", bytes([2]) * 32),
        field(b"predecessor", predecessor), field(b"recipients", setup),
        field(b"corrupt-old", uint(1)), field(b"corrupt-new", uint(1)),
    )
    for name, value in [("setup", setup), ("predecessor", predecessor), ("config", config)]:
        record(name, value)

    dealings = []
    for dealer in [1, 2]:
        context = root(b"reshare-dealer", field(b"config", config), field(b"dealer", uint(dealer, 4)))
        ad = root(b"associated-data", field(b"setup", setup), field(b"context", context))
        polynomial = [(42 + 19 * dealer) % 233, 11 + dealer]
        commitment = b"".join(point(c) for c in polynomial)
        branches, tuples = [], []
        for k in range(N):
            seed = bytes([(10 * dealer + k) % 256]) * 32
            expansion = xof(b"expand", field(b"ad", ad), field(b"branch", uint(k)), field(b"seed", seed))
            beta, a, b = [scalar(expansion) for _ in range(3)]
            ephemeral = point(beta)
            pads = []
            for j, key in RECIPIENTS:
                pad = next(xof(
                    b"enc", field(b"ad", ad), field(b"branch", uint(k)),
                    field(b"recipient", uint(j, 4)), field(b"key", point(key)),
                    field(b"ephemeral", ephemeral), field(b"dh", point(key * beta)),
                ))
                pads.append(pad)
            encrypted = bytes(pad ^ ((a + b * j) % 233) for pad, (j, _) in zip(pads, RECIPIENTS))
            tuples.append(
                field(b"branch", uint(k)) + field(b"coefficients", point(a) + point(b))
                + field(b"ephemeral", ephemeral) + field(b"ciphertexts", encrypted)
            )
            masked = bytes([(a + polynomial[0]) % 233, (b + polynomial[1]) % 233])
            branches.append((seed, masked + ephemeral + encrypted))
            if k == 0:
                expand = bytes(hashlib.shake_256(transcript(
                    b"expand", field(b"ad", ad), field(b"branch", uint(0)), field(b"seed", seed)
                )).digest(32))
                first_pad = bytes(pads[:1])
        compressed = root(b"compress", field(b"ad", ad), *tuples)
        choose = root(b"choose", field(b"ad", ad), field(b"coefficients", commitment), field(b"compressed", compressed))
        stream = xof(b"subset", field(b"seed", choose))
        indices = list(range(N))
        for i in range(M):
            bound = N - i
            cutoff = ((-bound) % (1 << 64)) % bound
            while True:
                value = int.from_bytes(bytes(next(stream) for _ in range(8)), "big")
                if value >= cutoff:
                    break
            j = i + value % bound
            indices[i], indices[j] = indices[j], indices[i]
        selected = sorted(indices[:M])
        wire = b"\0" + uint(2) + uint(3) + setup + context + compressed + commitment
        wire += b"".join(branches[k][1] for k in selected)
        wire += b"".join(seed for k, (seed, _) in enumerate(branches) if k not in selected)
        dealing = hashlib.sha256(b"golden-vess-v1-dealing-wire" + uint(len(BACKEND)) + BACKEND + wire).digest()
        for name, value in [
            ("context", context), ("ad", ad), ("expand", expand), ("pad", first_pad),
            ("compress", compressed), ("choose", choose),
            ("subset", ",".join(map(str, selected))), ("dealing", dealing),
        ]:
            record(f"{name}_{dealer}", value)
        dealings.append(dealing)

    accepted = root(
        b"accepted-dealers", field(b"config", config), field(b"dealers", uint(2)),
        *(field(b"dealer", uint(i, 4)) + field(b"dealing", dealing)
          for i, dealing in enumerate(dealings, 1)),
    )
    # Lagrange weights at zero for old indices 1,2 are 2,-1.
    aggregate = point(42) + point(2 * 12 - 13)
    completion = root(
        b"reshare-completion", field(b"config", config), field(b"accepted", accepted),
        field(b"coefficients", aggregate),
    )
    for name, value in [("accepted", accepted), ("aggregate", aggregate), ("completion", completion)]:
        record(name, value)
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    result = vector()
    if sys.argv[1:] == ["--check"]:
        assert result == Path(__file__).with_name("transcript_roots.txt").read_text()
        print("Independent transcript vector matches transcript_roots.txt")
    else:
        print(result, end="")
