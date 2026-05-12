import hashlib
import json
import secrets
from dataclasses import asdict, is_dataclass
from typing import Any

from crypto import CURVE_ORDER


PRIME = CURVE_ORDER


def rand_scalar(nonzero: bool = True) -> int:
    if nonzero:
        return secrets.randbelow(PRIME - 1) + 1
    return secrets.randbelow(PRIME)


def rand_nonce(num_bytes: int = 16) -> str:
    return secrets.token_hex(num_bytes)


def mod(x: int) -> int:
    return x % PRIME


def inv_mod(x: int) -> int:
    x = mod(x)
    if x == 0:
        raise ValueError("zero has no inverse")
    return pow(x, PRIME - 2, PRIME)


def hash_to_int(*items: Any) -> int:
    base = json.dumps(items, sort_keys=True, ensure_ascii=False).encode()
    counter = 0
    while True:
        digest = hashlib.sha256(base + b"|" + str(counter).encode()).digest()
        v = int.from_bytes(digest, "big") % PRIME
        if v != 0:
            return v
        counter += 1


def to_plain(obj: Any) -> Any:
    if is_dataclass(obj):
        return asdict(obj)
    if isinstance(obj, dict):
        return {k: to_plain(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [to_plain(v) for v in obj]
    if isinstance(obj, tuple):
        return [to_plain(v) for v in obj]
    return obj
