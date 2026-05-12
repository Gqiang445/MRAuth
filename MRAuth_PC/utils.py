import hashlib
import json
import secrets
import time
from dataclasses import asdict, is_dataclass
from typing import Any

from crypto import CURVE_ORDER


PRIME = CURVE_ORDER


def now_ts() -> int:
    return int(time.time())


def rand_scalar() -> int:
    return secrets.randbelow(PRIME - 1) + 1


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


def poly_eval(coeffs: list[int], x: int) -> int:
    acc = 0
    for c in reversed(coeffs):
        acc = mod(acc * x + c)
    return acc


def _poly_mul(a: list[int], b: list[int]) -> list[int]:
    out = [0] * (len(a) + len(b) - 1)
    for i, ai in enumerate(a):
        for j, bj in enumerate(b):
            out[i + j] = mod(out[i + j] + ai * bj)
    return out


def lagrange_interpolate(points: list[tuple[int, int]]) -> list[int]:
    if not points:
        raise ValueError("points cannot be empty")
    xs = [mod(x) for x, _ in points]
    if len(set(xs)) != len(xs):
        raise ValueError("duplicate x values")

    n = len(points)
    coeffs = [0] * n
    for i, (x_i, y_i) in enumerate(points):
        x_i = mod(x_i)
        y_i = mod(y_i)
        basis = [1]
        denom = 1
        for j, (x_j, _) in enumerate(points):
            if i == j:
                continue
            x_j = mod(x_j)
            basis = _poly_mul(basis, [mod(-x_j), 1])
            denom = mod(denom * (x_i - x_j))
        scale = mod(y_i * inv_mod(denom))
        for k, b_k in enumerate(basis):
            coeffs[k] = mod(coeffs[k] + b_k * scale)
    return coeffs


def to_plain(obj: Any) -> Any:
    if is_dataclass(obj):
        return asdict(obj)
    if isinstance(obj, dict):
        return {k: to_plain(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [to_plain(v) for v in obj]
    return obj


def estimate_size_bytes(obj: Any) -> int:
    return len(json.dumps(to_plain(obj), sort_keys=True, ensure_ascii=False).encode())


def time_call(func, *args, **kwargs):
    s = time.perf_counter_ns()
    out = func(*args, **kwargs)
    e = time.perf_counter_ns()
    return out, (e - s) / 1_000_000.0
