import os
from dataclasses import dataclass
from typing import Any


@dataclass
class G1Point:
    data: str
    inf: bool = False


@dataclass
class G2Point:
    data: str
    inf: bool = False


_BACKEND = os.getenv("MRAUTH_CRYPTO_BACKEND", "auto").strip().lower()


def _select_backend() -> str:
    if _BACKEND in {"py_ecc", "bplib"}:
        return _BACKEND
    try:
        import bplib.bp  # noqa: F401

        return "bplib"
    except Exception:
        return "py_ecc"


BACKEND = _select_backend()

if BACKEND == "bplib":
    from bplib.bp import BpGroup, G1Elem, G2Elem
    from petlib.bn import Bn

    _GROUP = BpGroup()
    CURVE_ORDER = int(_GROUP.order())

    def _is_inf(p: Any) -> bool:
        return bool(p.isinf())

    def fr(x: int) -> int:
        return int(x) % CURVE_ORDER

    def g1_generator():
        return _GROUP.gen1()

    def g2_generator():
        return _GROUP.gen2()

    def g1_inf():
        return G1Elem.inf(_GROUP)

    def g2_inf():
        return G2Elem.inf(_GROUP)

    def g1_enc(p) -> G1Point:
        if _is_inf(p):
            return G1Point("", True)
        return G1Point(p.export().hex(), False)

    def g2_enc(p) -> G2Point:
        if _is_inf(p):
            return G2Point("", True)
        return G2Point(p.export().hex(), False)

    def g1_dec(p: G1Point):
        if p.inf:
            return g1_inf()
        return G1Elem.from_bytes(bytes.fromhex(p.data), _GROUP)

    def g2_dec(p: G2Point):
        if p.inf:
            return g2_inf()
        return G2Elem.from_bytes(bytes.fromhex(p.data), _GROUP)

    def scalar(x: int):
        return Bn.from_decimal(str(fr(x)))

    def point_add(a, b):
        return a + b

    def point_sub(a, b):
        return a - b

    def point_mul(p, k: int):
        return scalar(k) * p

    def pairing(p2, p1):
        return _GROUP.pair(p1, p2)

    def g1_eq(a, b) -> bool:
        return a == b

    def g2_eq(a, b) -> bool:
        return a == b

else:
    from py_ecc import optimized_bn128 as bn

    CURVE_ORDER = int(bn.curve_order)

    def _is_inf(p: Any) -> bool:
        return bool(bn.is_inf(p))

    def fr(x: int) -> int:
        return int(x) % CURVE_ORDER

    def g1_generator():
        return bn.G1

    def g2_generator():
        return bn.G2

    def g1_inf():
        return bn.Z1

    def g2_inf():
        return bn.Z2

    def g1_enc(p) -> G1Point:
        if _is_inf(p):
            return G1Point("", True)
        x, y = bn.normalize(p)
        return G1Point(f"{int(x)}:{int(y)}", False)

    def g2_enc(p) -> G2Point:
        if _is_inf(p):
            return G2Point("", True)
        x, y = bn.normalize(p)
        return G2Point(
            f"{int(x.coeffs[0])}:{int(x.coeffs[1])}:{int(y.coeffs[0])}:{int(y.coeffs[1])}",
            False,
        )

    def g1_dec(p: G1Point):
        if p.inf:
            return g1_inf()
        x, y = p.data.split(":")
        return (bn.FQ(int(x)), bn.FQ(int(y)), bn.FQ.one())

    def g2_dec(p: G2Point):
        if p.inf:
            return g2_inf()
        x0, x1, y0, y1 = p.data.split(":")
        return (bn.FQ2([int(x0), int(x1)]), bn.FQ2([int(y0), int(y1)]), bn.FQ2.one())

    def scalar(x: int):
        return fr(x)

    def point_add(a, b):
        return bn.add(a, b)

    def point_sub(a, b):
        return bn.add(a, bn.neg(b))

    def point_mul(p, k: int):
        return bn.multiply(p, fr(k))

    def pairing(p2, p1):
        return bn.pairing(p2, p1)

    def g1_eq(a, b) -> bool:
        return bn.normalize(a) == bn.normalize(b)

    def g2_eq(a, b) -> bool:
        return bn.normalize(a) == bn.normalize(b)


def backend_name() -> str:
    return BACKEND
