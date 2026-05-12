from dataclasses import dataclass
import time
from typing import Any, Dict, Optional, Tuple

from crypto import (
    CURVE_ORDER,
    G1Point,
    G2Point,
    backend_name,
    fr,
    g1_dec,
    g1_enc,
    g1_eq,
    g1_generator,
    g1_inf,
    g2_dec,
    g2_enc,
    g2_generator,
    pairing,
    point_add,
    point_mul,
    scalar,
)
from utils import hash_to_int, inv_mod, mod, rand_nonce, rand_scalar, to_plain


def _gt_pow(elem: Any, exp: int):
    return elem ** scalar(exp)


def _gt_repr(elem: Any) -> str:
    export = getattr(elem, "export", None)
    if callable(export):
        return export().hex()
    return str(elem)


@dataclass
class PublicParams:
    g1: G1Point
    g2: G2Point
    curve_backend: str
    group_order: int
    target_group: str = "GT"
    pairing_map: str = "e: G1 x G2 -> GT"
    hash_name: str = "sha256"


@dataclass
class MasterSecret:
    x: Tuple[int, ...]
    sign_sk: int


@dataclass
class MasterPublicKey:
    X: Tuple[G2Point, ...]
    sign_pk: G2Point


@dataclass
class AgentRegistration:
    agent_id: str
    permission_mapping: Dict[int, str]
    pk_agent: str
    access_policy_threshold: int = 0


@dataclass
class AgentRegistryEntry:
    reg: AgentRegistration
    sigma_reg: G1Point


@dataclass
class Credential:
    sigma: G1Point
    p_vec: Tuple[int, ...]
    user_id: int  # Stored as a Zp scalar.
    set_id: Tuple[str, ...] = ()


@dataclass
class IssueRequest:
    user_id: int
    set_id: Tuple[str, ...]
    set_p: Tuple[int, ...]


@dataclass
class AuthChallenge:
    agent_entry: AgentRegistryEntry
    nonce_v: str


@dataclass
class SelectiveDisclosureProof:
    sigma_prime: G1Point
    C1: int
    y1: Any
    ybar_1: Any
    a_bar: int
    b_bar: int
    c_bar_hidden: Dict[int, int]

    @property
    def T(self):
        return self.ybar_1

    @property
    def z_prime(self) -> int:
        return self.a_bar

    @property
    def z_hidden(self) -> Dict[int, int]:
        return self.c_bar_hidden

    @property
    def z_id(self) -> int:
        return self.b_bar


@dataclass
class AuthToken:
    sigma_prime: G1Point
    U: Any
    pi_j: SelectiveDisclosureProof
    p_j: int
    timestamp: int


class BBSelectiveDisclosure:
    def _perm_to_scalar(self, p: int) -> int:
        if p < 0 or p > 4:
            raise ValueError("permission level out of range")
        return fr(int(p))

    def _id_to_scalar(self, user_id: int) -> int:
        return fr(int(user_id))

    def setup(self) -> PublicParams:
        return PublicParams(
            g1=g1_enc(g1_generator()),
            g2=g2_enc(g2_generator()),
            curve_backend=backend_name(),
            group_order=CURVE_ORDER,
        )

    def ikeygen(self, para: PublicParams, n_attrs: int) -> Tuple[MasterSecret, MasterPublicKey]:
        if n_attrs <= 0:
            raise ValueError("n_attrs must be positive")
        x = tuple(fr(rand_scalar()) for _ in range(n_attrs + 2))
        sign_sk = fr(rand_scalar())
        g2 = g2_dec(para.g2)
        X = tuple(g2_enc(point_mul(g2, xi)) for xi in x)
        sign_pk = g2_enc(point_mul(g2, sign_sk))
        return MasterSecret(x=x, sign_sk=sign_sk), MasterPublicKey(X=X, sign_pk=sign_pk)

    def _reg_message_hash(self, para: PublicParams, reg: AgentRegistration):
        g1 = g1_dec(para.g1)
        reg_payload = {
            "agent_id": reg.agent_id,
            "permission_mapping": reg.permission_mapping,
            "pk_agent": reg.pk_agent,
        }
        h = fr(hash_to_int("AGENT_REG", reg_payload))
        return point_mul(g1, h)

    def register_agent(
        self,
        para: PublicParams,
        msk: MasterSecret,
        registry: Dict[str, AgentRegistryEntry],
        reg: AgentRegistration,
    ) -> AgentRegistryEntry:
        # Backward compatibility for older calls: AgentRegistration(id, pm, threshold, pk).
        if isinstance(reg.pk_agent, int) and isinstance(reg.access_policy_threshold, str):
            reg = AgentRegistration(
                agent_id=reg.agent_id,
                permission_mapping=reg.permission_mapping,
                pk_agent=reg.access_policy_threshold,
                access_policy_threshold=reg.pk_agent,
            )
        if reg.agent_id in registry:
            raise ValueError("duplicate agent id")
        if reg.access_policy_threshold < 0 or reg.access_policy_threshold > 4:
            raise ValueError("invalid access policy threshold")
        if set(reg.permission_mapping.keys()) != {0, 1, 2, 3, 4}:
            raise ValueError("permission mapping must contain levels 0..4")
        if not reg.pk_agent:
            raise ValueError("pk_agent cannot be empty")

        h_reg = self._reg_message_hash(para, reg)
        sigma_reg = g1_enc(point_mul(h_reg, msk.sign_sk))
        entry = AgentRegistryEntry(reg=reg, sigma_reg=sigma_reg)
        registry[reg.agent_id] = entry
        return entry

    def verify_agent_entry(self, para: PublicParams, mpk: MasterPublicKey, entry: AgentRegistryEntry) -> bool:
        try:
            g2 = g2_dec(para.g2)
            pk = g2_dec(mpk.sign_pk)
            h_reg = self._reg_message_hash(para, entry.reg)
            sig = g1_dec(entry.sigma_reg)
            return pairing(g2, sig) == pairing(pk, h_reg)
        except Exception:
            return False

    def issue_credential(
        self,
        para: PublicParams,
        msk: MasterSecret,
        n_attrs: int,
        user_id: int,
        p_vec: Tuple[int, ...],
        set_id: Tuple[str, ...] = (),
    ) -> Credential:
        if len(p_vec) != n_attrs:
            raise ValueError("p_vec size mismatch")
        if set_id and len(set_id) != n_attrs:
            raise ValueError("set_id size mismatch")
        p_vec_scalar = tuple(self._perm_to_scalar(p) for p in p_vec)
        user_id_scalar = self._id_to_scalar(user_id)

        d = msk.x[0]
        for idx, p in enumerate(p_vec_scalar, start=1):
            d = mod(d + msk.x[idx] * p)
        d = mod(d + msk.x[n_attrs + 1] * user_id_scalar)
        if d == 0:
            raise ValueError("invalid issuance denominator")

        g1 = g1_dec(para.g1)
        sigma = g1_enc(point_mul(g1, inv_mod(d)))
        return Credential(sigma=sigma, p_vec=p_vec_scalar, user_id=user_id_scalar, set_id=tuple(set_id))

    def user_issue_request(self, user_id: int, set_id: Tuple[str, ...], set_p: Tuple[int, ...]) -> IssueRequest:
        if len(set_id) != len(set_p):
            raise ValueError("SET_ID and SET_P size mismatch")
        return IssueRequest(user_id=int(user_id), set_id=tuple(set_id), set_p=tuple(int(p) for p in set_p))

    def issue_from_request(
        self,
        para: PublicParams,
        msk: MasterSecret,
        registry: Dict[str, AgentRegistryEntry],
        req: IssueRequest,
    ) -> Credential:
        for aid in req.set_id:
            if aid not in registry:
                raise ValueError(f"unknown agent id: {aid}")
        return self.issue_credential(para, msk, len(req.set_id), req.user_id, req.set_p, req.set_id)

    def verify_credential(
        self,
        para: PublicParams,
        mpk: MasterPublicKey,
        n_attrs: int,
        cred: Credential,
    ) -> bool:
        try:
            if len(cred.p_vec) != n_attrs:
                return False
            g1 = g1_dec(para.g1)
            g2 = g2_dec(para.g2)
            sigma = g1_dec(cred.sigma)

            acc = g2_dec(mpk.X[0])
            for idx, p in enumerate(cred.p_vec, start=1):
                acc = point_add(acc, point_mul(g2_dec(mpk.X[idx]), p))
            acc = point_add(acc, point_mul(g2_dec(mpk.X[n_attrs + 1]), cred.user_id))
            return pairing(acc, sigma) == pairing(g2, g1)
        except Exception:
            return False

    def make_challenge(self, entry: AgentRegistryEntry, nonce_v: Optional[str] = None) -> AuthChallenge:
        return AuthChallenge(agent_entry=entry, nonce_v=nonce_v or rand_nonce())

    def prove_selective_disclosure(
        self,
        para: PublicParams,
        mpk: MasterPublicKey,
        n_attrs: int,
        cred: Credential,
        j: int,
        chal: AuthChallenge,
    ) -> Tuple[int, SelectiveDisclosureProof]:
        if j < 1 or j > n_attrs:
            raise ValueError("j out of range")
        if len(cred.p_vec) != n_attrs:
            raise ValueError("invalid credential vector length")

        p_j = cred.p_vec[j - 1]
        sigma = g1_dec(cred.sigma)
        r = fr(rand_scalar())
        sigma_prime = point_mul(sigma, r)

        Z = pairing(g2_dec(para.g2), g1_dec(para.g1))
        X0 = g2_dec(mpk.X[0])
        Xj = g2_dec(mpk.X[j])
        Xid = g2_dec(mpk.X[n_attrs + 1])

        y1 = pairing(point_add(X0, point_mul(Xj, p_j)), sigma_prime)
        hidden_indices = [k for k in range(1, n_attrs + 1) if k != j]

        a = fr(rand_scalar(nonzero=False))
        b = fr(rand_scalar(nonzero=False))
        c_hidden = {k: fr(rand_scalar(nonzero=False)) for k in hidden_indices}

        # Aggregate hidden witness terms in G2, so Show uses one pairing instead of n pairings.
        aggregate = point_mul(Xid, -b)
        for k in hidden_indices:
            aggregate = point_add(aggregate, point_mul(g2_dec(mpk.X[k]), -c_hidden[k]))
        ybar_1 = _gt_pow(Z, a) * pairing(aggregate, sigma_prime)

        C1 = fr(
            hash_to_int(
                "SD_PROOF_C1",
                _gt_repr(y1),
                _gt_repr(ybar_1),
            )
        )

        a_bar = fr(a + C1 * r)
        c_bar_hidden = {k: fr(c_hidden[k] + C1 * cred.p_vec[k - 1]) for k in hidden_indices}
        b_bar = fr(b + C1 * cred.user_id)

        proof = SelectiveDisclosureProof(
            sigma_prime=g1_enc(sigma_prime),
            C1=C1,
            y1=y1,
            ybar_1=ybar_1,
            a_bar=a_bar,
            b_bar=b_bar,
            c_bar_hidden=c_bar_hidden,
        )
        return int(p_j), proof

    def auth(
        self,
        para: PublicParams,
        mpk: MasterPublicKey,
        n_attrs: int,
        cred: Credential,
        j: int,
        chal: AuthChallenge,
        timestamp: Optional[int] = None,
    ) -> AuthToken:
        ts = int(timestamp if timestamp is not None else time.time())
        proof_chal = AuthChallenge(agent_entry=chal.agent_entry, nonce_v=str(ts))
        p_j, proof = self.prove_selective_disclosure(para, mpk, n_attrs, cred, j, proof_chal)
        sigma_prime = g1_dec(proof.sigma_prime)
        U = pairing(
            point_add(g2_dec(mpk.X[0]), point_mul(g2_dec(mpk.X[j]), int(p_j))),
            sigma_prime,
        )
        return AuthToken(
            sigma_prime=proof.sigma_prime,
            U=U,
            pi_j=proof,
            p_j=p_j,
            timestamp=ts,
        )

    def verify_selective_disclosure(
        self,
        para: PublicParams,
        mpk: MasterPublicKey,
        n_attrs: int,
        j: int,
        chal: AuthChallenge,
        p_j: int,
        proof: SelectiveDisclosureProof,
    ) -> bool:
        if j < 1 or j > n_attrs:
            return False
        if p_j < 0 or p_j > 4:
            return False
        if p_j < chal.agent_entry.reg.access_policy_threshold:
            return False
        if not self.verify_agent_entry(para, mpk, chal.agent_entry):
            return False

        try:
            sigma_prime = g1_dec(proof.sigma_prime)
            if g1_eq(sigma_prime, g1_inf()):
                return False

            g1 = g1_dec(para.g1)
            g2 = g2_dec(para.g2)
            Z = pairing(g2, g1)

            x0_xj = point_add(g2_dec(mpk.X[0]), point_mul(g2_dec(mpk.X[j]), int(p_j)))
            y1 = pairing(x0_xj, sigma_prime)
            if proof.y1 != y1:
                return False

            hidden_indices = [k for k in range(1, n_attrs + 1) if k != j]

            expected_c1 = fr(
                hash_to_int(
                    "SD_PROOF_C1",
                    _gt_repr(y1),
                    _gt_repr(proof.ybar_1),
                )
            )
            if int(proof.C1) != expected_c1:
                return False

            # Aggregate all X terms in G2, then use one pairing instead of n pairings.
            aggregate = point_mul(x0_xj, -int(proof.C1))
            for k in hidden_indices:
                if k not in proof.c_bar_hidden:
                    return False
                aggregate = point_add(aggregate, point_mul(g2_dec(mpk.X[k]), -int(proof.c_bar_hidden[k])))
            aggregate = point_add(aggregate, point_mul(g2_dec(mpk.X[n_attrs + 1]), -int(proof.b_bar)))

            recomputed_ybar = pairing(aggregate, sigma_prime) * _gt_pow(Z, int(proof.a_bar))
            return recomputed_ybar == proof.ybar_1
        except Exception:
            return False

    def verify_auth_token(
        self,
        para: PublicParams,
        mpk: MasterPublicKey,
        n_attrs: int,
        j: int,
        chal: AuthChallenge,
        token: AuthToken,
        max_clock_skew_seconds: int = 60,
    ) -> bool:
        if abs(int(time.time()) - int(token.timestamp)) > max_clock_skew_seconds:
            return False
        if token.pi_j.sigma_prime != token.sigma_prime:
            return False
        try:
            sigma_prime = g1_dec(token.sigma_prime)
            expected_u = pairing(
                point_add(g2_dec(mpk.X[0]), point_mul(g2_dec(mpk.X[j]), int(token.p_j))),
                sigma_prime,
            )
            if token.U != expected_u:
                return False
        except Exception:
            return False
        proof_chal = AuthChallenge(agent_entry=chal.agent_entry, nonce_v=str(token.timestamp))
        return self.verify_selective_disclosure(para, mpk, n_attrs, j, proof_chal, token.p_j, token.pi_j)


_ENGINE = BBSelectiveDisclosure()


def setup() -> PublicParams:
    return _ENGINE.setup()


def ikeygen(para: PublicParams, n_attrs: int) -> Tuple[MasterSecret, MasterPublicKey]:
    return _ENGINE.ikeygen(para, n_attrs)


def register_agent(
    para: PublicParams,
    msk: MasterSecret,
    registry: Dict[str, AgentRegistryEntry],
    reg: AgentRegistration,
) -> AgentRegistryEntry:
    return _ENGINE.register_agent(para, msk, registry, reg)


def verify_agent_entry(para: PublicParams, mpk: MasterPublicKey, entry: AgentRegistryEntry) -> bool:
    return _ENGINE.verify_agent_entry(para, mpk, entry)


def user_issue_request(user_id: int, set_id: Tuple[str, ...], set_p: Tuple[int, ...]) -> IssueRequest:
    return _ENGINE.user_issue_request(user_id, set_id, set_p)


def issue_from_request(
    para: PublicParams,
    msk: MasterSecret,
    registry: Dict[str, AgentRegistryEntry],
    req: IssueRequest,
) -> Credential:
    return _ENGINE.issue_from_request(para, msk, registry, req)


def issue_credential(
    para: PublicParams,
    msk: MasterSecret,
    n_attrs: int,
    user_id: int,
    p_vec: Tuple[int, ...],
    set_id: Tuple[str, ...] = (),
) -> Credential:
    return _ENGINE.issue_credential(para, msk, n_attrs, user_id, p_vec, set_id)


def verify_credential(
    para: PublicParams,
    mpk: MasterPublicKey,
    n_attrs: int,
    cred: Credential,
) -> bool:
    return _ENGINE.verify_credential(para, mpk, n_attrs, cred)


def make_challenge(entry: AgentRegistryEntry, nonce_v: Optional[str] = None) -> AuthChallenge:
    return _ENGINE.make_challenge(entry, nonce_v)


def prove_selective_disclosure(
    para: PublicParams,
    mpk: MasterPublicKey,
    n_attrs: int,
    cred: Credential,
    j: int,
    chal: AuthChallenge,
) -> Tuple[int, SelectiveDisclosureProof]:
    return _ENGINE.prove_selective_disclosure(para, mpk, n_attrs, cred, j, chal)


def verify_selective_disclosure(
    para: PublicParams,
    mpk: MasterPublicKey,
    n_attrs: int,
    j: int,
    chal: AuthChallenge,
    p_j: int,
    proof: SelectiveDisclosureProof,
) -> bool:
    return _ENGINE.verify_selective_disclosure(para, mpk, n_attrs, j, chal, p_j, proof)



def auth(
    para: PublicParams,
    mpk: MasterPublicKey,
    n_attrs: int,
    cred: Credential,
    j: int,
    chal: AuthChallenge,
    timestamp: Optional[int] = None,
) -> AuthToken:
    return _ENGINE.auth(para, mpk, n_attrs, cred, j, chal, timestamp)


def verify_auth_token(
    para: PublicParams,
    mpk: MasterPublicKey,
    n_attrs: int,
    j: int,
    chal: AuthChallenge,
    token: AuthToken,
    max_clock_skew_seconds: int = 60,
) -> bool:
    return _ENGINE.verify_auth_token(para, mpk, n_attrs, j, chal, token, max_clock_skew_seconds)
