from dataclasses import dataclass, field
import secrets
from typing import Dict, Optional, Set, Tuple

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
    g2_dec,
    g2_enc,
    g2_eq,
    g2_generator,
    pairing,
    point_add,
    point_mul,
    point_sub,
)
from utils import rand_scalar, hash_to_int, now_ts, mod, inv_mod, lagrange_interpolate, poly_eval, to_plain


@dataclass
class PublicParams:
    g1: G1Point
    g2: G2Point
    X0: G2Point
    X1: G2Point
    X2: G2Point
    g1_alpha: G1Point
    srs_g1: Tuple[G1Point, ...] = field(default_factory=tuple)


@dataclass
class MasterSecret:
    x0: int
    x1: int
    x2: int
    alpha: int


@dataclass
class AuthPolicy:
    max_clock_skew_seconds: int
    permission_valid_days: Dict[int, Optional[int]]


@dataclass
class AgentRecord:
    agent_id: str
    pms: Dict[int, str]
    ks: str


@dataclass
class UserRecord:
    user_id: int
    req_prime: Dict[str, int]
    req_authorized: Dict[str, int]
    personal_info: Dict[str, str]
    issued_at: int


@dataclass
class AgentRegistrationRequest:
    agent_id: str
    pms: Dict[int, str]


@dataclass
class AgentRegistrationResponse:
    agent_id: str
    ks: str


@dataclass
class IssueRequest:
    user_id: int
    req_prime: Dict[str, int]
    personal_info: Dict[str, str]


@dataclass
class Credential:
    sigma: G1Point
    C: G2Point
    p_vec: Dict[str, int]
    omega_vec: Dict[str, G2Point]
    V_vec: Dict[str, G1Point]
    lt_vec: Dict[str, int]
    h_vec: Dict[str, int]
    sigma0: Optional[G1Point] = None
    sigma1: Optional[G1Point] = None
    sigma2: Optional[G1Point] = None
    sigma3: Optional[G1Point] = None


@dataclass
class IssueProofPi0:
    A_X0: G2Point
    A_X1: G2Point
    A_X2: G2Point
    A_S0: G1Point
    A_S1: G1Point
    A_S2: G1Point
    A_S3: G1Point
    A_C: G2Point
    z0: int
    z1: int
    z2: int
    zv: int


@dataclass
class AuthPi1:
    A1: G2Point
    A2: G1Point
    A3: G1Point
    z_id: int
    z_r: int
    z_t: int


@dataclass
class GroupAuthEntry:
    agent_id: str
    pj: int
    ltj: int
    hj: int
    Wj: G2Point


@dataclass
class GroupAuthToken:
    server_set_hash: int
    T: int
    CT: G2Point
    R: G1Point
    sigma_prime: G1Point
    pi1: AuthPi1
    entries: Dict[str, GroupAuthEntry]


@dataclass
class AuthToken:
    agent_id: str
    pj: int
    ltj: int
    hj: int
    T: int
    CT: G2Point
    R: G1Point
    CT3: G1Point
    sigma_prime: G1Point
    Wj: G2Point
    pi1: AuthPi1


@dataclass
class CredentialIssueResponse:
    req_authorized: Dict[str, int]
    credential: Credential
    pi0: Optional[IssueProofPi0] = None


# Compressed-encoding size model (bytes)
SIZE_SCALAR = 32
SIZE_G1 = 32
SIZE_G2 = 64
SIZE_KS = 32
SIZE_AGENT_ID = 4
SIZE_USER_ID = 8
SIZE_TIMESTAMP = 8
SIZE_PERMISSION = 1
SIZE_PERSONAL_INFO_DIGEST = 32


def _agent_id_bytes(_: str) -> int:
    return SIZE_AGENT_ID


def _auth_pi1_size(_: AuthPi1) -> int:
    return SIZE_G2 + 2 * SIZE_G1 + 3 * SIZE_SCALAR


def _issue_pi0_size(_: IssueProofPi0) -> int:
    return 4 * SIZE_G2 + 4 * SIZE_G1 + 4 * SIZE_SCALAR


def _credential_size(cred: Credential) -> int:
    n = len(cred.p_vec)
    return (
        5 * SIZE_G1
        + SIZE_G2
        + n * (SIZE_AGENT_ID + SIZE_PERMISSION)
        + n * (SIZE_AGENT_ID + SIZE_G2)
        + n * (SIZE_AGENT_ID + SIZE_G1)
        + n * (SIZE_AGENT_ID + SIZE_TIMESTAMP)
        + n * (SIZE_AGENT_ID + SIZE_SCALAR)
    )


def _issue_request_size(req: IssueRequest) -> int:
    return (
        SIZE_USER_ID
        + len(req.req_prime) * (SIZE_AGENT_ID + SIZE_PERMISSION)
        + SIZE_PERSONAL_INFO_DIGEST
    )


def _issue_response_size(resp: CredentialIssueResponse) -> int:
    total = len(resp.req_authorized) * (SIZE_AGENT_ID + SIZE_PERMISSION)
    total += _credential_size(resp.credential)
    if resp.pi0 is not None:
        total += _issue_pi0_size(resp.pi0)
    return total


def _auth_token_size(token: AuthToken) -> int:
    return (
        _agent_id_bytes(token.agent_id)
        + SIZE_PERMISSION
        + SIZE_TIMESTAMP
        + SIZE_SCALAR
        + SIZE_TIMESTAMP
        + SIZE_G2
        + SIZE_G1
        + SIZE_G1
        + SIZE_G1
        + SIZE_G2
        + _auth_pi1_size(token.pi1)
    )


def _group_entry_size(entry: GroupAuthEntry) -> int:
    return (
        _agent_id_bytes(entry.agent_id)
        + SIZE_PERMISSION
        + SIZE_TIMESTAMP
        + SIZE_SCALAR
        + SIZE_G2
    )


def _group_auth_token_size(token: GroupAuthToken) -> int:
    header = SIZE_SCALAR + SIZE_TIMESTAMP + SIZE_G2 + SIZE_G1 + SIZE_G1 + _auth_pi1_size(token.pi1)
    return header + sum(_group_entry_size(v) for v in token.entries.values())


def _agent_record_size(rec: AgentRecord) -> int:
    return _agent_id_bytes(rec.agent_id) + SIZE_KS


def _user_record_size(rec: UserRecord) -> int:
    return (
        SIZE_USER_ID
        + len(rec.req_prime) * (SIZE_AGENT_ID + SIZE_PERMISSION)
        + len(rec.req_authorized) * (SIZE_AGENT_ID + SIZE_PERMISSION)
        + SIZE_PERSONAL_INFO_DIGEST
        + SIZE_TIMESTAMP
    )


def estimate_auth_token_bytes(token: AuthToken) -> int:
    return _auth_token_size(token)


def estimate_group_auth_token_bytes(token: GroupAuthToken) -> int:
    return _group_auth_token_size(token)


def estimate_replay_entry_bytes(_: int) -> int:
    return SIZE_SCALAR


def estimate_credential_bytes(cred: Credential) -> int:
    return _credential_size(cred)


def estimate_agent_secret_table_bytes(agent_secret_table: Dict[str, str]) -> int:
    return len(agent_secret_table) * SIZE_KS


def estimate_kgc_snapshot_bytes(
    pp: PublicParams,
    msk: MasterSecret,
    agent_table: Dict[str, AgentRecord],
    user_table: Dict[int, UserRecord],
) -> int:
    pp_size = (3 * SIZE_G1) + (3 * SIZE_G2) + (len(pp.srs_g1) * SIZE_G1)
    msk_size = 4 * SIZE_SCALAR
    agents_size = sum(_agent_record_size(v) for v in agent_table.values())
    users_size = sum(_user_record_size(v) for v in user_table.values())
    return pp_size + msk_size + agents_size + users_size


class MRAuth_BB:
    def __init__(
        self,
        max_clock_skew_seconds: int = 60,
        permission_valid_days: Optional[Dict[int, Optional[int]]] = None,
    ):
        if permission_valid_days is None:
            permission_valid_days = {0: 0, 1: 30, 2: 90, 3: 365, 4: None}
        self.default_policy = AuthPolicy(
            max_clock_skew_seconds=max_clock_skew_seconds,
            permission_valid_days=dict(permission_valid_days),
        )

    def setup_params(self, n_agents: int) -> dict:
        return {
            "n_agents": n_agents,
            "g1": g1_enc(g1_generator()),
            "g2": g2_enc(g2_generator()),
            "GT": "target_group",
            "group_order": CURVE_ORDER,
            "pairing_map": "e: G2 x G1 -> GT",
            "curve_backend": backend_name(),
            "hash": "sha256",
            "hash_domain": "{0,1}* -> Z_q",
            "hash_codomain": "Z_q",
            "pairing": "bn256",
        }

    def setup(self, n_agents: int) -> dict:
        return self.setup_params(n_agents)

    def ikeygen(self, para: dict) -> Tuple[PublicParams, MasterSecret]:
        x0 = fr(rand_scalar())
        x1 = fr(rand_scalar())
        x2 = fr(rand_scalar())
        alpha = fr(rand_scalar())

        g1 = g1_dec(para["g1"])
        g2 = g2_dec(para["g2"])
        srs_len = max(0, int(para.get("n_agents", 0)))
        srs_g1 = []
        alpha_pow = alpha
        for _ in range(srs_len):
            srs_g1.append(g1_enc(point_mul(g1, alpha_pow)))
            alpha_pow = mod(alpha_pow * alpha)

        pp = PublicParams(
            g1=para["g1"],
            g2=para["g2"],
            X0=g2_enc(point_mul(g2, x0)),
            X1=g2_enc(point_mul(g2, x1)),
            X2=g2_enc(point_mul(g2, x2)),
            g1_alpha=g1_enc(point_mul(g1, alpha)),
            srs_g1=tuple(srs_g1),
        )
        msk = MasterSecret(x0=x0, x1=x1, x2=x2, alpha=alpha)
        return pp, msk

    def _validate_permission_mapping(self, pms: Dict[int, str]) -> None:
        expected = {0, 1, 2, 3, 4}
        keys = set(pms.keys())
        if keys != expected:
            raise ValueError("invalid permission mapping keys")
        for k in expected:
            v = pms[k]
            if not isinstance(v, str) or not v.strip():
                raise ValueError(f"invalid permission description for level {k}")

    def agent_register_request(self, agent_id: str, pms: Dict[int, str]) -> AgentRegistrationRequest:
        if not isinstance(agent_id, str) or not agent_id.strip():
            raise ValueError("invalid agent id")
        self._validate_permission_mapping(pms)
        return AgentRegistrationRequest(agent_id=agent_id, pms=dict(pms))

    def kgc_register_agent(
        self,
        agent_table: Dict[str, AgentRecord],
        req: AgentRegistrationRequest,
    ) -> Tuple[AgentRecord, AgentRegistrationResponse]:
        if req.agent_id in agent_table:
            raise ValueError("duplicate agent id")
        self._validate_permission_mapping(req.pms)
        ks = secrets.token_hex(32)
        rec = AgentRecord(agent_id=req.agent_id, pms=dict(req.pms), ks=ks)
        agent_table[req.agent_id] = rec
        return rec, AgentRegistrationResponse(agent_id=req.agent_id, ks=ks)

    def agent_store_shared_key(
        self,
        agent_secret_table: Dict[str, str],
        resp: AgentRegistrationResponse,
    ) -> None:
        if not isinstance(resp.agent_id, str) or not resp.agent_id.strip():
            raise ValueError("invalid agent id")
        if not isinstance(resp.ks, str) or not resp.ks:
            raise ValueError("invalid shared key")
        agent_secret_table[resp.agent_id] = resp.ks

    def estimate_registration_comm_bytes(
        self,
        req: AgentRegistrationRequest,
        resp: AgentRegistrationResponse,
    ) -> Dict[str, int]:
        # Registration request sends only the agent identity; pms is treated as system-fixed policy.
        uplink = _agent_id_bytes(req.agent_id)
        downlink = _agent_id_bytes(resp.agent_id) + SIZE_KS
        return {
            "agent_to_kgc_bytes": uplink,
            "kgc_to_agent_bytes": downlink,
            "total_bytes": uplink + downlink,
        }

    def estimate_registration_storage_bytes(self, rec: AgentRecord) -> Dict[str, int]:
        kgc_entry = _agent_record_size(rec)
        # Agent stores only the shared secret key material.
        agent_secret = SIZE_KS
        return {
            "kgc_identity_table_entry_bytes": kgc_entry,
            "agent_secret_storage_bytes": agent_secret,
        }

    def register_agent(self, agent_table: Dict[str, AgentRecord], agent_id: str, pms: Dict[int, str]) -> AgentRecord:
        req = self.agent_register_request(agent_id, pms)
        rec, _ = self.kgc_register_agent(agent_table, req)
        return rec

    def register(self, agent_table: Dict[str, AgentRecord], agent_id: str, pms: Dict[int, str]) -> AgentRecord:
        return self.register_agent(agent_table, agent_id, pms)

    def user_issue_request(self, user_id: int, req_prime: Dict[str, int], personal_info: Dict[str, str]) -> IssueRequest:
        return IssueRequest(user_id=user_id, req_prime=req_prime, personal_info=personal_info)

    def _authorize(
        self,
        agent_table: Dict[str, AgentRecord],
        req_prime: Dict[str, int],
        personal_info: Optional[Dict[str, str]] = None,
    ) -> Dict[str, int]:
        out: Dict[str, int] = {}
        max_level = 4
        if personal_info:
            plan = str(personal_info.get("plan", "")).strip().lower()
            plan_cap = {
                "free": 0,
                "bronze": 1,
                "silver": 2,
                "gold": 3,
                "platinum": 4,
                "vip": 4,
            }
            if plan in plan_cap:
                max_level = plan_cap[plan]
        for aid in sorted(agent_table.keys()):
            out[aid] = max(0, min(max_level, int(req_prime.get(aid, 0))))
        return out

    def issue_credential(
        self,
        pp: PublicParams,
        msk: MasterSecret,
        agent_table: Dict[str, AgentRecord],
        req: IssueRequest,
    ) -> Credential:
        g1 = g1_dec(pp.g1)
        X2 = g2_dec(pp.X2)

        p_vec = self._authorize(agent_table, req.req_prime, req.personal_info)
        lt = now_ts()
        lt_vec: Dict[str, int] = {}
        h_vec: Dict[str, int] = {}
        omega_vec: Dict[str, G2Point] = {}
        V_vec: Dict[str, G1Point] = {}

        points = []
        for aid in sorted(agent_table.keys()):
            h_j = fr(hash_to_int(aid, agent_table[aid].ks, lt))
            p_j = p_vec[aid]
            lt_vec[aid] = lt
            h_vec[aid] = h_j
            V_vec[aid] = g1_enc(point_mul(g1, h_j))
            points.append((h_j, p_j))

        phi_coeffs = lagrange_interpolate(points)
        phi_alpha = poly_eval(phi_coeffs, msk.alpha)
        d = mod(msk.x0 + req.user_id * msk.x1 + phi_alpha * msk.x2)
        if d == 0:
            raise ValueError("invalid denominator")
        inv_d = inv_mod(d)

        C = g2_enc(point_mul(X2, phi_alpha))

        for aid in sorted(agent_table.keys()):
            p_j = p_vec[aid]
            h_j = h_vec[aid]
            denom = mod(msk.alpha - h_j)
            if denom == 0:
                raise ValueError("alpha equals h_j")
            psi_j = mod((phi_alpha - p_j) * inv_mod(denom))
            # Document-aligned omega_j:
            # omega_j = X2^{psi_j(alpha)/(x0 + ID*x1 + phi(alpha)*x2)}
            omega_vec[aid] = g2_enc(point_mul(X2, mod(psi_j * inv_d)))

        sigma = g1_enc(point_mul(g1, inv_d))
        sigma_dec = g1_dec(sigma)
        sigma2 = g1_enc(point_mul(sigma_dec, msk.x2))
        sigma3 = g1_enc(point_mul(g1_dec(sigma2), phi_alpha))
        sigma0 = g1_enc(point_mul(sigma_dec, msk.x0))
        sigma1 = g1_enc(point_mul(sigma_dec, msk.x1))

        return Credential(
            sigma=sigma,
            sigma0=sigma0,
            sigma1=sigma1,
            sigma2=sigma2,
            sigma3=sigma3,
            C=C,
            p_vec=p_vec,
            omega_vec=omega_vec,
            V_vec=V_vec,
            lt_vec=lt_vec,
            h_vec=h_vec,
            
        )

    def kgc_issue_credential(
        self,
        user_table: Dict[int, UserRecord],
        pp: PublicParams,
        msk: MasterSecret,
        agent_table: Dict[str, AgentRecord],
        req: IssueRequest,
    ) -> CredentialIssueResponse:
        if req.user_id in user_table:
            raise ValueError("duplicate user id")
        cred = self.issue_credential(pp, msk, agent_table, req)
        phi_points = [(cred.h_vec[aid], cred.p_vec[aid]) for aid in sorted(cred.p_vec.keys())]
        phi_coeffs = lagrange_interpolate(phi_points)
        phi_alpha = poly_eval(phi_coeffs, msk.alpha)
        pi0 = self._prove_issue_pi0(pp, msk, req.user_id, cred, phi_alpha)
        user_table[req.user_id] = UserRecord(
            user_id=req.user_id,
            req_prime=dict(req.req_prime),
            req_authorized=dict(cred.p_vec),
            personal_info=dict(req.personal_info),
            issued_at=now_ts(),
        )
        return CredentialIssueResponse(
            req_authorized=dict(cred.p_vec),
            credential=cred,
            pi0=pi0,
        )

    def verify_issue_response(self, pp: PublicParams, user_id: int, resp: CredentialIssueResponse) -> bool:
        if resp.req_authorized != resp.credential.p_vec:
            return False
        if resp.pi0 is None:
            return False
        if not self._verify_issue_pi0(pp, user_id, resp.credential, resp.pi0):
            return False
        return self.verify_issued_credential(pp, user_id, resp.credential)

    def estimate_issue_comm_bytes(self, req: IssueRequest, resp: CredentialIssueResponse) -> Dict[str, int]:
        uplink = _issue_request_size(req)
        downlink = _issue_response_size(resp)
        return {
            "user_to_kgc_bytes": uplink,
            "kgc_to_user_bytes": downlink,
            "total_bytes": uplink + downlink,
        }

    def estimate_issue_storage_bytes(self, rec: UserRecord, cred: Credential) -> Dict[str, int]:
        return {
            "kgc_user_table_entry_bytes": _user_record_size(rec),
            "user_credential_storage_bytes": _credential_size(cred),
        }

    def issue(
        self,
        pp: PublicParams,
        msk: MasterSecret,
        agent_table: Dict[str, AgentRecord],
        req: IssueRequest,
    ) -> Credential:
        return self.issue_credential(pp, msk, agent_table, req)

    def verify_issued_credential(self, pp: PublicParams, user_id: int, cred: Credential) -> bool:
        try:
            g1 = g1_dec(pp.g1)
            X2 = g2_dec(pp.X2)
            g1_alpha = g1_dec(pp.g1_alpha)
            sigma = g1_dec(cred.sigma)
            C = g2_dec(cred.C)
            left_eval = pairing(C, sigma)

            keys = sorted(cred.p_vec.keys())
            for aid in keys:
                p_j = cred.p_vec[aid]
                if p_j not in [0, 1, 2, 3, 4]:
                    return False
                omega = g2_dec(cred.omega_vec[aid])
                V_j = g1_dec(cred.V_vec[aid])
                right_1 = pairing(omega, point_sub(g1_alpha, V_j))
                right_2 = pairing(point_mul(X2, p_j), sigma)
                if left_eval != right_1 * right_2:
                    return False

            if cred.sigma0 is not None and cred.sigma1 is not None and cred.sigma3 is not None:
                sigma0 = g1_dec(cred.sigma0)
                sigma1 = g1_dec(cred.sigma1)
                sigma3 = g1_dec(cred.sigma3)
                lhs = point_add(point_add(sigma0, point_mul(sigma1, fr(user_id))), sigma3)
                if not g1_eq(lhs, g1):
                    return False
            return True
        except Exception:
            return False

    def _prove_issue_pi0(
        self,
        pp: PublicParams,
        msk: MasterSecret,
        user_id: int,
        cred: Credential,
        phi_alpha: int,
    ) -> IssueProofPi0:
        g2 = g2_dec(pp.g2)
        X2 = g2_dec(pp.X2)
        sigma = g1_dec(cred.sigma)
        sigma2 = g1_dec(cred.sigma2)

        r0 = fr(rand_scalar())
        r1 = fr(rand_scalar())
        r2 = fr(rand_scalar())
        rv = fr(rand_scalar())

        A_X0 = g2_enc(point_mul(g2, r0))
        A_X1 = g2_enc(point_mul(g2, r1))
        A_X2 = g2_enc(point_mul(g2, r2))
        A_S0 = g1_enc(point_mul(sigma, r0))
        A_S1 = g1_enc(point_mul(sigma, r1))
        A_S2 = g1_enc(point_mul(sigma, r2))
        A_S3 = g1_enc(point_mul(sigma2, rv))
        A_C = g2_enc(point_mul(X2, rv))

        c = fr(hash_to_int(
            "ISSUE_PI0",
            user_id,
            to_plain(pp.X0),
            to_plain(pp.X1),
            to_plain(pp.X2),
            to_plain(cred.sigma),
            to_plain(cred.sigma0),
            to_plain(cred.sigma1),
            to_plain(cred.sigma2),
            to_plain(cred.sigma3),
            to_plain(cred.C),
            to_plain(A_X0),
            to_plain(A_X1),
            to_plain(A_X2),
            to_plain(A_S0),
            to_plain(A_S1),
            to_plain(A_S2),
            to_plain(A_S3),
            to_plain(A_C),
        ))

        return IssueProofPi0(
            A_X0=A_X0,
            A_X1=A_X1,
            A_X2=A_X2,
            A_S0=A_S0,
            A_S1=A_S1,
            A_S2=A_S2,
            A_S3=A_S3,
            A_C=A_C,
            z0=fr(r0 + c * msk.x0),
            z1=fr(r1 + c * msk.x1),
            z2=fr(r2 + c * msk.x2),
            zv=fr(rv + c * phi_alpha),
        )

    def _verify_issue_pi0(
        self,
        pp: PublicParams,
        user_id: int,
        cred: Credential,
        pi0: IssueProofPi0,
    ) -> bool:
        try:
            g2 = g2_dec(pp.g2)
            X0 = g2_dec(pp.X0)
            X1 = g2_dec(pp.X1)
            X2 = g2_dec(pp.X2)
            sigma = g1_dec(cred.sigma)
            sigma0 = g1_dec(cred.sigma0)
            sigma1 = g1_dec(cred.sigma1)
            sigma2 = g1_dec(cred.sigma2)
            sigma3 = g1_dec(cred.sigma3)
            C = g2_dec(cred.C)

            A_X0 = g2_dec(pi0.A_X0)
            A_X1 = g2_dec(pi0.A_X1)
            A_X2 = g2_dec(pi0.A_X2)
            A_S0 = g1_dec(pi0.A_S0)
            A_S1 = g1_dec(pi0.A_S1)
            A_S2 = g1_dec(pi0.A_S2)
            A_S3 = g1_dec(pi0.A_S3)
            A_C = g2_dec(pi0.A_C)

            z0 = fr(pi0.z0)
            z1 = fr(pi0.z1)
            z2 = fr(pi0.z2)
            zv = fr(pi0.zv)
        except Exception:
            return False

        c = fr(hash_to_int(
            "ISSUE_PI0",
            user_id,
            to_plain(pp.X0),
            to_plain(pp.X1),
            to_plain(pp.X2),
            to_plain(cred.sigma),
            to_plain(cred.sigma0),
            to_plain(cred.sigma1),
            to_plain(cred.sigma2),
            to_plain(cred.sigma3),
            to_plain(cred.C),
            to_plain(pi0.A_X0),
            to_plain(pi0.A_X1),
            to_plain(pi0.A_X2),
            to_plain(pi0.A_S0),
            to_plain(pi0.A_S1),
            to_plain(pi0.A_S2),
            to_plain(pi0.A_S3),
            to_plain(pi0.A_C),
        ))

        if not g2_eq(point_mul(g2, z0), point_add(A_X0, point_mul(X0, c))):
            return False
        if not g2_eq(point_mul(g2, z1), point_add(A_X1, point_mul(X1, c))):
            return False
        if not g2_eq(point_mul(g2, z2), point_add(A_X2, point_mul(X2, c))):
            return False

        if not g1_eq(point_mul(sigma, z0), point_add(A_S0, point_mul(sigma0, c))):
            return False
        if not g1_eq(point_mul(sigma, z1), point_add(A_S1, point_mul(sigma1, c))):
            return False
        if not g1_eq(point_mul(sigma, z2), point_add(A_S2, point_mul(sigma2, c))):
            return False

        if not g1_eq(point_mul(sigma2, zv), point_add(A_S3, point_mul(sigma3, c))):
            return False
        if not g2_eq(point_mul(X2, zv), point_add(A_C, point_mul(C, c))):
            return False

        return True

    def verify_issue(self, pp: PublicParams, user_id: int, cred: Credential) -> bool:
        return self.verify_issued_credential(pp, user_id, cred)

    def present(self, pp: PublicParams, user_id: int, cred: Credential, agent_id: str) -> AuthToken:
        r = fr(rand_scalar())
        t = fr(rand_scalar())
        g1 = g1_dec(pp.g1)
        g2 = g2_dec(pp.g2)
        X0 = g2_dec(pp.X0)
        X1 = g2_dec(pp.X1)
        g1_alpha = g1_dec(pp.g1_alpha)

        sigma = g1_dec(cred.sigma)
        omega = g2_dec(cred.omega_vec[agent_id])

        # Document notation:
        pj = cred.p_vec[agent_id]
        ltj = cred.lt_vec[agent_id]
        hj = cred.h_vec[agent_id]
        inv_t = inv_mod(t)
        Vj = g1_dec(cred.V_vec[agent_id])
        auth_base = point_sub(g1_alpha, Vj)

        # Document notation:
        # CT1 = X0 * X1^{ID_i} * g2^t
        # CT2 = g1^r * sigma'^t, where sigma' = sigma^r
        # CT3 = (g1^alpha / g1^{h_j})^{r/t}, U_j = omega_j^t
        sigma_prime = g1_enc(point_mul(sigma, r))
        sigma_prime_dec = g1_dec(sigma_prime)
        CT1 = g2_enc(point_add(point_add(X0, point_mul(X1, fr(user_id))), point_mul(g2, t)))
        CT2 = g1_enc(point_add(point_mul(g1, r), point_mul(sigma_prime_dec, t)))
        CT3 = g1_enc(point_mul(auth_base, mod(r * inv_t)))
        Uj = g2_enc(point_mul(omega, t))

        T = now_ts()

        # pi1: ZK-PoK{(ID_i, r, t): CT1=X0*X1^{ID_i}*g2^t,
        # CT2=g1^r*sigma'^t, CT3^t=(g1^alpha/g1^{h_j})^r}
        alpha_id = fr(rand_scalar())
        alpha_r = fr(rand_scalar())
        alpha_t = fr(rand_scalar())
        A1 = point_add(point_mul(X1, alpha_id), point_mul(g2, alpha_t))
        A2 = point_add(point_mul(g1, alpha_r), point_mul(sigma_prime_dec, alpha_t))
        A3 = point_sub(point_mul(auth_base, alpha_r), point_mul(g1_dec(CT3), alpha_t))

        c = self._auth_pi1_challenge(
            pp=pp,
            auth_base=auth_base,
            sigma_prime=sigma_prime_dec,
            CT1=g2_dec(CT1),
            CT2=g1_dec(CT2),
            CT3=g1_dec(CT3),
            A1=A1,
            A2=A2,
            A3=A3,
        )
        z_id = fr(alpha_id + c * fr(user_id))
        z_r = fr(alpha_r + c * r)
        z_t = fr(alpha_t + c * t)
        pi1 = AuthPi1(
            A1=g2_enc(A1),
            A2=g1_enc(A2),
            A3=g1_enc(A3),
            z_id=z_id,
            z_r=z_r,
            z_t=z_t,
        )

        return AuthToken(
            agent_id=agent_id,
            pj=pj,
            ltj=ltj,
            hj=hj,
            T=T,
            CT=CT1,
            R=CT2,
            CT3=CT3,
            sigma_prime=sigma_prime,
            Wj=Uj,
            pi1=pi1,
        )

    def _server_set_hash(self, agent_ids: list[str]) -> int:
        return hash_to_int("AUTH_GROUP_SET", sorted(agent_ids))

    def present_group(self, pp: PublicParams, user_id: int, cred: Credential, agent_ids: list[str]) -> GroupAuthToken:
        # Group one-shot presentation is intentionally disabled for now.
        raise NotImplementedError("present_group is temporarily disabled")

    def _auth_pi1_challenge(
        self,
        pp: PublicParams,
        auth_base,
        sigma_prime,
        CT1,
        CT2,
        CT3,
        A1,
        A2,
        A3,
    ) -> int:
        return fr(hash_to_int(
            "AUTH_PI1",
            to_plain(pp.g1),
            to_plain(pp.g2),
            to_plain(pp.X0),
            to_plain(pp.X1),
            to_plain(g1_enc(auth_base)),
            to_plain(g1_enc(sigma_prime)),
            to_plain(g2_enc(CT1)),
            to_plain(g1_enc(CT2)),
            to_plain(g1_enc(CT3)),
            to_plain(g2_enc(A1)),
            to_plain(g1_enc(A2)),
            to_plain(g1_enc(A3)),
        ))

    def _verify_auth_pi1(self, pp: PublicParams, token: AuthToken, auth_base) -> bool:
        try:
            g1 = g1_dec(pp.g1)
            g2 = g2_dec(pp.g2)
            X0 = g2_dec(pp.X0)
            X1 = g2_dec(pp.X1)
            sigma_prime = g1_dec(token.sigma_prime)
            CT1 = g2_dec(token.CT)
            CT2 = g1_dec(token.R)
            CT3 = g1_dec(token.CT3)
            A1 = g2_dec(token.pi1.A1)
            A2 = g1_dec(token.pi1.A2)
            A3 = g1_dec(token.pi1.A3)
            z_id = fr(token.pi1.z_id)
            z_r = fr(token.pi1.z_r)
            z_t = fr(token.pi1.z_t)
        except Exception:
            return False

        c = self._auth_pi1_challenge(
            pp=pp,
            auth_base=auth_base,
            sigma_prime=sigma_prime,
            CT1=CT1,
            CT2=CT2,
            CT3=CT3,
            A1=A1,
            A2=A2,
            A3=A3,
        )

        # X1^{z_id} * g2^{z_t} == A1 * (CT1/X0)^c
        ct1_base = point_sub(CT1, X0)
        left1 = point_add(point_mul(X1, z_id), point_mul(g2, z_t))
        right1 = point_add(A1, point_mul(ct1_base, c))
        if not g2_eq(left1, right1):
            return False
        # g1^{z_r} * sigma'^{z_t} == A2 * CT2^c
        left2 = point_add(point_mul(g1, z_r), point_mul(sigma_prime, z_t))
        right2 = point_add(A2, point_mul(CT2, c))
        if not g1_eq(left2, right2):
            return False
        # The public relation is expected to be identity:
        # (g1^alpha/g1^h_j)^r / CT3^t = 1.
        base_rel = point_sub(point_mul(auth_base, z_r), point_mul(CT3, z_t))
        if not g1_eq(base_rel, A3):
            return False
        return True

    def _permission_valid_days(self, policy: AuthPolicy, pj: int):
        return policy.permission_valid_days.get(pj, -1)

    def _token_fingerprint(self, token: AuthToken) -> int:
        return hash_to_int("AUTH_REPLAY", to_plain(token))

    def verify_auth(
        self,
        pp: PublicParams,
        agent: AgentRecord,
        token: AuthToken,
        policy: Optional[AuthPolicy] = None,
        replay_cache: Optional[Set[int]] = None,
    ) -> bool:
        policy = policy or self.default_policy
        if token.agent_id != agent.agent_id:
            return False
        if abs(now_ts() - token.T) > policy.max_clock_skew_seconds:
            return False

        valid_days = self._permission_valid_days(policy, token.pj)
        if valid_days == -1:
            return False
        if valid_days is not None:
            delta = token.T - token.ltj
            if delta < 0 or delta > valid_days * 24 * 3600:
                return False

        expected_hj = fr(hash_to_int(agent.agent_id, agent.ks, token.ltj))
        if token.hj != expected_hj:
            return False

        try:
            g1 = g1_dec(pp.g1)
            g1_alpha = g1_dec(pp.g1_alpha)
            auth_base = point_sub(g1_alpha, point_mul(g1, expected_hj))
        except Exception:
            return False

        if not self._verify_auth_pi1(pp, token, auth_base):
            return False

        try:
            g2 = g2_dec(pp.g2)
            X2 = g2_dec(pp.X2)

            sigma_prime = g1_dec(token.sigma_prime)
            CT1 = g2_dec(token.CT)
            CT2 = g1_dec(token.R)
            CT3 = g1_dec(token.CT3)
            Uj = g2_dec(token.Wj)
        except Exception:
            return False

        # Document-aligned core equation:
        # e(CT2, g2) == e(sigma', CT1) * e(CT3, U_j) * e(sigma', X2^{p_j})
        try:
            left = pairing(g2, CT2)
            right = pairing(CT1, sigma_prime)
            right *= pairing(Uj, CT3)
            right *= pairing(point_mul(X2, token.pj), sigma_prime)
            if left != right:
                return False
        except Exception:
            return False

        if replay_cache is not None:
            fp = self._token_fingerprint(token)
            if fp in replay_cache:
                return False
            replay_cache.add(fp)

        return True

    def verify_auth_group_member(
        self,
        pp: PublicParams,
        agent: AgentRecord,
        token: GroupAuthToken,
        policy: Optional[AuthPolicy] = None,
        replay_cache: Optional[Set[int]] = None,
    ) -> bool:
        # Group one-shot verification is intentionally disabled for now.
        raise NotImplementedError("verify_auth_group_member is temporarily disabled")


_ENGINE = MRAuth_BB()
DEFAULT_AUTH_POLICY = _ENGINE.default_policy


def setup_params(n_agents: int) -> dict:
    return _ENGINE.setup_params(n_agents)


def setup(n_agents: int) -> dict:
    return _ENGINE.setup(n_agents)


def ikeygen(para: dict) -> Tuple[PublicParams, MasterSecret]:
    return _ENGINE.ikeygen(para)


def register_agent(agent_table: Dict[str, AgentRecord], agent_id: str, pms: Dict[int, str]) -> AgentRecord:
    return _ENGINE.register_agent(agent_table, agent_id, pms)


def register(agent_table: Dict[str, AgentRecord], agent_id: str, pms: Dict[int, str]) -> AgentRecord:
    return _ENGINE.register(agent_table, agent_id, pms)


def agent_register_request(agent_id: str, pms: Dict[int, str]) -> AgentRegistrationRequest:
    return _ENGINE.agent_register_request(agent_id, pms)


def kgc_register_agent(
    agent_table: Dict[str, AgentRecord],
    req: AgentRegistrationRequest,
) -> Tuple[AgentRecord, AgentRegistrationResponse]:
    return _ENGINE.kgc_register_agent(agent_table, req)


def agent_store_shared_key(agent_secret_table: Dict[str, str], resp: AgentRegistrationResponse) -> None:
    _ENGINE.agent_store_shared_key(agent_secret_table, resp)


def estimate_registration_comm_bytes(
    req: AgentRegistrationRequest,
    resp: AgentRegistrationResponse,
) -> Dict[str, int]:
    return _ENGINE.estimate_registration_comm_bytes(req, resp)


def estimate_registration_storage_bytes(rec: AgentRecord) -> Dict[str, int]:
    return _ENGINE.estimate_registration_storage_bytes(rec)


def user_issue_request(user_id: int, req_prime: Dict[str, int], personal_info: Dict[str, str]) -> IssueRequest:
    return _ENGINE.user_issue_request(user_id, req_prime, personal_info)


def kgc_issue_credential(
    user_table: Dict[int, UserRecord],
    pp: PublicParams,
    msk: MasterSecret,
    agent_table: Dict[str, AgentRecord],
    req: IssueRequest,
) -> CredentialIssueResponse:
    return _ENGINE.kgc_issue_credential(user_table, pp, msk, agent_table, req)


def verify_issue_response(pp: PublicParams, user_id: int, resp: CredentialIssueResponse) -> bool:
    return _ENGINE.verify_issue_response(pp, user_id, resp)


def estimate_issue_comm_bytes(req: IssueRequest, resp: CredentialIssueResponse) -> Dict[str, int]:
    return _ENGINE.estimate_issue_comm_bytes(req, resp)


def estimate_issue_storage_bytes(rec: UserRecord, cred: Credential) -> Dict[str, int]:
    return _ENGINE.estimate_issue_storage_bytes(rec, cred)


def issue_credential(
    pp: PublicParams,
    msk: MasterSecret,
    agent_table: Dict[str, AgentRecord],
    req: IssueRequest,
) -> Credential:
    return _ENGINE.issue_credential(pp, msk, agent_table, req)


def issue(
    pp: PublicParams,
    msk: MasterSecret,
    agent_table: Dict[str, AgentRecord],
    req: IssueRequest,
) -> Credential:
    return _ENGINE.issue(pp, msk, agent_table, req)


def verify_issued_credential(pp: PublicParams, user_id: int, cred: Credential) -> bool:
    return _ENGINE.verify_issued_credential(pp, user_id, cred)


def verify_issue(pp: PublicParams, user_id: int, cred: Credential) -> bool:
    return _ENGINE.verify_issue(pp, user_id, cred)


def present(pp: PublicParams, user_id: int, cred: Credential, agent_id: str) -> AuthToken:
    return _ENGINE.present(pp, user_id, cred, agent_id)


def present_group(pp: PublicParams, user_id: int, cred: Credential, agent_ids: list[str]) -> GroupAuthToken:
    return _ENGINE.present_group(pp, user_id, cred, agent_ids)


def verify_auth(
    pp: PublicParams,
    agent: AgentRecord,
    token: AuthToken,
    policy: Optional[AuthPolicy] = None,
    replay_cache: Optional[Set[int]] = None,
) -> bool:
    return _ENGINE.verify_auth(pp, agent, token, policy=policy, replay_cache=replay_cache)


def verify_auth_group_member(
    pp: PublicParams,
    agent: AgentRecord,
    token: GroupAuthToken,
    policy: Optional[AuthPolicy] = None,
    replay_cache: Optional[Set[int]] = None,
) -> bool:
    return _ENGINE.verify_auth_group_member(pp, agent, token, policy=policy, replay_cache=replay_cache)


__all__ = [
    "PublicParams",
    "MasterSecret",
    "AuthPolicy",
    "AgentRecord",
    "UserRecord",
    "AgentRegistrationRequest",
    "AgentRegistrationResponse",
    "IssueRequest",
    "CredentialIssueResponse",
    "Credential",
    "IssueProofPi0",
    "AuthPi1",
    "GroupAuthEntry",
    "GroupAuthToken",
    "AuthToken",
    "MRAuth_BB",
    "setup",
    "setup_params",
    "ikeygen",
    "register",
    "register_agent",
    "agent_register_request",
    "kgc_register_agent",
    "agent_store_shared_key",
    "estimate_registration_comm_bytes",
    "estimate_registration_storage_bytes",
    "user_issue_request",
    "kgc_issue_credential",
    "verify_issue_response",
    "estimate_issue_comm_bytes",
    "estimate_issue_storage_bytes",
    "issue",
    "issue_credential",
    "verify_issue",
    "verify_issued_credential",
    "present",
    "present_group",
    "verify_auth",
    "verify_auth_group_member",
    "estimate_auth_token_bytes",
    "estimate_group_auth_token_bytes",
    "estimate_replay_entry_bytes",
    "estimate_credential_bytes",
    "estimate_agent_secret_table_bytes",
    "estimate_kgc_snapshot_bytes",
    "DEFAULT_AUTH_POLICY",
]
