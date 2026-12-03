import base64
import json
from datetime import datetime, timedelta, timezone

import jwt

from config import ALGORITHM, SECRET_KEY
from tests.helpers import register_and_login


def _b64(obj):
    return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()


def _bearer(token):
    return {"Authorization": f"Bearer {token}"}


def _exp(minutes):
    return int((datetime.now(timezone.utc) + timedelta(minutes=minutes)).timestamp())


def test_valid_token_is_accepted(api):
    headers = register_and_login(api, "alice")
    assert api.get("/scans", headers=headers).status_code == 200


def test_alg_none_token_is_rejected(api):
    register_and_login(api, "alice")  # the target user exists, so only the signature check can stop us
    forged = f"{_b64({'alg': 'none', 'typ': 'JWT'})}.{_b64({'sub': 'alice', 'exp': _exp(60)})}."
    assert api.get("/scans", headers=_bearer(forged)).status_code == 401


def test_token_signed_with_wrong_key_is_rejected(api):
    register_and_login(api, "alice")
    forged = jwt.encode({"sub": "alice", "exp": _exp(60)}, "a-different-key-" * 3, algorithm=ALGORITHM)
    assert api.get("/scans", headers=_bearer(forged)).status_code == 401


def test_expired_token_is_rejected(api):
    register_and_login(api, "alice")
    expired = jwt.encode({"sub": "alice", "exp": _exp(-5)}, SECRET_KEY, algorithm=ALGORITHM)
    assert api.get("/scans", headers=_bearer(expired)).status_code == 401


def test_token_without_expiry_is_rejected(api):
    register_and_login(api, "alice")
    no_exp = jwt.encode({"sub": "alice"}, SECRET_KEY, algorithm=ALGORITHM)
    assert api.get("/scans", headers=_bearer(no_exp)).status_code == 401


def test_other_hmac_algorithm_is_rejected(api):
    register_and_login(api, "alice")
    hs512 = jwt.encode({"sub": "alice", "exp": _exp(60)}, SECRET_KEY, algorithm="HS512")
    assert api.get("/scans", headers=_bearer(hs512)).status_code == 401
