"""Web Push encryption and VAPID signing (RFC 8291 / RFC 8292)."""

import base64
import json
import os
import time
import urllib.error
import urllib.request
from urllib.parse import urlparse

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def unb64(value):
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def public_bytes(key):
    return key.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)


def new_vapid_key():
    key = ec.generate_private_key(ec.SECP256R1())
    return b64(key.private_numbers().private_value.to_bytes(32, "big"))


def vapid_key(value):
    return ec.derive_private_key(int.from_bytes(unb64(value), "big"), ec.SECP256R1())


def valid_endpoint(endpoint):
    """Limit sends to browser push services; subscriptions are user supplied."""
    if not isinstance(endpoint, str) or len(endpoint) > 2048:
        return False
    try:
        parsed = urlparse(endpoint)
        host = (parsed.hostname or "").lower()
        return (parsed.scheme == "https" and parsed.port in (None, 443)
            and not parsed.username and not parsed.password and not parsed.fragment
            and bool(parsed.path) and host in {
                "fcm.googleapis.com", "updates.push.services.mozilla.com",
                "push.services.mozilla.com", "web.push.apple.com",
                "webpush.push.apple.com",
            })
    except ValueError:
        return False


def _hkdf(ikm, salt, info, length):
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info).derive(ikm)


def encrypted_body(payload, p256dh, auth):
    client_public = unb64(p256dh)
    client_key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), client_public)
    auth_secret = unb64(auth)
    if len(auth_secret) != 16:
        raise ValueError("Bad push auth key")
    server_key = ec.generate_private_key(ec.SECP256R1())
    server_public = public_bytes(server_key)
    shared = server_key.exchange(ec.ECDH(), client_key)
    ikm = _hkdf(shared, auth_secret,
                b"WebPush: info\x00" + client_public + server_public, 32)
    salt = os.urandom(16)
    content_key = _hkdf(ikm, salt, b"Content-Encoding: aes128gcm\x00", 16)
    nonce = _hkdf(ikm, salt, b"Content-Encoding: nonce\x00", 12)
    body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    cipher = AESGCM(content_key).encrypt(nonce, body + b"\x02", None)
    return salt + (4096).to_bytes(4, "big") + bytes([len(server_public)]) + server_public + cipher


def send(subscription, payload, private_value):
    endpoint = subscription["endpoint"]
    if not valid_endpoint(endpoint):
        raise ValueError("Invalid push endpoint")
    key = vapid_key(private_value)
    pub = public_bytes(key)
    origin = urlparse(endpoint)
    audience = "%s://%s" % (origin.scheme, origin.netloc)
    header = b64(b'{"typ":"JWT","alg":"ES256"}')
    claims = b64(json.dumps({"aud": audience, "exp": int(time.time()) + 3600,
                              "sub": "mailto:contact@example.invalid"},
                             separators=(",", ":")).encode())
    signed = (header + "." + claims).encode()
    der = key.sign(signed, ec.ECDSA(hashes.SHA256()))
    r, s = utils.decode_dss_signature(der)
    token = signed.decode() + "." + b64(r.to_bytes(32, "big") + s.to_bytes(32, "big"))
    request = urllib.request.Request(endpoint,
        data=encrypted_body(payload, subscription["p256dh"], subscription["auth"]),
        headers={"Content-Type": "application/octet-stream", "Content-Encoding": "aes128gcm",
                 "TTL": "86400", "Authorization": "vapid t=%s,k=%s" % (token, b64(pub))},
        method="POST")
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, request, fp, code, msg, headers, newurl):
            return None
    opener = urllib.request.build_opener(NoRedirect)
    try:
        with opener.open(request, timeout=10) as response:
            return response.status
    except urllib.error.HTTPError as exc:
        return exc.code
