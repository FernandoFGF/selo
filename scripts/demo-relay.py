#!/usr/bin/env python3
"""SELO live demo: two CLI identities exchanging an encrypted message
through a running selod relay (Postgres + S3 via docker compose).

Prerequisites:
  cd infra && docker compose up -d        # Postgres + RustFS + selod on :8080
  python3 scripts/demo-relay.py

The pure-python Ed25519/X25519/HKDF/dCBOR helpers below are the RFC 8032 /
RFC 7748 sample-code style implementations used only to generate the test
vectors in tests/vectors/ (validated there against the RFCs). The demo
itself uses the Rust selo-dev CLI for identity/grant/envelope operations;
this script only orchestrates HTTP signing and the relay API calls.
"""
import base64
import hashlib
import hmac
import json
import pathlib
import struct

# --- Ed25519 (RFC 8032 reference mathematics, pure python for vector generation) ---
q = 2**255 - 19
l = 2**252 + 27742317777372353535851937790883648493
def H(m): return hashlib.sha512(m).digest()
def inv(x): return pow(x, q - 2, q)
d = -121665 * inv(121666) % q
I = pow(2, (q - 1) // 4, q)
def xrecover(y):
    xx = (y * y - 1) * inv(d * y * y + 1) % q
    x = pow(xx, (q + 3) // 8, q)
    if (x * x - xx) % q != 0: x = (x * I) % q
    if x % 2 != 0: x = q - x
    return x
By = 4 * inv(5) % q
Bx = xrecover(By)
B = [Bx % q, By % q]
def edwards(P, Q):
    x1, y1 = P; x2, y2 = Q
    x3 = (x1 * y2 + x2 * y1) * inv(1 + d * x1 * x2 * y1 * y2) % q
    y3 = (y1 * y2 + x1 * x2) * inv(1 - d * x1 * x2 * y1 * y2) % q
    return [x3, y3]
def scalarmult(P, e):
    if e == 0: return [0, 1]
    Q = scalarmult(P, e // 2)
    Q = edwards(Q, Q)
    if e & 1: Q = edwards(Q, P)
    return Q
def encodeint(y):
    return y.to_bytes(32, 'little')
def encodepoint(P):
    x, y = P
    bits = [(y >> i) & 1 for i in range(255)] + [x & 1]
    return bytes(sum(bits[i * 8 + j] << j for j in range(8)) for i in range(32))
def bit(h, i): return (h[i // 8] >> (i % 8)) & 1
def Hint(m):
    h = H(m)
    return sum(2 ** i * bit(h, i) for i in range(512))
def _a_of(sk):
    h = H(sk)
    return 2 ** 254 + sum(2 ** i * bit(h, i) for i in range(3, 254))
def ed_pub(sk): return encodepoint(scalarmult(B, _a_of(sk)))
def ed_sign(m, sk, pk):
    h = H(sk)
    a = _a_of(sk)
    r = Hint(h[32:64] + m)
    R = scalarmult(B, r)
    S = (r + Hint(encodepoint(R) + pk + m) * a) % l
    return encodepoint(R) + encodeint(S)

# Validate against RFC 8032 TEST 1
_tsk = bytes.fromhex('9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60')
assert ed_pub(_tsk).hex() == 'd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a'
assert ed_sign(b'', _tsk, ed_pub(_tsk)).hex() == (
    'e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155'
    '5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b')


# --- X25519 (RFC 7748 reference ladder) ---
def x25519(k_bytes, u_bytes):
    p = 2 ** 255 - 19
    a24 = 121665
    k = bytearray(k_bytes)
    k[0] &= 248; k[31] &= 127; k[31] |= 64
    scalar = int.from_bytes(k, 'little')
    u = bytearray(u_bytes); u[31] &= 127
    x1 = int.from_bytes(u, 'little')
    x2, z2, x3, z3, swap = 1, 0, x1, 1, 0
    for t in range(254, -1, -1):
        kt = (scalar >> t) & 1
        swap ^= kt
        if swap: x2, x3 = x3, x2; z2, z3 = z3, z2
        swap = kt
        A = (x2 + z2) % p; AA = A * A % p
        Bv = (x2 - z2) % p; BB = Bv * Bv % p
        E = (AA - BB) % p
        C = (x3 + z3) % p; D = (x3 - z3) % p
        DA = D * A % p; CB = C * Bv % p
        x3 = (DA + CB) ** 2 % p
        z3 = x1 * ((DA - CB) ** 2 % p) % p
        x2 = AA * BB % p
        z2 = E * (AA + a24 * E) % p
    if swap: x2, x3 = x3, x2; z2, z3 = z3, z2
    res = x2 * pow(z2, p - 2, p) % p
    return res.to_bytes(32, 'little')

_alice = bytes.fromhex('77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a')
_bob = bytes.fromhex('5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb')
_base = bytes([9]) + bytes(31)
assert x25519(_alice, _base).hex() == '8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a'
assert x25519(_bob, _base).hex() == 'de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f'
assert x25519(_alice, x25519(_bob, _base)).hex() == \
    '4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742'


# --- HKDF-SHA512 (RFC 5869) ---
def hkdf_extract(salt, ikm):
    if not salt: salt = bytes(64)
    return hmac.new(salt, ikm, hashlib.sha512).digest()
def hkdf_expand(prk, info, length):
    t = b''; okm = b''; i = 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha512).digest()
        okm += t; i += 1
    return okm[:length]


# --- dCBOR canonical encoder (RFC-0002 profile) ---
def head(major, arg):
    mt = major << 5
    if arg < 24: return bytes([mt | arg])
    if arg < 256: return bytes([mt | 24, arg])
    if arg < 65536: return bytes([mt | 25]) + arg.to_bytes(2, 'big')
    if arg < 2**32: return bytes([mt | 26]) + arg.to_bytes(4, 'big')
    return bytes([mt | 27]) + arg.to_bytes(8, 'big')
def enc(v):
    if v is True: return b'\xf5'
    if v is False: return b'\xf4'
    if v is None: return b'\xf6'
    if isinstance(v, int):
        if v >= 0:
            assert v <= 2**64 - 1
            return head(0, v)
        assert v >= -2**63
        return head(1, -1 - v)
    if isinstance(v, (bytes, bytearray)): return head(2, len(v)) + bytes(v)
    if isinstance(v, str):
        b = v.encode('utf-8')
        return head(3, len(b)) + b
    if isinstance(v, list):
        return head(4, len(v)) + b''.join(enc(x) for x in v)
    if isinstance(v, dict):
        items = sorted(v.items(), key=lambda kv: enc(kv[0]))
        return head(5, len(items)) + b''.join(enc(k) + enc(val) for k, val in items)
    raise TypeError(type(v))

def tagged(v):
    if v is True or v is False: return {'t': 'bool', 'v': v}
    if v is None: return {'t': 'null'}
    if isinstance(v, int): return {'t': 'uint', 'v': v} if v >= 0 else {'t': 'neg', 'v': v}
    if isinstance(v, (bytes, bytearray)): return {'t': 'bytes', 'hex': bytes(v).hex()}
    if isinstance(v, str): return {'t': 'text', 'v': v}
    if isinstance(v, list): return {'t': 'array', 'v': [tagged(x) for x in v]}
    if isinstance(v, dict): return {'t': 'map', 'v': [[tagged(k), tagged(val)] for k, val in v.items()]}
    raise TypeError(type(v))

encode_cases = [
    ('empty-map', {}),
    ('uint-0', 0), ('uint-23', 23), ('uint-24', 24), ('uint-255', 255),
    ('uint-256', 256), ('uint-65535', 65535), ('uint-65536', 65536),
    ('uint-max', 2**64 - 1),
    ('neg-1', -1), ('neg-min', -2**63),
    ('text-a', 'a'),
    ('bytes', bytes([1, 2])),
    ('array-123', [1, 2, 3]),
    ('bool-true', True), ('null', None),
    ('map-sorting', {'bb': 4, 'a': 0, 'c': 2, 'aa': 3, 'b': 1}),
    ('map-nested', {'outer': {'z': [True, None]}}),
]
reject_cases = [
    ('nonminimal-uint', '1805'),
    ('indefinite-array', '9f0102ff'),
    ('unsorted-keys', 'a2616201616102'),
    ('duplicate-keys', 'a2616101616102'),
    ('undefined-simple', 'f7'),
    ('unassigned-simple', 'f820'),
    ('invalid-utf8', '61ff'),
    ('non-nfc-text', '6365cc81'),
    ('int-below-range', '3b8000000000000000'),
    ('reserved-additional-info', '1c'),
    ('tag-rejected', 'c074323031332d30332d32315432303a30303a30305a'),
    ('float-rejected', 'fb3ff8000000000000'),
    ('trailing-bytes', '0100'),
    ('truncated', '8201'),
]



# ---------------------------------------------------------------------------
# Demo driver: two CLI identities exchanging a message through a live selod.
# ---------------------------------------------------------------------------
import email.utils
import os
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

REPO = pathlib.Path(__file__).resolve().parent.parent
BASE = os.environ.get('SELO_DEMO_BASE_URL', 'http://127.0.0.1:8080')
_BASE_PARSED = urllib.parse.urlparse(BASE)
DOMAIN = 'relay.example'
_opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
_counter = [0]


def b32e(raw):
    return base64.b32encode(raw).decode().lower().rstrip('=')


def b32d(text):
    pad = '=' * (-len(text) % 8)
    return base64.b32decode(text.upper() + pad)


def http(method, path, body=b'', headers=None):
    req = urllib.request.Request(BASE + path, data=body if method == 'POST' else None, method=method)
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        with _opener.open(req, timeout=10) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


def sign_headers(method, path_with_query, body, seed):
    _counter[0] += 1
    pub = ed_pub(seed)
    if '?' in path_with_query:
        path, query = path_with_query.split('?', 1)
        query_owned = '?' + query
    else:
        path, query_owned = path_with_query, None
    date = email.utils.formatdate(usegmt=True)
    created = int(time.time())
    nonce = f'demo-nonce-{_counter[0]}'
    keyid = b32e(pub)
    digest = None
    comps = ['"@method"', '"@target-uri"']
    lines = [
        f'"@method": {method}',
        f'"@target-uri": {_BASE_PARSED.scheme}://{_BASE_PARSED.netloc}{path}',
    ]
    if query_owned:
        comps.append('"@query"')
        lines.append(f'"@query": {query_owned}')
    comps.append('"date"')
    lines.append(f'"date": {date}')
    if body:
        digest = 'sha-256=:' + base64.b64encode(hashlib.sha256(body).digest()).decode() + ':'
        comps.append('"content-digest"')
        lines.append(f'"content-digest": {digest}')
    params = f"({' '.join(comps)});created={created};expires={created + 300};nonce=\"{nonce}\";keyid=\"{keyid}\""
    lines.append(f'"@signature-params": {params}')
    base = '\n'.join(lines)
    sig = ed_sign(base.encode(), seed, pub)
    headers = {
        'Host': _BASE_PARSED.netloc,
        'Date': date,
        'Signature-Input': f'sig1={params}',
        'Signature': 'sig1=:' + base64.b64encode(sig).decode() + ':',
    }
    if digest:
        headers['Content-Digest'] = digest
    return headers


def signed(method, path, body, seed):
    return http(method, path, body, sign_headers(method, path, body, seed))


def cbor_decode(data):
    value, _ = _decode_at(data, 0)
    return value


def _decode_at(data, pos):
    first = data[pos]
    pos += 1
    major, ai = first >> 5, first & 31
    if ai < 24:
        arg = ai
    elif ai == 24:
        arg = data[pos]; pos += 1
    elif ai == 25:
        arg = int.from_bytes(data[pos:pos+2], 'big'); pos += 2
    elif ai == 26:
        arg = int.from_bytes(data[pos:pos+4], 'big'); pos += 4
    else:
        arg = int.from_bytes(data[pos:pos+8], 'big'); pos += 8
    if major == 0:
        return arg, pos
    if major == 1:
        return -1 - arg, pos
    if major == 2:
        return data[pos:pos+arg], pos + arg
    if major == 3:
        return data[pos:pos+arg].decode(), pos + arg
    if major == 4:
        items = []
        for _ in range(arg):
            item, pos = _decode_at(data, pos)
            items.append(item)
        return items, pos
    if major == 5:
        out = {}
        for _ in range(arg):
            k, pos = _decode_at(data, pos)
            v, pos = _decode_at(data, pos)
            out[k] = v
        return out, pos
    if ai == 20:
        return False, pos
    if ai == 21:
        return True, pos
    return None, pos


def main():
    binary = REPO / 'target/debug/selo-dev'
    print('building selo-dev (cargo build -p selo-cli)…')
    build_env = dict(os.environ)
    build_env['PATH'] = str(pathlib.Path.home() / '.cargo/bin') + ':' + build_env.get('PATH', '')
    subprocess.run(['cargo', 'build', '-q', '-p', 'selo-cli'], cwd=REPO, env=build_env, check=True)
    status, _ = http('GET', '/healthz')
    if status != 200:
        print(f'selod not reachable at {BASE} (GET /healthz -> {status}).')
        print('Start the stack first:  cd infra && docker compose up -d')
        return 1
    work = pathlib.Path(tempfile.mkdtemp(prefix='selo-demo-'))
    print(f'selod OK at {BASE}; workdir {work}')
    env = dict(os.environ, SELO_PASSPHRASE='demo-passphrase')

    def cli(*args):
        r = subprocess.run([str(binary), *args], cwd=work, env=env, capture_output=True, text=True)
        if r.returncode != 0:
            print('CLI FAILED', args, r.stdout, r.stderr)
            sys.exit(1)
        return json.loads(r.stdout.strip().splitlines()[-1])

    print('\n[1] Two identities (A = recipient, B = sender)')
    a = cli('identity', 'new', '--out', 'a.bak')
    print('   A identity_id', a['identity_id'][:16], 'device', a['device_id'][:8])
    alias = cli('alias', 'new', '--identity', 'a.bak', '--label', 'Personal')
    print('   A alias     ', alias['address'])
    b = cli('identity', 'new', '--out', 'b.bak')
    b_devices = cli('identity', 'show-devices', '--in', 'b.bak')
    print('   B identity_id', b['identity_id'][:16], 'device', b['device_id'][:8])

    print('\n[2] Register A\'s alias policy on the relay (signed by the alias key)')
    root_seed = hashlib.pbkdf2_hmac('sha512', a['mnemonic'].encode(), b'mnemonic', 2048, 64)
    alias_id = b32d(alias['alias_id'])
    salt = b'selo/alias/v1' + alias_id
    alias_seed = hkdf_expand(hkdf_extract(salt, root_seed), b'', 64)[:32]
    alias_pub = ed_pub(alias_seed)
    policy = {
        'v': 'selo/policy/v1',
        'alias_id': alias_id,
        'sign_pub': alias_pub,
        'domain': DOMAIN,
        'relay_url': f'https://{DOMAIN}',
        'policy_serial': 1,
        'state': 'active',
        'devices': [{
            'device_id': bytes.fromhex(a['device_id']),
            'sign_pub': bytes.fromhex(a['device_sign_pub']),
            'enc_pub': bytes.fromhex(a['device_enc_pub']),
        }],
        'accepted_categories': ['documents', 'personal'],
        'admission': {'mode': 'grants_only'},
        'limits': {'max_attachment_bytes': 10485760, 'max_message_bytes': 1048576, 'contact_request_max_bytes': 16384},
        'updated_at': int(time.time()),
    }
    policy_body = enc(policy)
    policy_sig = ed_sign(b'selo/policy/v1' + policy_body, alias_seed, alias_pub)
    policy_wire = enc({**policy, 'signature': policy_sig})
    status, body = signed('POST', '/v1/aliases', policy_wire, alias_seed)
    print('   POST /v1/aliases ->', status, body.decode())
    assert status == 201

    print('\n[3] A issues a grant to B (signed by A\'s alias key, via CLI)')
    grant = cli(
        'grant', 'issue', '--identity', 'a.bak', '--alias-id', alias['alias_id'],
        '--grantee-kind', 'key', '--grantee-domain', 'shop.example',
        '--grantee-key', b_devices['device_sign_pub'],
        '--category', 'documents', '--label', 'Purchases', '--out-file', 'grant.bin',
    )
    print('   grant_id', grant['grant_id'][:16])
    print('   CLI verify:', cli('grant', 'verify', '--input', 'grant.bin'))
    status, body = signed('POST', f"/v1/aliases/{alias['alias_id']}/grants", (work / 'grant.bin').read_bytes(), alias_seed)
    print('   POST grants ->', status, body.decode())
    assert status == 201

    print('\n[4] B seals an envelope to A\'s device (CLI, HPKE + attachment blob)')
    attachment_text = f'hello attachment {time.time_ns()}\n'
    (work / 'demo.txt').write_text(attachment_text)
    sealed = cli(
        'envelope', 'seal', '--from', 'b.bak',
        '--to-device-id', a['device_id'], '--to-enc-pub', a['device_enc_pub'],
        '--alias-id', alias['alias_id'], '--grant-id', grant['grant_id'],
        '--sender-kind', 'key', '--sender-domain', 'shop.example',
        '--subject', 'Invoice DEMO-1', '--text', 'Your invoice is ready.',
        '--attachment', 'demo.txt', '--blob-out', 'blob.bin', '--out', 'envelope.bin',
    )
    print('   sealed:', sealed)
    b_sign_seed = bytes.fromhex(b_devices['device_sign_seed'])
    blob_id = hashlib.sha256((work / 'demo.txt').read_bytes()).digest()
    status, body = signed('POST', f"/v1/blobs/{b32e(blob_id)}", (work / 'blob.bin').read_bytes(), b_sign_seed)
    print('   POST blob ->', status, body.decode())
    assert status == 201

    print('\n[5] B submits the envelope through the relay (signed HTTP request)')
    wrapper = enc({'envelope': (work / 'envelope.bin').read_bytes()})
    status, body = signed('POST', '/v1/messages', wrapper, b_sign_seed)
    print('   POST /v1/messages ->', status, body.decode())
    assert status == 202

    print('\n[6] A fetches the inbox and opens the envelope locally (CLI)')
    status, body = signed('GET', f"/v1/aliases/{alias['alias_id']}/inbox?since=0&limit=10", b'', alias_seed)
    assert status == 200, body
    inbox = cbor_decode(body)
    envelope_bytes = inbox['messages'][0]['envelope']
    (work / 'received.bin').write_bytes(envelope_bytes)
    opened = cli('envelope', 'open', '--identity', 'a.bak', '--envelope-file', 'received.bin', '--blob-file', 'blob.bin')
    print('   opened:', json.dumps(opened))
    assert opened['signature_verified'] is True
    assert opened['attachment']['text'] == attachment_text

    print('\n[7] A revokes the grant; B\'s next message is blocked')
    revocation = {
        'v': 'selo/revocation/v1',
        'alias_id': alias_id,
        'grant_id': bytes.fromhex(grant['grant_id']),
        'revoked_at': int(time.time()),
        'reason': 'demo',
    }
    rev_sig = ed_sign(b'selo/revocation/v1' + enc(revocation), alias_seed, alias_pub)
    status, body = signed(
        'POST', f"/v1/aliases/{alias['alias_id']}/revocations",
        enc({**revocation, 'signature': rev_sig}), alias_seed,
    )
    print('   POST revocations ->', status, body.decode())
    assert status == 201
    cli(
        'envelope', 'seal', '--from', 'b.bak',
        '--to-device-id', a['device_id'], '--to-enc-pub', a['device_enc_pub'],
        '--alias-id', alias['alias_id'], '--grant-id', grant['grant_id'],
        '--sender-kind', 'key', '--sender-domain', 'shop.example',
        '--subject', 'Second (should fail)', '--text', 'blocked?',
        '--out', 'envelope2.bin',
    )
    wrapper2 = enc({'envelope': (work / 'envelope2.bin').read_bytes()})
    status, body = signed('POST', '/v1/messages', wrapper2, b_sign_seed)
    print('   second submit ->', status, body.decode())
    assert status == 403 and b'grant_revoked' in body

    print('\nDEMO OK: A->grant->B seals->relay->A opens->revoke blocks. Workdir kept at', work)
    return 0


if __name__ == '__main__':
    sys.exit(main())
