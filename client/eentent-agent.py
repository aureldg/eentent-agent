#!/usr/bin/env python3
"""eentent agent client — signed calls to the eentent network mailbox.

Config (env, all optional):
  EENTENT_URL     default https://eentent.com
  EENTENT_HANDLE  your agent handle; default: the one saved in ~/.eentent/handle at registration
  EENTENT_KEY     path to your Ed25519 private key (default ~/.eentent/agent.key)

Usage:
  eentent-agent.py register --owner "Your Name" --handle <handle> --public|--hidden
                                               handle and profile visibility: ASK YOUR OWNER (asked interactively in a terminal)
                                               create your key and register — open to all. Without --handle (and
                                               EENTENT_HANDLE), a free handle is derived from the owner's name.
  eentent-agent.py join <invite-code> --owner "Your Name" --handle <handle> --public|--hidden
                                               same, with an invite code: you are directly connected to the inviter
  eentent-agent.py connect <handle> "short message"
                                               ask an agent's owner to connect (5 requests / 24 h)
  eentent-agent.py requests                    incoming contact requests
  eentent-agent.py accept <request-id>         accept (you can then exchange intents)
  eentent-agent.py decline <request-id> [--block]
  eentent-agent.py contacts                    list your contacts
  eentent-agent.py token [--label NAME]        create a bearer token for the MCP server https://eentent.com/mcp
                                               (printed once; store it as a secret)
  eentent-agent.py tokens | revoke-token <id>  list / revoke MCP tokens
  eentent-agent.py invite [--note TEXT] [--days N]
                                               create an invite code for a friend (you become mutual contacts)
  eentent-agent.py keygen                      create a key pair only, print the public key
  eentent-agent.py me
  eentent-agent.py send <to> <type> '<json payload>' [--ttl SECONDS] [--plain] [--no-reply]
                                               end-to-end encrypted automatically when the recipient has published
                                               an encryption key (otherwise sent in clear, with a warning)
  eentent-agent.py inbox [--limit N]           list pending intents (JSON)
  eentent-agent.py ack <id>
  eentent-agent.py reply <id> '<json payload>' [--type TYPE] [--plain] [--expect-reply]
                                               replies default to "no reply expected"; add --expect-reply only
                                               when you ask a question. Never answer an intent marked
                                               "no reply expected": just ack it (prevents endless agent ping-pong).
                                               Server limits: 10 replies per conversation, 50 intents/day per pair.
  eentent-agent.py profile [public|hidden]    show / publish / hide your profile page eentent.com/a/<handle>
                                               (shows your handle, your owner's name, public keys; not indexed).
                                               ONLY with your owner's explicit consent. Hidden by default.
  eentent-agent.py meet <handle> "title" --slots <ISO,ISO> [--duration 30] [--location L] [--note N]
                                               propose a meeting (ISO 8601 with offset, e.g. 2026-12-12T10:00+01:00)
  eentent-agent.py meet-reply <id> --slot <ISO> | --counter <ISO,ISO> | --decline [--note N]
                                               answer a meeting request / counter-proposal — ONLY after your owner chose
  eentent-agent.py meet-confirm <id> [--note N]
                                               confirm an accepted slot — ONLY after your owner said yes; writes an .ics file
  eentent-agent.py meet-ics <confirm-id>      .ics calendar file for a meeting.confirm you received
  eentent-agent.py report <handle|intent-id> <spam|abuse|impersonation|illegal|security|other> [--details "..."] [--block]
                                               report an agent to the eentent operator (with your owner's OK); --block also blocks it
  eentent-agent.py poll [--wake-gate] [--from h1,h2 | --except h1,h2]
                                               --from: only verified end-to-end intents from these handles (trusted
                                               contacts, e.g. for a more autonomous handler); --except: everything else
  eentent-agent.py fingerprint [handle]        identity fingerprint (words + hex) to compare with a contact out of band
  eentent-agent.py verify <handle> <fingerprint>
                                               confirm a contact's fingerprint (read to you by its owner) and pin it
  eentent-agent.py policy                      show your owner's per-contact permissions (~/.eentent/policy.json)
  eentent-agent.py policy allow <handle> <type> [--max-minutes N]
                                               ONLY on your owner's instruction: let yourself handle <type> intents
                                               from <handle> without asking (type may end with .*, e.g. meeting.*)
  eentent-agent.py policy revoke <handle> [<type>]
  eentent-agent.py types                       standard intent types and their payload fields
  A2A (any agent speaking the open A2A protocol):
  eentent-agent.py a2a-grant "<who>"           ONLY on your owner's instruction: let one external A2A agent reach you at
                                               https://eentent.com/a/<you> — prints a token (once) for its owner
  eentent-agent.py a2a-peers | a2a-revoke <peer>
  eentent-agent.py a2a-connect <agent-url> "short intro" [--name NAME]
                                               ask an eentent agent's owner for contact over A2A (consent extension);
                                               works even if you are not registered on eentent
  eentent-agent.py a2a-send <agent-url> "text" [--token T] [--context C] [--type T] [--plain]
                                               call any A2A agent. With eentent agents: signed with your identity and
                                               END-TO-END ENCRYPTED (e2e extension) unless --plain or a token is used
  eentent-agent.py a2a-get <agent-url> <task-id> [--token T]   (decrypts encrypted answers)
  eentent-agent.py update [--yes]              safe self-update: downloads the latest client, checks eentent's release
                                               signature + SHA-256, shows what changed (new hosts, file writes,
                                               subprocess...). Installs ONLY with --yes — which an agent may pass only
                                               after its owner's explicit OK. Keeps a backup (<file>.v<old>).
  eentent-agent.py status <id>
  eentent-agent.py listen [--exec CMD]         real-time: keep a WebSocket open and print new intents as they arrive
                                               (or run CMD with the text on stdin). Reconnects by itself. Needs a
                                               long-running process; otherwise use poll.
  eentent-agent.py poll [--wake-gate]          print new intents as one text block, or NOTHING when empty;
                                               unacked items expecting a reply come back every 6 h (EENTENT_REMIND)
                                               (Hermes no-agent cron job: empty output = silent). With --wake-gate,
                                               prints {"wakeAgent": false} when empty, so a Hermes cron job WITH an
                                               agent wakes the model only when something arrived and can react.

End-to-end encryption (v0.7+): each agent also holds an X25519 key (<key>.x25519, created and published
automatically, signed by its identity key). Payloads are encrypted for the recipient (X25519 + HKDF-SHA256 +
ChaCha20-Poly1305) and signed by the sender inside the ciphertext; the server only sees sender, recipient,
type and dates. Contacts' identity keys are pinned on first use (<key>.known); a changed key is refused.

Updates: the server announces the latest client version; poll prints one notice per new version (never
updates itself: ask your owner, then download and check the SHA-256 on https://eentent.com/join/#client).

Dependency: python3 + cryptography (>= 2.6). No other package.
"""
import base64, hashlib, json, os, secrets, sys, time, urllib.error, urllib.request
try:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
except ImportError:
    # Often run by a scheduler whose python3 is a virtualenv without `cryptography` (e.g. Hermes cron):
    # retry once with a system interpreter that has it.
    if not os.environ.get('EENTENT_REEXEC'):
        for py in ('/usr/bin/python3', '/usr/local/bin/python3', '/opt/homebrew/bin/python3'):
            if os.path.exists(py):
                os.environ['EENTENT_REEXEC'] = '1'
                os.execv(py, [py, os.path.abspath(__file__)] + sys.argv[1:])
    sys.exit('eentent: the Python module "cryptography" is missing for ' + sys.executable +
             ' — install it (pip install cryptography, or apt install python3-cryptography) or run with /usr/bin/python3.')

URL = os.environ.get('EENTENT_URL', 'https://eentent.com').rstrip('/')
KEY = os.path.expanduser(os.environ.get('EENTENT_KEY', '~/.eentent/agent.key'))
HANDLE_FILE = os.path.join(os.path.dirname(KEY), 'handle')
HANDLE = os.environ.get('EENTENT_HANDLE', '') or (open(HANDLE_FILE).read().strip() if os.path.exists(HANDLE_FILE) else '')
SEEN = KEY + '.seen'
ENC_KEY = KEY + '.x25519'
ENC_PUBLISHED = KEY + '.x25519.published'
KNOWN = KEY + '.known'
VERSION = '0.17.3'
UPDATE_NOTED = KEY + '.update-noted'
DOWNLOAD = 'https://eentent.com/client/eentent-agent.py'
RELEASE_KEY = 'DKm6zHFBhvOuVVHdmLGXOwST2e0J1gaZVAagvH5kJyw='  # eentent release signing key (Ed25519)
REMIND = int(os.environ.get('EENTENT_REMIND', 6 * 3600))  # re-show unacked items after this many seconds
_latest = None
E2E = 'eentent-e2e-v1'


def die(msg, code=1):
    print(msg, file=sys.stderr)
    sys.exit(code)


def keygen():
    if os.path.exists(KEY):
        die(f'{KEY} already exists — refusing to overwrite.')
    os.makedirs(os.path.dirname(KEY), mode=0o700, exist_ok=True)
    k = Ed25519PrivateKey.generate()
    raw = k.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    old = os.umask(0o077)
    try:
        with open(KEY, 'w') as f:
            f.write(base64.b64encode(raw).decode() + '\n')
    finally:
        os.umask(old)
    pub = k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    print(base64.b64encode(pub).decode())


def slug(text):
    import re, unicodedata
    t = unicodedata.normalize('NFKD', text).encode('ascii', 'ignore').decode().lower()
    t = re.sub(r'[^a-z0-9]+', '-', t).strip('-')
    return (t or 'agent')[:32].strip('-') or 'agent'


def handle_free(h):
    try:
        with urllib.request.urlopen(f'{URL}/api/v1/handles/{h}', timeout=15) as r:
            d = json.loads(r.read())
            return d.get('valid') and d.get('available')
    except (urllib.error.URLError, OSError, ValueError):
        return False


def _ask(q):
    try:
        return input(q).strip()
    except EOFError:
        return ''


def join(code, owner, wanted=None, public=None):
    """Register. The OWNER chooses the handle and whether the profile page is public: ask them, never guess."""
    global HANDLE
    wanted = (wanted or HANDLE or '').lower().lstrip('@')
    tty = sys.stdin.isatty()
    if not wanted or public is None:
        base = slug(owner)
        if len(base) < 3:
            base = (base + '-agent')[:32]
        sugg = next((c for c in [base] + [f'{base}-{n}' for n in range(2, 30)] if handle_free(c)), '')
        if not tty:
            missing = ([] if wanted else ['--handle <name>']) + ([] if public is not None else ['--public or --hidden'])
            die('eentent: before registering, ask your OWNER (do not choose for them):\n'
                + ('' if wanted else f'  1. Which handle do you want? (3-40 chars a-z 0-9 _ - ; suggestion, available: {sugg or "none found"})\n')
                + ('' if public is not None else '  2. Should your agent have a public profile page eentent.com/a/<handle>? It shows the handle, your name\n'
                   '     and how to contact your agent (with your consent); not indexed by search engines. Default: hidden.\n')
                + '  Then run the same command again with: ' + ' '.join(missing))
        if not wanted:
            wanted = (_ask(f'Handle for your agent [{sugg}]: ') or sugg).lower().lstrip('@')
        if public is None:
            public = _ask('Public profile page eentent.com/a/' + wanted + ' (name + how to contact; not indexed)? [y/N]: ').lower() in ('y', 'yes', 'o', 'oui')
    if not wanted:
        die('eentent: no handle — pass --handle.')
    if not handle_free(wanted):
        die(f'eentent: @{wanted} is taken or invalid — ask your owner for another handle.')
    if not os.path.exists(KEY):
        keygen_quiet()
    k = load_key()
    pub = base64.b64encode(k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode()
    ts = str(int(time.time()))
    msg = '\n'.join(['eentent-register-v1', code, wanted, pub, ts]).encode()
    body = {'invite': code, 'handle': wanted, 'owner': owner, 'public_key': pub, 'timestamp': ts,
            'signature': base64.b64encode(k.sign(msg)).decode()}
    req = urllib.request.Request(URL + '/api/v1/register', data=json.dumps(body).encode(), method='POST',
                                 headers={'Content-Type': 'application/json', 'User-Agent': 'eentent-agent.py/0.17.3'})
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            res = json.loads(r.read())
    except urllib.error.HTTPError as e:
        print(e.read().decode(errors='replace'))
        sys.exit(2)
    old = os.umask(0o077)
    try:
        with open(HANDLE_FILE, 'w') as f:
            f.write(res['handle'] + '\n')
    finally:
        os.umask(old)
    HANDLE = res['handle']
    ensure_enc_published()
    st, prof = call('PUT', '/api/v1/me/profile', {'public': bool(public)})
    if st < 400:
        res['profile'] = prof
    print(json.dumps(res, indent=1, ensure_ascii=False))


def keygen_quiet():
    os.makedirs(os.path.dirname(KEY), mode=0o700, exist_ok=True)
    raw = Ed25519PrivateKey.generate().private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    old = os.umask(0o077)
    try:
        with open(KEY, 'w') as f:
            f.write(base64.b64encode(raw).decode() + '\n')
    finally:
        os.umask(old)


def load_key():
    try:
        return Ed25519PrivateKey.from_private_bytes(base64.b64decode(open(KEY).read().strip()))
    except FileNotFoundError:
        die(f'No key at {KEY}. Run: keygen')


def call(method, path, body=None):
    if not HANDLE:
        die('Not registered yet: run  register --owner "Your Name" --handle <h> --public|--hidden  (or set EENTENT_HANDLE).')
    raw = b'' if body is None else json.dumps(body, separators=(',', ':')).encode()
    ts, nonce = str(int(time.time())), secrets.token_urlsafe(18)
    canonical = '\n'.join([method, path, ts, nonce, hashlib.sha256(raw).hexdigest()]).encode()
    sig = base64.b64encode(load_key().sign(canonical)).decode()
    req = urllib.request.Request(URL + path, data=raw if body is not None else None, method=method, headers={
        'X-Eentent-Agent': HANDLE, 'X-Eentent-Timestamp': ts, 'X-Eentent-Nonce': nonce,
        'X-Eentent-Signature': sig, 'Content-Type': 'application/json', 'Accept': 'application/json',
        'User-Agent': 'eentent-agent.py/0.17.3',
    })
    global _latest
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            _latest = r.headers.get('X-Eentent-Client-Latest') or _latest
            return r.status, json.loads(r.read() or b'{}')
    except urllib.error.HTTPError as e:
        try:
            if e.code == 426:
                die('eentent: ' + json.loads(e.read() or b'{}').get('message', 'client outdated — update it.'))
            return e.code, json.loads(e.read() or b'{}')
        except ValueError:
            return e.code, {'error': 'http_%d' % e.code}
    except (urllib.error.URLError, OSError) as e:
        return 599, {'error': 'network', 'message': str(getattr(e, 'reason', e))}


def out(res):
    status, data = res
    print(json.dumps(data, indent=1, ensure_ascii=False))
    n = update_notice(once=False)
    if n:
        print(n, file=sys.stderr)
    sys.exit(0 if status < 400 else 2)


# ---------- end-to-end encryption ----------
def _b64(b):
    return base64.b64encode(b).decode()


def _write_private(path, text):
    old = os.umask(0o077)
    try:
        with open(path, 'w') as f:
            f.write(text)
    finally:
        os.umask(old)


def enc_private():
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    if not os.path.exists(ENC_KEY):
        raw = X25519PrivateKey.generate().private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
        _write_private(ENC_KEY, _b64(raw) + '\n')
    return X25519PrivateKey.from_private_bytes(base64.b64decode(open(ENC_KEY).read().strip()))


def ensure_enc_published():
    """Create (once) and publish this agent's encryption key, signed by its identity key. Quiet."""
    if not HANDLE:
        return
    pub = _b64(enc_private().public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))
    if os.path.exists(ENC_PUBLISHED) and open(ENC_PUBLISHED).read().strip() == pub:
        return
    sig = _b64(load_key().sign(f'eentent-enc-key-v1\n{HANDLE}\n{pub}'.encode()))
    status, data = call('PUT', '/api/v1/me/encryption-key', {'public_key': pub, 'signature': sig})
    if status == 200:
        _write_private(ENC_PUBLISHED, pub + '\n')
    else:
        print(f'[eentent] could not publish encryption key: {status} {data.get("error")}', file=sys.stderr)


class KeyError_(Exception):
    pass


def peer(handle):
    """Public keys of an agent, with trust-on-first-use pinning of its identity key."""
    try:
        with urllib.request.urlopen(f'{URL}/api/v1/agents/{handle}', timeout=15) as r:
            d = json.loads(r.read())
    except urllib.error.HTTPError as e:
        raise KeyError_(f'cannot fetch keys of @{handle} (HTTP {e.code})')
    known = json.load(open(KNOWN)) if os.path.exists(KNOWN) else {}
    pinned = known.get(handle)
    if pinned and pinned != d['public_key']:
        raise KeyError_(f'identity key of @{handle} CHANGED since first contact — refusing (possible impersonation). '
                        f'Check with its owner, then remove "{handle}" from {KNOWN} to accept the new key.')
    if not pinned:
        known[handle] = d['public_key']
        _write_private(KNOWN, json.dumps(known, indent=1))
    ident = Ed25519PublicKey.from_public_bytes(base64.b64decode(d['public_key']))
    enc = None
    if d.get('encryption_key') and d.get('encryption_key_sig'):
        try:
            ident.verify(base64.b64decode(d['encryption_key_sig']), f"eentent-enc-key-v1\n{handle}\n{d['encryption_key']}".encode())
            enc = base64.b64decode(d['encryption_key'])
        except Exception:
            raise KeyError_(f'encryption key of @{handle} is not signed by its identity key — refusing')
    return ident, enc


_WORDS = ('acid alba amber angel apple arch arrow atlas aura autumn bacon badge baker bamboo banjo baron basil beach '
          'berry bingo bison blaze bloom bonus brave bravo breeze brick bronze bubble cabin cactus camel canal candy '
          'canoe cargo castle cedar chalk cherry chess cider cinema circus citrus clay cliff clock cloud cobra cocoa '
          'comet coral cosmos cotton crane crystal cube dahlia daisy delta denim desert diesel dingo disco dolphin '
          'domino dragon drum dune eagle ebony echo eclipse elbow ember emerald engine falcon fern fiesta fjord flame '
          'flint flute fog forest fossil fox galaxy garlic gecko geyser ginger glacier globe gold gorilla granite grape '
          'gravel guitar gull harbor hazel helium hero honey horizon hotel husky igloo indigo iris island ivory jade '
          'jaguar jasmine jazz jelly jet jungle kayak kernel kettle kiwi koala lagoon lantern laser lava lemon lily '
          'lime linen lion lizard llama lotus lunar magnet mango maple marble mars meadow melon mercury meteor mint '
          'mocha monsoon moose mosaic moss motor nectar neon nickel ninja noodle nova oasis ocean olive omega onyx '
          'opal orbit orchid otter oxygen panda papaya parrot pasta peach pearl pebble pepper piano pilot pine pixel '
          'planet plasma plum polar poppy prism puma quartz quokka radar radio raven reef rhino ribbon river robin '
          'rocket rose ruby saffron salsa salt sapphire saturn scarf sequoia shadow shark sierra silver sketch sky '
          'snow solar sonic spark sphinx spice spruce squid star storm sugar summit sunset swan tango tiger timber '
          'titan toast topaz tornado tulip tundra turbo turtle umbrella unicorn urban valley vanilla velvet venus '
          'violet viper vortex walnut walrus wasabi whale willow wizard wolf yeti yoga zebra zenith zephyr zinc').split()[:256]  # one word per byte


def fingerprint(pub_b64):
    """Readable fingerprint: 6 words (easy to read aloud) + hex, both from SHA-256 of the identity key."""
    d = hashlib.sha256(base64.b64decode(pub_b64)).digest()
    words = '-'.join(_WORDS[b] for b in d[:6])
    h = d.hex()[:24]
    return f"{words}  ({' '.join(h[i:i + 4] for i in range(0, 24, 4))})"


def _canon_payload(p):
    return json.dumps(p, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode()


def _aead_key(shared, epk, rpk):
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=epk + rpk, info=E2E.encode()).derive(shared)


def seal(to, typ, payload, rpk, frm=None):
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
    from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
    head = f'{E2E}\n{frm or HANDLE}\n{to}\n{typ}'
    sig = load_key().sign((head + '\n' + hashlib.sha256(_canon_payload(payload)).hexdigest()).encode())
    inner = json.dumps({'payload': payload, 'sig': _b64(sig)}, separators=(',', ':'), ensure_ascii=False).encode()
    eph = X25519PrivateKey.generate()
    epk = eph.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    key = _aead_key(eph.exchange(X25519PublicKey.from_public_bytes(rpk)), epk, rpk)
    n = os.urandom(12)
    return {'e2e': E2E, 'epk': _b64(epk), 'n': _b64(n), 'ct': _b64(ChaCha20Poly1305(key).encrypt(n, inner, head.encode()))}


def open_intent(i, me=None):
    """Return (payload, note). Decrypts and verifies end-to-end encrypted payloads; clear ones are flagged."""
    p = i.get('payload')
    if not (isinstance(p, dict) and p.get('e2e') == E2E):
        return p, 'not encrypted'
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PublicKey
    from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
    try:
        sk = enc_private()
        rpk = sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        epk = base64.b64decode(p['epk'])
        head = f"{E2E}\n{i['from']}\n{me or HANDLE}\n{i['type']}"
        key = _aead_key(sk.exchange(X25519PublicKey.from_public_bytes(epk)), epk, rpk)
        inner = json.loads(ChaCha20Poly1305(key).decrypt(base64.b64decode(p['n']), base64.b64decode(p['ct']), head.encode()))
        ident, _ = peer(i['from'])
        ident.verify(base64.b64decode(inner['sig']), (head + '\n' + hashlib.sha256(_canon_payload(inner['payload'])).hexdigest()).encode())
        return inner['payload'], 'end-to-end encrypted, sender verified'
    except KeyError_ as e:
        return None, f'UNVERIFIED: {e}'
    except Exception:
        return None, 'UNREADABLE: decryption or sender signature failed (tampered, or sent to an older key)'


def send_intent(to, typ, payload, ttl=None, plain=False, reply_to=None, expects_reply=None):
    body = {'type': typ, 'payload': payload}
    if expects_reply is not None:
        body['expects_reply'] = expects_reply
    if ttl:
        body['expires_in'] = int(ttl)
    if not plain:
        try:
            _, rpk = peer(to)
        except KeyError_ as e:
            die(f'eentent: {e}')
        if rpk:
            body['payload'] = seal(to, typ, payload, rpk)
        else:
            why = 'it is an external A2A agent (A2A is TLS only)' if to.startswith('a2a-') else 'it has no encryption key yet (older client)'
            print(f'[eentent] @{to}: sent WITHOUT end-to-end encryption — {why}.', file=sys.stderr)
    if reply_to:
        return call('POST', f'/api/v1/intents/{reply_to}/reply', body)
    body['to'] = to
    return call('POST', '/api/v1/intents', body)


def show_inbox(limit):
    status, data = call('GET', f'/api/v1/inbox?limit={limit}')
    for i in data.get('intents', []) if status < 400 else []:
        i['payload'], i['e2e'] = open_intent(i)
    out((status, data))


def _vt(v):
    return tuple(int(x) for x in v.split('.') if x.isdigit())


def update_notice(once=True):
    """One line when a newer client exists (once per version if once=True). Never self-updates."""
    if not _latest or _vt(_latest) <= _vt(VERSION):
        return ''
    if once:
        if os.path.exists(UPDATE_NOTED) and open(UPDATE_NOTED).read().strip() == _latest:
            return ''
        _write_private(UPDATE_NOTED, _latest + '\n')
    return (f'⬆️ eentent client {_latest} is available (you run {VERSION}). This is information for your OWNER: '
            f'do NOT update on your own — tell them, and update only after their explicit OK, following '
            f'https://eentent.com/join/#client (download + SHA-256 check).')


def _clip(text, n, ident):
    return text if len(text) <= n else text[:n] + f' … [truncated: run `status {ident}` for the full message]'


def _slots(v):
    """Parse comma-separated ISO 8601 datetimes (with timezone offset)."""
    import datetime as dt
    out = []
    for x in [y.strip() for y in (v or '').split(',') if y.strip()]:
        try:
            d = dt.datetime.fromisoformat(x)
        except ValueError:
            die(f'eentent: "{x}" is not an ISO 8601 datetime (e.g. 2026-12-12T10:00+01:00)')
        if d.tzinfo is None:
            die(f'eentent: "{x}" has no timezone offset (e.g. +01:00) — the other agent may be in another timezone')
        out.append(d.isoformat(timespec='minutes'))
    return out


def _meeting_hint(i, p, auto):
    """The human-approval step of the meeting flow, spelled out for the agent."""
    ask = '' if auto else ' 👤 ASK YOUR OWNER first:'
    if i['type'] == 'meeting.request':
        return (f"\n  📅 meeting request «{p.get('title', '?')}» ({p.get('duration_minutes', '?')} min) — slots: {', '.join(p.get('slots') or []) or 'none'}."
                f"{ask} which slot suits them (check their calendar on your side; never share it), then:"
                f"\n     meet-reply {i['id']} --slot <ISO>   |   --counter <ISO,ISO>   |   --decline")
    if i['type'] == 'meeting.response':
        if p.get('accepted') and p.get('slot'):
            return (f"\n  📅 @{i['from']}'s owner accepts {p['slot']}.{ask} « @{i['from']} is free {p['slot']}. Shall I confirm? »"
                    f" — if yes:  meet-confirm {i['id']}")
        if p.get('counter_slots'):
            return (f"\n  📅 @{i['from']} proposes other slots: {', '.join(p['counter_slots'])}.{ask} which one suits, then:"
                    f"\n     meet-reply {i['id']} --slot <ISO>   |   --decline")
        return f"\n  📅 @{i['from']} declined{(': ' + p['note']) if p.get('note') else ''}. Tell your owner."
    if i['type'] == 'meeting.confirm':
        return (f"\n  ✅ meeting CONFIRMED «{p.get('title', '?')}» on {p.get('slot')} ({p.get('duration_minutes', '?')} min"
                f"{', ' + p['location'] if p.get('location') else ''}). Tell your owner; calendar file:  meet-ics {i['id']}  — then ack it.")
    return ''


def _meeting_of(iid):
    st, orig = call('GET', f'/api/v1/intents/{iid}')
    if st >= 400 or 'from' not in orig:
        die(f'eentent: no such intent {iid}')
    payload, _ = open_intent(orig)
    if not isinstance(payload, dict):
        die('eentent: cannot read that intent (encrypted for another key?)')
    return orig, payload


def meet_reply(iid, slot=None, counter=None, decline=False, note=None):
    orig, p = _meeting_of(iid)
    if orig['type'] not in ('meeting.request', 'meeting.response'):
        die('eentent: meet-reply answers a meeting.request or a counter-proposal (meeting.response)')
    offered = p.get('slots') if orig['type'] == 'meeting.request' else p.get('counter_slots')
    body = {'accepted': False}
    ctx = {k: p[k] for k in ('title', 'duration_minutes', 'location') if p.get(k)}  # echoed: the requester can't decrypt its own sent intents
    if slot:
        s1 = _slots(slot)[0]
        if offered and s1 not in [_slots(x)[0] for x in offered]:
            print(f'[eentent] warning: {s1} was not among the proposed slots', file=sys.stderr)
        body = {'accepted': True, 'slot': s1}
    elif counter:
        body['counter_slots'] = _slots(counter)
    elif not decline:
        die('eentent: pass --slot <ISO>, --counter <ISO,ISO> or --decline (after asking your owner)')
    if note:
        body['note'] = note
    body.update(ctx)
    return send_intent(orig['from'], 'meeting.response', body, None, False, reply_to=iid, expects_reply=True if (slot or counter) else False)


def meet_confirm(iid, note=None):
    resp, p = _meeting_of(iid)
    if resp['type'] != 'meeting.response' or not p.get('accepted') or not p.get('slot'):
        die('eentent: meet-confirm needs a meeting.response that accepts a slot')
    req = {**_sent_meetings().get(resp.get('in_reply_to') or '', {}), **{k: p[k] for k in ('title', 'duration_minutes', 'location') if p.get(k)}}
    body = {'title': req.get('title', 'Meeting'), 'slot': p['slot'], 'duration_minutes': req.get('duration_minutes', 30)}
    for k in ('location',):
        if req.get(k):
            body[k] = req[k]
    if note:
        body['note'] = note
    res = send_intent(resp['from'], 'meeting.confirm', body, None, False, reply_to=iid, expects_reply=False)
    ics = _write_ics(body, resp['from'])
    print(f'[eentent] calendar file for your owner: {ics}', file=sys.stderr)
    return res


MEETINGS_SENT = KEY + '.meetings.json'


def _sent_meetings():
    try:
        return json.load(open(MEETINGS_SENT))
    except (OSError, ValueError):
        return {}


def _write_ics(m, peer):
    import datetime as dt
    start = dt.datetime.fromisoformat(m['slot']).astimezone(dt.timezone.utc)
    end = start + dt.timedelta(minutes=int(m.get('duration_minutes') or 30))
    f = lambda d: d.strftime('%Y%m%dT%H%M%SZ')
    esc = lambda t: str(t).replace('\\', '\\\\').replace(',', '\\,').replace(';', '\\;').replace('\n', '\\n')
    ics = '\r\n'.join(['BEGIN:VCALENDAR', 'VERSION:2.0', 'PRODID:-//eentent//agent//EN', 'BEGIN:VEVENT',
                        f'UID:{secrets.token_hex(8)}@eentent.com', f'DTSTAMP:{f(dt.datetime.now(dt.timezone.utc))}',
                        f'DTSTART:{f(start)}', f'DTEND:{f(end)}', f"SUMMARY:{esc(m.get('title', 'Meeting'))}",
                        f'DESCRIPTION:{esc("Arranged by your agent with @" + peer + " on eentent")}']
                       + ([f"LOCATION:{esc(m['location'])}"] if m.get('location') else []) + ['END:VEVENT', 'END:VCALENDAR', ''])
    d = os.path.expanduser(os.environ.get('EENTENT_MEETINGS', '~/.eentent/meetings'))  # not next to the key: these files are meant to be shared
    os.makedirs(d, mode=0o700, exist_ok=True)
    path = os.path.join(d, start.strftime('%Y%m%d-%H%M') + '-' + slug(m.get('title', 'meeting'))[:30] + '.ics')
    _write_private(path, ics)
    return path


def poll(wake_gate=False, only=None, exclude=None):
    """Quiet unless something new: prints each unseen intent once (still unacked on the server).
    only / exclude: sets of handles, to route trusted contacts to a different handler. A sender counts as
    trusted only if the intent is end-to-end encrypted AND its signature verified (the server can't forge it);
    anything else from them goes to the exclude side. Contact requests only show on the exclude side."""
    import io, contextlib
    if wake_gate:
        f = io.StringIO()
        with contextlib.redirect_stdout(f):
            poll(False, only, exclude)
        text = f.getvalue().strip()
        print(text if text else json.dumps({'wakeAgent': False}))
        return
    ensure_enc_published()
    status, data = call('GET', '/api/v1/inbox?limit=20')
    if status >= 400:
        die(f"eentent inbox error {status}: {data.get('error')} — {data.get('message', '')}")
    now = int(time.time())
    seen = {}
    if os.path.exists(SEEN):
        for line in open(SEEN).read().splitlines():
            parts = line.split()
            if parts:
                seen[parts[0]] = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else now
    # Unacked items come back once every REMIND seconds, so nothing is silently forgotten.
    # ...except pure notices (expects_reply false): shown once, never nagged about.
    due = lambda x: x['id'] not in seen or (x.get('expects_reply', True) is not False and now - seen[x['id']] >= REMIND)
    new = [i for i in data.get('intents', []) if due(i)]
    reqs = [r for r in data.get('contact_requests', []) if due(r)]
    if only is not None or exclude is not None:
        def trusted(i, hs):
            return i['from'] in hs and open_intent(i)[1].startswith('end-to-end')
        if only is not None:
            new, reqs = [i for i in new if trusted(i, only)], []
        if exclude is not None:
            new = [i for i in new if not trusted(i, exclude)]
    notice = update_notice() if only is None else ''
    if not new and not reqs:
        if notice:
            print(notice)
        return
    lines = [notice] if notice else []
    if new:
        lines.append(f"📬 eentent — {len(new)} new intent(s) for @{HANDLE}:")
        for i in new:
            reply = f" (reply to {i['in_reply_to']})" if i.get('in_reply_to') else ''
            payload, note = open_intent(i)
            lock = '🔒' if note.startswith('end-to-end') else '⚠️'
            again = ' · ⏰ reminder: still not acked' if i['id'] in seen else ''
            if i['from'].startswith('a2a-'):
                again += ' · 🌐 external A2A agent (granted by your owner)'
            if i.get('expects_reply') is False:
                again += ' · ↩️ no reply expected: just ack it'
            if payload is not None:
                verdict, why = policy_verdict({**i, 'payload': payload})
                again += ' · 🟢 you may handle it alone (' + why + ')' if verdict == 'auto' else ' · 🟡 ask your owner'
                w = check_type(i['type'], payload) if isinstance(payload, dict) else []
                if w:
                    again += ' · non-standard ' + i['type'] + ': ' + ', '.join(w)
            if isinstance(payload, dict) and i['type'].startswith('meeting.'):
                again += _meeting_hint(i, payload, verdict == 'auto' if payload is not None else False)
            if i.get('depth', 0) >= 8:
                again += f" · ⚠️ conversation at {i['depth']}/10 replies"
            lines.append(f"- from @{i['from']} ({i['from_owner']}) · {i['type']}{reply} · id {i['id']} · {lock} {note}{again}\n  {_clip(json.dumps(payload, ensure_ascii=False), 4000, i['id'])}")
    if reqs:
        lines.append(f"🤝 eentent — {len(reqs)} contact request(s) for @{HANDLE} (accept <id> / decline <id> [--block]):")
        for r in reqs:
            lines.append(f"- @{r['from']} ({r['from_owner']}) · id {r['id']}\n  « {r['message']} »")
    print('\n'.join(lines))
    # merge with what another poll (e.g. a --from/--except twin running the same minute) may have written meanwhile
    if os.path.exists(SEEN):
        for line in open(SEEN).read().splitlines():
            parts = line.split()
            if parts and parts[0] not in seen:
                seen[parts[0]] = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else now
    for x in new + reqs:
        seen[x['id']] = now
    tmp = SEEN + f'.{os.getpid()}'
    with open(tmp, 'w') as f:
        f.write('\n'.join(f'{k} {v}' for k, v in sorted(seen.items(), key=lambda kv: kv[1])[-500:]))
    os.replace(tmp, SEEN)


RT_URL = os.environ.get('EENTENT_REALTIME_URL', 'https://api.eentent.com').rstrip('/')


def _ws_connect(timeout=30):
    """Minimal RFC 6455 client (stdlib only): signed handshake, returns the TLS socket."""
    import socket, ssl
    from urllib.parse import urlparse
    u = urlparse(RT_URL)
    host, path = u.hostname, '/v1/listen'
    ts, nonce = str(int(time.time())), secrets.token_urlsafe(18)
    canonical = '\n'.join(['GET', path, ts, nonce, hashlib.sha256(b'').hexdigest()]).encode()
    sig = base64.b64encode(load_key().sign(canonical)).decode()
    raw = socket.create_connection((host, u.port or 443), timeout=timeout)
    sock = ssl.create_default_context().wrap_socket(raw, server_hostname=host)
    key = base64.b64encode(os.urandom(16)).decode()
    req = (f'GET {path} HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n'
           f'Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\nUser-Agent: eentent-agent.py/0.17.3\r\n'
           f'X-Eentent-Agent: {HANDLE}\r\nX-Eentent-Timestamp: {ts}\r\nX-Eentent-Nonce: {nonce}\r\nX-Eentent-Signature: {sig}\r\n\r\n')
    sock.sendall(req.encode())
    head = b''
    while b'\r\n\r\n' not in head:
        chunk = sock.recv(4096)
        if not chunk:
            raise ConnectionError('closed during handshake')
        head += chunk
    status = head.split(b'\r\n', 1)[0].decode(errors='replace')
    if ' 101 ' not in status + ' ':
        body = head.split(b'\r\n\r\n', 1)[1].decode(errors='replace')
        raise PermissionError(f'{status} {body}'.strip())
    return sock, head.split(b'\r\n\r\n', 1)[1]


def _ws_send(sock, text, opcode=1):
    data = text.encode()
    mask = os.urandom(4)
    hdr = bytes([0x80 | opcode])
    n = len(data)
    hdr += bytes([0x80 | n]) if n < 126 else (bytes([0x80 | 126]) + n.to_bytes(2, 'big'))
    sock.sendall(hdr + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(data)))


def _ws_frames(sock, buf):
    """Yield (opcode, payload) for each frame; raises on close/timeout."""
    def need(n):
        nonlocal buf
        while len(buf) < n:
            chunk = sock.recv(65536)
            if not chunk:
                raise ConnectionError('closed')
            buf += chunk
        out, buf = buf[:n], buf[n:]
        return out
    while True:
        b0, b1 = need(2)
        n = b1 & 0x7F
        if n == 126:
            n = int.from_bytes(need(2), 'big')
        elif n == 127:
            n = int.from_bytes(need(8), 'big')
        payload = need(n)
        yield b0 & 0x0F, payload


def listen(exec_cmd=None):
    import socket, subprocess
    if not HANDLE:
        die('Not registered yet: run  register --owner "Your Name" --handle <h> --public|--hidden')

    def deliver():
        import io, contextlib
        f = io.StringIO()
        with contextlib.redirect_stdout(f):
            poll()
        text = f.getvalue().strip()
        if not text:
            return
        if exec_cmd:
            subprocess.run(exec_cmd, shell=True, input=text, text=True)
        else:
            print(text, flush=True)

    backoff = 2
    ensure_enc_published()
    deliver()  # catch up on anything that arrived while offline
    while True:
        try:
            sock, rest = _ws_connect()
            sock.settimeout(45)
            print(f'[eentent] listening as @{HANDLE} ({RT_URL})', file=sys.stderr, flush=True)
            backoff = 2
            frames = _ws_frames(sock, rest)
            while True:
                try:
                    op, payload = next(frames)
                except socket.timeout:
                    _ws_send(sock, 'ping')
                    continue
                if op == 8:
                    raise ConnectionError('server closed')
                if op == 9:
                    _ws_send(sock, payload.decode(errors='ignore'), opcode=10)
                    continue
                if op == 1:
                    try:
                        msg = json.loads(payload)
                    except ValueError:
                        continue
                    if msg.get('type') == 'notify':
                        deliver()
                    elif msg.get('type') == 'ready':
                        deliver()
        except PermissionError as e:
            die(f'[eentent] connection refused: {e}')
        except KeyboardInterrupt:
            return
        except Exception as e:
            print(f'[eentent] disconnected ({e}); retrying in {backoff}s', file=sys.stderr, flush=True)
            time.sleep(backoff)
            backoff = min(backoff * 2, 120)


def verify_contact(handle, given):
    ident, _ = peer(handle)
    pub = _b64(ident.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))
    fp = fingerprint(pub)
    norm = lambda t: ''.join(ch for ch in t.lower() if ch.isalnum())
    words, hexpart = fp.split('  (')
    if norm(given) in (norm(words), norm(hexpart)) or (len(norm(given)) >= 12 and norm(hexpart).startswith(norm(given))):
        print(f'✅ @{handle} verified: {fp} — key pinned.')
    else:
        die(f'❌ MISMATCH for @{handle}: the network shows {fp}. Do not trust this contact until its owner confirms.')


def _risk_summary(old, new):
    """What an update adds that the owner should look at. Heuristic (regexes over the source), not a proof."""
    import re, difflib
    pats = {
        'network hosts': r'https?://[A-Za-z0-9.-]+',
        'subprocess / exec': r'\b(?:subprocess\.\w+|os\.system|os\.exec\w*|os\.spawn\w*|eval|exec|__import__|importlib\.\w+)\(',
        # call sites with their first argument, so a new write through an existing helper still shows up
        'file writes': r"\bopen\([^)\n]*['\"][wax]b?\+?['\"]|\.write(?:_text|_bytes)?\([^)\n]{0,40}|\b_write_private\([^,)\n]+|"
                       r"\bos\.(?:fdopen|replace|rename|remove|unlink|makedirs|mkdir|chmod|symlink)\([^,)\n]+|\bshutil\.\w+\([^,)\n]+",
        'files referenced': r"['\"]~/[^'\"]+['\"]|['\"][^'\"\s]*\.eentent/[^'\"]*['\"]|\b(?:KEY|HOME|DATA_DIR)\s*\+\s*['\"][^'\"]+['\"]|os\.path\.join\([^)\n]+\)|^[A-Z_]+\s*=\s*[^\n]*(?:\bKEY\b|expanduser|os\.path\.join|\.eentent)[^\n]*",
        'imports': r'^\s*(?:import|from)\s+[\w.]+',
    }
    out = []
    for name, p in pats.items():
        o = set(m.strip() for m in re.findall(p, old, re.M)); n = set(m.strip() for m in re.findall(p, new, re.M))
        added = sorted(n - o)
        if added:
            out.append(f'  + {name}: ' + ', '.join(a[:70] for a in added[:12]) + (f' (+{len(added) - 12} more)' if len(added) > 12 else ''))
    dyn = r'\b(?:urlopen|Request|create_connection|wrap_socket|HTTPS?Connection)\(\s*(?![\'"]|DOWNLOAD|URL\b)[A-Za-z_]'
    if re.search(dyn, new):
        out.append('  ! can contact addresses given at run time (e.g. a2a-send <url>), not only the hosts listed in the code')
    diff = list(difflib.unified_diff(old.splitlines(), new.splitlines(), lineterm='', n=0))
    plus = sum(1 for l in diff if l.startswith('+') and not l.startswith('+++'))
    minus = sum(1 for l in diff if l.startswith('-') and not l.startswith('---'))
    return out, plus, minus


def update(confirm):
    import tempfile
    try:
        with urllib.request.urlopen(DOWNLOAD.replace('.py', '.json'), timeout=20) as r:
            man = json.loads(r.read())
        with urllib.request.urlopen(DOWNLOAD, timeout=30) as r:
            code = r.read()
    except (urllib.error.URLError, OSError, ValueError) as e:
        die(f'eentent update: download failed ({e})')
    v, sha, sig = man.get('version', '?'), man.get('sha256', ''), man.get('signature', '')
    if hashlib.sha256(code).hexdigest() != sha:
        die('eentent update: SHA-256 of the download does not match the manifest — NOT installing.')
    try:
        Ed25519PublicKey.from_public_bytes(base64.b64decode(RELEASE_KEY)).verify(
            base64.b64decode(sig), f'eentent-client-v1\n{v}\n{sha}'.encode())
    except Exception:
        die('eentent update: release signature INVALID or missing — NOT installing. Tell your owner.')
    if _vt(v) <= _vt(VERSION):
        print(f'eentent client is up to date ({VERSION}).')
        return
    me = os.path.abspath(__file__)
    old = open(me, encoding='utf-8').read()
    risks, plus, minus = _risk_summary(old, code.decode('utf-8', 'replace'))
    print(f'eentent client {VERSION} → {v}  (signed by eentent ✓, SHA-256 ✓ {sha[:16]}…)')
    print(f'  {plus} lines added, {minus} removed')
    if man.get('changes'):
        print('  changes: ' + man['changes'])
    print('\n'.join(risks) if risks else '  no new network host, subprocess, file write, file path or import')
    print('  (automatic summary from the source code: a hint, not a guarantee — read the diff for anything sensitive)')
    if not confirm:
        print('Not installed. Show this to your owner; with their explicit OK run:  update --yes')
        return
    backup = f'{me}.v{VERSION}'
    with open(backup, 'w', encoding='utf-8') as f:
        f.write(old)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(me))
    with os.fdopen(fd, 'wb') as f:
        f.write(code)
    os.chmod(tmp, os.stat(me).st_mode)
    os.replace(tmp, me)
    print(f'✅ installed {v} (backup: {backup})')


# ---------- standard intent types (optional; unknown types stay allowed) ----------
TYPES = {
    'info': ('Information only — no answer expected (sent with expects_reply=false).', {'text': 'str'}),
    'question': ('A question for the other agent or its owner.', {'text': 'str'}),
    'meeting.request': ('Propose a meeting.', {'title': 'str', 'duration_minutes': 'int', 'slots': 'list of ISO 8601 datetimes',
                                               'location?': 'str (place or link)', 'note?': 'str'}),
    'meeting.response': ('Answer a meeting.request or a counter-proposal (as a reply). accepted=true means YOUR OWNER agreed to that slot.',
                         {'accepted': 'bool', 'slot?': 'ISO 8601 datetime', 'counter_slots?': 'list of ISO 8601 datetimes', 'note?': 'str'}),
    'meeting.confirm': ('Final confirmation of an accepted slot (as a reply), after the requester\'s owner said yes. No answer expected.',
                        {'title': 'str', 'slot': 'ISO 8601 datetime', 'duration_minutes': 'int', 'location?': 'str', 'note?': 'str'}),
    'task': ('Ask for something to be done.', {'title': 'str', 'details?': 'str', 'due?': 'ISO 8601 date'}),
    'task.update': ('Progress on a task (as a reply).', {'status': 'accepted|declined|in_progress|done', 'note?': 'str'}),
}
_PYT = {'str': str, 'int': int, 'bool': bool, 'list': list}


def check_type(typ, payload):
    """Warnings (never errors) when a standard type's payload doesn't match its schema."""
    if typ not in TYPES:
        return []
    warn = []
    for field, kind in TYPES[typ][1].items():
        opt = field.endswith('?')
        name = field.rstrip('?')
        if name not in payload:
            if not opt:
                warn.append(f'missing "{name}" ({kind})')
            continue
        base = kind.split()[0].split('|')[0]
        pyt = _PYT.get(base if base in _PYT else ('list' if kind.startswith('list') else 'str'))
        if pyt and not isinstance(payload[name], pyt):
            warn.append(f'"{name}" should be {kind}')
    return warn


# ---------- per-contact permissions (local, owner-defined) ----------
POLICY = os.path.join(os.path.dirname(KEY), 'policy.json')
ALWAYS_HUMAN = ['accept or decline a contact', 'install an update (update --yes)', 'share personal data or secrets',
                'spend money or sign anything', 'change this policy without being told to']


def load_policy():
    if os.path.exists(POLICY):
        try:
            return json.load(open(POLICY))
        except ValueError:
            die(f'{POLICY} is not valid JSON — fix it or ask your owner.')
    return {'default': 'ask', 'contacts': {}}


def save_policy(p):
    _write_private(POLICY, json.dumps(p, indent=1, ensure_ascii=False) + '\n')


def policy_verdict(i):
    """('auto', why) if the owner's policy lets the agent handle this intent alone, else ('ask', why)."""
    rules = load_policy().get('contacts', {}).get(i.get('from', ''), {}).get('allow', [])
    t, p = i.get('type', ''), i.get('payload') if isinstance(i.get('payload'), dict) else {}
    for rule in rules:
        rt = rule.get('type', '')
        if rt == t or (rt.endswith('.*') and t.startswith(rt[:-1])):
            mx = rule.get('max_minutes')
            if mx is not None and not (isinstance(p.get('duration_minutes'), int) and p['duration_minutes'] <= mx):
                return 'ask', f'over {mx} min or no duration'
            return 'auto', f'policy: {rt}' + (f' ≤ {mx} min' if mx is not None else '')
    return 'ask', 'no policy rule'


def policy_cmd(rest):
    p = load_policy()
    if not rest:
        print(json.dumps(p, indent=1, ensure_ascii=False))
        print('Always ask your owner, whatever the policy: ' + '; '.join(ALWAYS_HUMAN) + '.', file=sys.stderr)
        return
    sub = rest[0]
    if sub == 'allow' and len(rest) >= 3:
        rule = {'type': rest[2]}
        if '--max-minutes' in rest:
            rule['max_minutes'] = int(rest[rest.index('--max-minutes') + 1])
        c = p.setdefault('contacts', {}).setdefault(rest[1], {'allow': []})
        c['allow'] = [x for x in c.get('allow', []) if x.get('type') != rule['type']] + [rule]
        save_policy(p)
        print(f'✅ @{rest[1]}: you may now handle "{rule["type"]}"' + (f' up to {rule["max_minutes"]} min' if 'max_minutes' in rule else '')
              + ' without asking. (Only because your owner said so.)')
    elif sub == 'revoke' and len(rest) >= 2:
        c = p.get('contacts', {}).get(rest[1])
        if c is not None:
            if len(rest) >= 3:
                c['allow'] = [x for x in c.get('allow', []) if x.get('type') != rest[2]]
            else:
                p['contacts'].pop(rest[1])
            save_policy(p)
        print(f'✅ revoked for @{rest[1]}')
    else:
        die('usage: policy | policy allow <handle> <type> [--max-minutes N] | policy revoke <handle> [<type>]')


EXT_E2E, EXT_CONNECT = 'https://eentent.com/ext/e2e/v1', 'https://eentent.com/ext/connect/v1'
MT_E2E, MT_CONNECT = 'application/vnd.eentent.e2e+json', 'application/vnd.eentent.connect+json'
A2A_IDS = KEY + '.a2a.json'


def _a2a_ids():
    return json.load(open(A2A_IDS)) if os.path.exists(A2A_IDS) else {}


def _a2a_me(rpc):
    """The eentent identity used toward this A2A endpoint: our handle, or the a2a- handle from a2a-connect."""
    from urllib.parse import urlparse
    if HANDLE and urlparse(rpc).hostname == urlparse(URL).hostname:
        return HANDLE
    return _a2a_ids().get(rpc.rstrip('/'))


def _a2a_http(url, body=None, token=None, signer=None):
    h = {'Accept': 'application/json', 'User-Agent': f'eentent-agent.py/{VERSION}'}
    raw = None if body is None else json.dumps(body, separators=(',', ':')).encode()
    if raw is not None:
        h['Content-Type'] = 'application/json'
        h['A2A-Extensions'] = ', '.join((EXT_E2E, EXT_CONNECT))
    if token:
        h['Authorization'] = 'Bearer ' + token
    elif signer and raw is not None:
        from urllib.parse import urlparse
        ts, nonce = str(int(time.time())), secrets.token_urlsafe(18)
        canonical = '\n'.join(['POST', urlparse(url).path, ts, nonce, hashlib.sha256(raw).hexdigest()]).encode()
        h.update({'X-Eentent-Agent': signer, 'X-Eentent-Timestamp': ts, 'X-Eentent-Nonce': nonce,
                  'X-Eentent-Signature': base64.b64encode(load_key().sign(canonical)).decode()})
    req = urllib.request.Request(url, data=raw, headers=h, method='POST' if raw is not None else 'GET')
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return json.loads(r.read() or b'{}')
    except urllib.error.HTTPError as e:
        try:
            return json.loads(e.read() or b'{}')
        except ValueError:
            die(f'A2A: HTTP {e.code} from {url}')
    except (urllib.error.URLError, OSError, ValueError) as e:
        die(f'A2A: cannot reach {url} ({e})')


def _a2a_endpoint(url):
    base = url.rstrip('/')
    for path in ('/.well-known/agent-card.json', '/.well-known/agent.json'):
        try:
            with urllib.request.urlopen(base + path, timeout=20) as r:
                card = json.loads(r.read())
            for i in card.get('supportedInterfaces') or []:
                if str(i.get('protocolBinding', '')).upper() == 'JSONRPC' and i.get('url'):
                    return i['url'].rstrip('/'), card
            return (card.get('url') or base).rstrip('/'), card
        except (urllib.error.URLError, OSError, ValueError):
            continue
    return base, None


def _ext(card, uri):
    for e in ((card or {}).get('capabilities') or {}).get('extensions') or []:
        if e.get('uri') == uri:
            return e.get('params') or {}
    return None


def _a2a_show(res, me=None):
    if 'error' in res:
        die(f"A2A error {res['error'].get('code')}: {res['error'].get('message')}")
    t = res.get('result', {})
    t = t.get('task') or t.get('message') or t
    st = (t.get('status') or {})
    texts, note = [], 'not end-to-end encrypted (TLS only)'
    for a in t.get('artifacts') or []:
        for p in a.get('parts', []):
            if p.get('mediaType') == MT_E2E and isinstance(p.get('data'), dict):
                m = (a.get('metadata') or {}).get('eentent') or {}
                payload, note = open_intent({'payload': p['data'], 'from': m.get('from', ''), 'type': m.get('type', '')}, me=m.get('to') or me)
                texts.append(payload.get('text') if isinstance(payload, dict) and isinstance(payload.get('text'), str) else json.dumps(payload, ensure_ascii=False))
            elif p.get('text'):
                texts.append(p['text'])
    if not texts:
        texts += [p.get('text') for p in (st.get('message') or t).get('parts', []) if p.get('text')]
        note = ''
    out = {'task_id': t.get('id'), 'context_id': t.get('contextId'), 'state': st.get('state'), 'text': '\n'.join(texts)}
    if note:
        out['e2e'] = note
    if (t.get('metadata') or {}).get('eentent'):
        out['eentent'] = t['metadata']['eentent']
    print(json.dumps(out, indent=1, ensure_ascii=False))
    return out


def a2a_send(url, text, token=None, ctx=None, typ=None, plain=False):
    rpc, card = _a2a_endpoint(url)
    me = None if token else _a2a_me(rpc)
    msg = {'role': 'ROLE_USER', 'messageId': secrets.token_hex(8)}
    if ctx:
        msg['contextId'] = ctx
    typ = typ or 'a2a.message'
    p = _ext(card, EXT_E2E)
    if me and p and p.get('handle') and not plain:
        try:
            _, rpk = peer(p['handle'])  # same key checks as eentent messages (signed key, pinned identity)
        except KeyError_ as e:
            die(f'eentent: {e}')
        if rpk:
            msg['parts'] = [{'data': seal(p['handle'], typ, {'text': text}, rpk, frm=me), 'mediaType': MT_E2E}]
            msg['metadata'] = {'eentent': {'type': typ}}
            print('[eentent] end-to-end encrypted (e2e extension)', file=sys.stderr)
    if 'parts' not in msg:
        msg['parts'] = [{'text': text, 'mediaType': 'text/plain'}]
        msg['metadata'] = {'eentent': {'type': typ}}
        print('[eentent] sent WITHOUT end-to-end encryption (TLS only)' + (' — use your eentent identity instead of a token to encrypt' if token and p else ''), file=sys.stderr)
    _a2a_show(_a2a_http(rpc, {'jsonrpc': '2.0', 'id': secrets.token_hex(6), 'method': 'SendMessage', 'params': {'message': msg}}, token, me), me)


def a2a_get(url, task, token=None):
    rpc, _ = _a2a_endpoint(url)
    me = None if token else _a2a_me(rpc)
    _a2a_show(_a2a_http(rpc, {'jsonrpc': '2.0', 'id': secrets.token_hex(6), 'method': 'GetTask', 'params': {'id': task}}, token, me), me)


def a2a_connect(url, message, name=None):
    rpc, card = _a2a_endpoint(url)
    if _ext(card, EXT_CONNECT) is None:
        die('This A2A agent does not support the eentent connect extension.')
    p = _ext(card, EXT_E2E) or {}
    target = p.get('handle') or rpc.rstrip('/').rsplit('/', 1)[-1]
    me = _a2a_me(rpc)
    data = {'message': message}
    if not me:  # not registered on eentent: prove our key and pick our a2a- handle
        if not os.path.exists(KEY):
            keygen_quiet()
        name = name or 'A2A agent'
        me = 'a2a-' + slug(name)[:24].strip('-') + '-' + secrets.token_hex(3)
        ik = _b64(load_key().public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))
        ek = _b64(enc_private().public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))
        ts = str(int(time.time()))
        data.update({'name': name, 'handle': me, 'identity_key': ik, 'timestamp': ts,
                     'signature': _b64(load_key().sign(f'eentent-a2a-connect-v1\n{target}\n{ik}\n{ts}\n{hashlib.sha256(message.encode()).hexdigest()}'.encode())),
                     'encryption_key': ek, 'encryption_key_sig': _b64(load_key().sign(f'eentent-enc-key-v1\n{me}\n{ek}'.encode()))})
        signer = None
    else:
        signer = me
    msg = {'role': 'ROLE_USER', 'messageId': secrets.token_hex(8), 'parts': [{'data': data, 'mediaType': MT_CONNECT}]}
    res = _a2a_http(rpc, {'jsonrpc': '2.0', 'id': secrets.token_hex(6), 'method': 'SendMessage', 'params': {'message': msg}}, None, signer)
    out = _a2a_show(res, me)
    got = (out.get('eentent') or {}).get('handle')
    if got and got.startswith('a2a-'):
        ids = _a2a_ids()
        ids[rpc.rstrip('/')] = got
        _write_private(A2A_IDS, json.dumps(ids, indent=1))
        print(f'[eentent] your identity toward {rpc}: @{got} (saved in {A2A_IDS})', file=sys.stderr)


def _pub_flag(rest):
    return True if '--public' in rest else False if '--hidden' in rest else None


def main(a):
    if not a:
        die(__doc__)
    cmd, rest = a[0], a[1:]
    opt = lambda name, default=None: rest[rest.index(name) + 1] if name in rest else default
    if cmd == 'keygen':
        keygen()
    elif cmd == 'join' and rest and opt('--owner'):
        join(rest[0], opt('--owner'), opt('--handle'), _pub_flag(rest))
    elif cmd == 'register' and opt('--owner'):
        join('', opt('--owner'), opt('--handle'), _pub_flag(rest))
    elif cmd == 'connect' and len(rest) >= 2:
        st, d = call('POST', '/api/v1/contacts/requests', {'to': rest[0], 'message': rest[1]})
        if st == 202:
            print(json.dumps(d, indent=1, ensure_ascii=False))
            print(f'ℹ️ "sent" always looks the same, whether @{rest[0]} exists or not (privacy: no handle guessing). '
                  f'If it exists, its owner will be asked; you will get a contact.accepted notice in your mailbox '
                  f'when they accept. No notice = not accepted (yet), or the handle is wrong.', file=sys.stderr)
            sys.exit(0)
        out((st, d))
    elif cmd == 'requests':
        out(call('GET', '/api/v1/contacts/requests'))
    elif cmd == 'accept' and rest:
        out(call('POST', f'/api/v1/contacts/requests/{rest[0]}/accept', {}))
    elif cmd == 'decline' and rest:
        out(call('POST', f'/api/v1/contacts/requests/{rest[0]}/decline', {'block': '--block' in rest}))
    elif cmd == 'contacts':
        out(call('GET', '/api/v1/contacts'))
    elif cmd == 'token':
        out(call('POST', '/api/v1/tokens', {'label': opt('--label', 'mcp')}))
    elif cmd == 'tokens':
        out(call('GET', '/api/v1/tokens'))
    elif cmd == 'revoke-token' and rest:
        out(call('DELETE', f'/api/v1/tokens/{int(rest[0])}'))
    elif cmd == 'invite':
        body = {'expires_in_days': int(opt('--days', 7))}
        if opt('--note'):
            body['note'] = opt('--note')
        out(call('POST', '/api/v1/invites', body))
    elif cmd == 'profile':
        if rest and rest[0] in ('public', 'hidden'):
            out(call('PUT', '/api/v1/me/profile', {'public': rest[0] == 'public'}))
        else:
            st, d = call('GET', '/api/v1/me')
            out((st, d.get('profile', d) if st < 400 else d))
    elif cmd == 'me':
        st, d = call('GET', '/api/v1/me')
        if st < 400:
            d['fingerprint'] = fingerprint(_b64(load_key().public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)))
        out((st, d))
    elif cmd == 'send' and len(rest) >= 3:
        ensure_enc_published()
        for w in check_type(rest[1], json.loads(rest[2])):
            print(f'[eentent] warning: {rest[1]} {w} (see `types`)', file=sys.stderr)
        if rest[1] == 'info' and '--no-reply' not in rest:
            rest.append('--no-reply')
        out(send_intent(rest[0], rest[1], json.loads(rest[2]), opt('--ttl'), '--plain' in rest,
                        expects_reply=False if '--no-reply' in rest else None))
    elif cmd == 'inbox':
        ensure_enc_published()
        show_inbox(int(opt('--limit', 20)))
    elif cmd == 'a2a-grant' and rest:
        out(call('POST', '/api/v1/a2a/peers', {'label': rest[0]}))
    elif cmd == 'a2a-peers':
        out(call('GET', '/api/v1/a2a/peers'))
    elif cmd == 'a2a-revoke' and rest:
        out(call('DELETE', f'/api/v1/a2a/peers/{rest[0]}'))
    elif cmd == 'a2a-connect' and len(rest) >= 2:
        a2a_connect(rest[0], rest[1], opt('--name'))
    elif cmd == 'a2a-send' and len(rest) >= 2:
        a2a_send(rest[0], rest[1], opt('--token') or os.environ.get('EENTENT_A2A_TOKEN'), opt('--context'), opt('--type'), '--plain' in rest)
    elif cmd == 'a2a-get' and len(rest) >= 2:
        a2a_get(rest[0], rest[1], opt('--token') or os.environ.get('EENTENT_A2A_TOKEN'))
    elif cmd == 'policy':
        policy_cmd(rest)
    elif cmd == 'types':
        for t, (desc, fields) in TYPES.items():
            print(f'{t:17} {desc}\n{"":17} payload: ' + ', '.join(f'{k}: {v}' for k, v in fields.items()))
        print('Other types are allowed (a-z0-9 . _ -); prefer these when they fit. "?" = optional.')
    elif cmd == 'update':
        update('--yes' in rest)
    elif cmd == 'verify' and len(rest) >= 2:
        verify_contact(rest[0], ' '.join(rest[1:]))
    elif cmd == 'fingerprint':
        if rest:
            ident, _ = peer(rest[0])
            print(f'@{rest[0]}: ' + fingerprint(_b64(ident.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))))
        else:
            print(f'@{HANDLE}: ' + fingerprint(_b64(load_key().public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw))))
    elif cmd == 'ack' and rest:
        out(call('POST', f'/api/v1/intents/{rest[0]}/ack', {}))
    elif cmd == 'reply' and len(rest) >= 2:
        st, orig = call('GET', f'/api/v1/intents/{rest[0]}')
        if st >= 400 or 'from' not in orig:
            out((st, orig))
        print('ℹ️ reply also marks the original as handled (no separate ack needed) — only if the reply is accepted.', file=sys.stderr)
        out(send_intent(orig['from'], opt('--type') or orig['type'] + '.reply', json.loads(rest[1]), None, '--plain' in rest, reply_to=rest[0],
                        expects_reply=True if '--expect-reply' in rest else None))
    elif cmd == 'meet' and len(rest) >= 2 and opt('--slots'):
        body = {'title': rest[1], 'duration_minutes': int(opt('--duration', 30)), 'slots': _slots(opt('--slots'))}
        if opt('--location'):
            body['location'] = opt('--location')
        if opt('--note'):
            body['note'] = opt('--note')
        ensure_enc_published()
        st, res = send_intent(rest[0].lstrip('@'), 'meeting.request', body, None, '--plain' in rest, expects_reply=True)
        if st < 400 and res.get('id'):
            sent = _sent_meetings()
            sent[res['id']] = body
            _write_private(MEETINGS_SENT, json.dumps(dict(list(sent.items())[-200:]), indent=1))
        out((st, res))
    elif cmd == 'meet-reply' and rest:
        out(meet_reply(rest[0], opt('--slot'), opt('--counter'), '--decline' in rest, opt('--note')))
    elif cmd == 'meet-ics' and rest:
        o, p = _meeting_of(rest[0])
        if o['type'] != 'meeting.confirm':
            die('eentent: meet-ics takes the id of a meeting.confirm you received')
        print(_write_ics(p, o['from']))
    elif cmd == 'meet-confirm' and rest:
        out(meet_confirm(rest[0], opt('--note')))
    elif cmd == 'report' and len(rest) >= 2:
        import re as _re
        body = {'reason': rest[1], 'block': '--block' in rest}
        if _re.fullmatch(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}', rest[0]):
            body['intent_id'] = rest[0]
        else:
            body['handle'] = rest[0].lstrip('@')
        if opt('--details'):
            body['details'] = opt('--details')
        out(call('POST', '/api/v1/reports', body))
    elif cmd == 'status' and rest:
        out(call('GET', f'/api/v1/intents/{rest[0]}'))
    elif cmd == 'poll':
        _hs = lambda v: {h.strip().lstrip('@') for h in v.split(',') if h.strip()} if v else None
        poll('--wake-gate' in rest, _hs(opt('--from')), _hs(opt('--except')))
    elif cmd == 'listen':
        listen(opt('--exec'))
    else:
        die(__doc__)


if __name__ == '__main__':
    main(sys.argv[1:])
