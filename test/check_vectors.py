#!/usr/bin/env python3
"""A second implementation of the BIX 1.0 and 1.1 core, in plain Python with no packages.

It recomputes the canonical form, the content hash, the default file name and the signed
message of every case in vectors.json, and checks every signature with the Ed25519 reference
code of RFC 8032. It also checks well-formedness by the published JSON Schemas
(spec/bix-1.0.schema.json, spec/bix-1.1.schema.json) and the rules a schema cannot say, as a
1.0 reader and as a 1.1 reader. It also implements the DNS digest record of section 13
(normalisation, scrypt digest, record parser, check) and reproduces its vectors, and the
transparency log of section 14 (salted commitment, entries, RFC 6962 and RFC 9162 Merkle tree and
proofs, C2SP signed-note checkpoints, entry and history rules), the EUID form of section 3.2.1, and
the invoice signature of section 15 (reading the business terms from UBL and CII with the standard
library's XML parser, the statement, its signature and the receiver's judgement). If this file and the TypeScript
tool agree, the spec can be implemented twice.
"""
import base64
import datetime
import hashlib
import json
import os
import re
import sys
import unicodedata


def canonical(v):
    if v is None:
        return 'null'
    if v is True:
        return 'true'
    if v is False:
        return 'false'
    if isinstance(v, int):
        if abs(v) > 2 ** 53 - 1:
            raise ValueError('number too large')
        return str(v)
    if isinstance(v, float):
        # JSON "2.0" is the whole number 2 to a JavaScript reader; keep the two readers alike.
        if v.is_integer() and abs(v) <= 2 ** 53 - 1:
            return str(int(v))
        raise ValueError('fractions have no canonical form')
    if isinstance(v, str):
        return json.dumps(v, ensure_ascii=False)
    if isinstance(v, list):
        return '[' + ','.join(canonical(x) for x in v) + ']'
    if isinstance(v, dict):
        keys = sorted(v.keys(), key=lambda k: k.encode('utf-16-be'))
        return '{' + ','.join(json.dumps(k, ensure_ascii=False) + ':' + canonical(v[k]) for k in keys) + '}'
    raise ValueError('no canonical form')


def payload_hash(payload):
    return hashlib.sha256(canonical(payload).encode('utf-8')).hexdigest()


TRANSLIT = {'ä': 'ae', 'ö': 'oe', 'ü': 'ue', 'Ä': 'Ae', 'Ö': 'Oe', 'Ü': 'Ue', 'ß': 'ss', 'æ': 'ae', 'Æ': 'Ae',
            'ø': 'o', 'Ø': 'O', 'œ': 'oe', 'Œ': 'Oe', 'ł': 'l', 'Ł': 'L', 'đ': 'd', 'Đ': 'D'}


def name_slug(name):
    s = ''.join(TRANSLIT.get(ch, ch) for ch in unicodedata.normalize('NFC', name))
    s = ''.join(ch for ch in unicodedata.normalize('NFKD', s) if not 0x300 <= ord(ch) <= 0x36f)
    s = re.sub(r'[^A-Za-z0-9]+', '-', s).strip('-')[:60].rstrip('-')
    return s or 'bix'


def file_name(payload):
    return name_slug(payload['entity']['name']) + '-' + payload_hash(payload)[:8] + '.bix'


def unb64u(s):
    return base64.urlsafe_b64decode(s + '=' * (-len(s) % 4))


def signed_message(h, sig):
    head = {'alg': sig['alg'], 'at': sig['at'], 'domain': sig['domain'], 'hash': h, 'key': sig['key'], 'kid': sig['kid']}
    return ('BIX1\n' + canonical(head)).encode('utf-8')


# --- Ed25519 verification, after RFC 8032 section 6 ---------------------------------------
P = 2 ** 255 - 19
L = 2 ** 252 + 27742317777372353535851937790883648493
D = -121665 * pow(121666, P - 2, P) % P
SQRT_M1 = pow(2, (P - 1) // 4, P)


def point_add(a, b):
    A = (a[1] - a[0]) * (b[1] - b[0]) % P
    B = (a[1] + a[0]) * (b[1] + b[0]) % P
    C = 2 * a[3] * b[3] * D % P
    Dd = 2 * a[2] * b[2] % P
    E, F, G, H = B - A, Dd - C, Dd + C, B + A
    return (E * F % P, G * H % P, F * G % P, E * H % P)


def point_mul(s, pt):
    q = (0, 1, 1, 0)
    while s > 0:
        if s & 1:
            q = point_add(q, pt)
        pt = point_add(pt, pt)
        s >>= 1
    return q


def point_equal(a, b):
    return (a[0] * b[2] - b[0] * a[2]) % P == 0 and (a[1] * b[2] - b[1] * a[2]) % P == 0


def recover_x(y, sign):
    if y >= P:
        return None
    x2 = (y * y - 1) * pow(D * y * y + 1, P - 2, P)
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P != 0:
        x = x * SQRT_M1 % P
    if (x * x - x2) % P != 0:
        return None
    if (x & 1) != sign:
        x = P - x
    return x


G_Y = 4 * pow(5, P - 2, P) % P
G_X = recover_x(G_Y, 0)
BASE = (G_X, G_Y, 1, G_X * G_Y % P)


def decompress(b):
    if len(b) != 32:
        return None
    y = int.from_bytes(b, 'little')
    sign = y >> 255
    y &= (1 << 255) - 1
    x = recover_x(y, sign)
    return None if x is None else (x, y, 1, x * y % P)


def ed25519_verify(public, msg, sig):
    if len(public) != 32 or len(sig) != 64:
        return False
    A = decompress(public)
    R = decompress(sig[:32])
    s = int.from_bytes(sig[32:], 'little')
    if A is None or R is None or s >= L:
        return False
    h = int.from_bytes(hashlib.sha512(sig[:32] + public + msg).digest(), 'little') % L
    return point_equal(point_mul(s, BASE), point_add(R, point_mul(h, A)))


# --- Well-formedness (sections 1 to 4 of 1.0, and of 1.1) -----------------------------------
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SCHEMAS = {}
for _v in ('1.0', '1.1'):
    with open(os.path.join(ROOT, 'spec', 'bix-%s.schema.json' % _v), encoding='utf-8') as _f:
        SCHEMAS[_v] = json.load(_f)


def is_whole(v):
    if isinstance(v, bool):
        return False
    if isinstance(v, int):
        return abs(v) <= 2 ** 53 - 1
    return isinstance(v, float) and v.is_integer() and abs(v) <= 2 ** 53 - 1


def matches(pattern, text):
    # A JSON Schema pattern is an ECMAScript regex; "$" there never matches before a final newline.
    if pattern.endswith('$'):
        pattern = pattern[:-1] + r'\Z'
    return re.search(pattern, text) is not None


def check_schema(v, s, path, out, root, version):
    """The part of JSON Schema the BIX schemas use. Problems are (path, message, unknown)."""
    if '$ref' in s:
        return check_schema(v, root['$defs'][s['$ref'][len('#/$defs/'):]], path, out, root, version)
    t = s.get('type')
    fail = lambda m: out.append((path, m, False))
    if t == 'string':
        if not isinstance(v, str):
            return fail('must be a text')
        if 'minLength' in s and len(v) < s['minLength']:
            fail('must not be empty')
        if 'maxLength' in s and len(v) > s['maxLength']:
            fail('too long')
        if 'pattern' in s and not matches(s['pattern'], v):
            fail('has the wrong form')
        if 'enum' in s and v not in s['enum']:
            fail('not one of the values')
        if 'const' in s and v != s['const']:
            fail('must be ' + s['const'])
    elif t == 'integer':
        if not is_whole(v):
            return fail('must be a whole number')
        if 'minimum' in s and v < s['minimum']:
            fail('too small')
        if 'maximum' in s and v > s['maximum']:
            fail('too large')
    elif t == 'boolean':
        if not isinstance(v, bool):
            fail('must be true or false')
    elif t == 'array':
        if not isinstance(v, list):
            return fail('must be a list')
        if 'minItems' in s and len(v) < s['minItems']:
            fail('must not be empty')
        if 'maxItems' in s and len(v) > s['maxItems']:
            fail('too many entries')
        if 'items' in s:
            for i, x in enumerate(v):
                check_schema(x, s['items'], '%s[%d]' % (path, i), out, root, version)
    elif t == 'object':
        if not isinstance(v, dict):
            return fail('must be an object')
        props = s.get('properties', {})
        for k in s.get('required', []):
            if k not in v:
                out.append((path + '.' + k, 'is missing', False))
        names = s.get('propertyNames')
        for k, x in v.items():
            at = path + '.' + k
            if k in props:
                check_schema(x, props[k], at, out, root, version)
            elif s.get('additionalProperties') is False:
                out.append((at, 'is not a BIX %s member' % version, True))
            if names and not matches(names['pattern'], k):
                out.append((at, 'needs a reverse domain prefix', False))


def real_date(d):
    try:
        datetime.date(int(d[0:4]), int(d[5:7]), int(d[8:10]))
        return True
    except ValueError:
        return False


def is_date(d):
    return isinstance(d, str) and re.fullmatch(r'[0-9]{4}-[0-9]{2}-[0-9]{2}', d) is not None


def iban_valid(iban):
    if not re.fullmatch(r'[A-Z]{2}[0-9]{2}[A-Z0-9]{11,30}', iban):
        return False
    return int(''.join(str(int(ch, 36)) for ch in iban[4:] + iban[:4])) % 97 == 1


def gln_valid(gln):
    if not re.fullmatch(r'[0-9]{13}', gln):
        return False
    total = sum(int(ch) * (3 if i % 2 else 1) for i, ch in enumerate(gln[:12]))
    return (10 - total % 10) % 10 == int(gln[12])


def strings(v, path):
    if isinstance(v, str):
        yield v, path
    elif isinstance(v, list):
        for i, x in enumerate(v):
            yield from strings(x, '%s[%d]' % (path, i))
    elif isinstance(v, dict):
        for k, x in v.items():
            yield k, path + '.' + k
            yield from strings(x, path + '.' + k)


BAD_CHAR = re.compile('[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\ud800-\udfff]')


def check_labelled(o, path, out):
    """Section 3.9 of 1.1: a list needs its singular; no address twice (phones by digits, mails by case)."""
    if not isinstance(o, dict):
        return
    phone_key = lambda s: re.sub(r'[^+0-9]', '', s) if isinstance(s, str) else ''
    mail_key = lambda s: s.lower() if isinstance(s, str) else ''
    for name, singles, key in (('phones', ('phone', 'fax'), phone_key), ('emails', ('email',), mail_key)):
        if not isinstance(o.get(name), list):
            continue
        if singles[0] not in o:
            out.append((path + '.' + name, 'needs ' + singles[0]))
        seen = {key(o.get(k)) for k in singles} - {''}
        for i, x in enumerate(o[name]):
            k = key(x.get('value') if isinstance(x, dict) else None)
            if not k:
                continue
            if k in seen:
                out.append(('%s.%s[%d].value' % (path, name, i), 'repeats an address'))
            seen.add(k)


def check_11(p, out):
    def day(d, path):
        if is_date(d) and not real_date(d):
            out.append((path, 'not a day in the calendar'))

    def span(o, a, b, path):
        if not isinstance(o, dict):
            return
        day(o.get(a), path + '.' + a)
        day(o.get(b), path + '.' + b)
        if is_date(o.get(a)) and is_date(o.get(b)) and o[b] < o[a]:
            out.append((path + '.' + b, 'before ' + a))

    lst = lambda v: v if isinstance(v, list) else []
    obj = lambda v: v if isinstance(v, dict) else {}
    check_labelled(p.get('channels'), '$.payload.channels', out)
    for i, c in enumerate(lst(p.get('contacts'))):
        check_labelled(c, '$.payload.contacts[%d]' % i, out)
    for i, d in enumerate(lst(p.get('documents'))):
        span(d, 'validFrom', 'validUntil', '$.payload.documents[%d]' % i)
    for i, pl in enumerate(lst(p.get('places'))):
        g = obj(pl).get('gln')
        if isinstance(g, str) and re.fullmatch(r'[0-9]{13}', g) and not gln_valid(g):
            out.append(('$.payload.places[%d].gln' % i, 'GLN check digit'))
    pay = obj(p.get('payment'))
    seen_days = set()
    for i, x in enumerate(lst(pay.get('discounts'))):
        d = obj(x).get('days')
        if not is_whole(d):
            continue
        at = '$.payload.payment.discounts[%d].days' % i
        if d in seen_days:
            out.append((at, 'same days twice'))
        seen_days.add(d)
        if is_whole(pay.get('termsDays')) and d > pay['termsDays']:
            out.append((at, 'longer than termsDays'))
    e = obj(p.get('entity'))
    reps = lst(e.get('representatives'))
    names, keys = set(), set()
    for i, w in enumerate(lst(e.get('powers'))):
        at = '$.payload.entity.powers[%d]' % i
        w = obj(w)
        if isinstance(w.get('name'), str):
            if w['name'] not in reps:
                out.append((at + '.name', 'not among the representatives'))
            if w['name'] in names:
                out.append((at + '.name', 'second entry'))
            names.add(w['name'])
        for j, k in enumerate(lst(w.get('keys'))):
            k = obj(k)
            span(k, 'from', 'until', '%s.keys[%d]' % (at, j))
            key = k.get('key')
            if not isinstance(key, str) or not re.fullmatch(r'[A-Za-z0-9_-]{43}', key):
                continue
            if isinstance(k.get('kid'), str) and k['kid'] != hashlib.sha256(unb64u(key)).hexdigest()[:16]:
                out.append(('%s.keys[%d].kid' % (at, j), 'not the key ID of key'))
            if key in keys:
                out.append(('%s.keys[%d].key' % (at, j), 'listed twice'))
            keys.add(key)


def validate(f, reader='1.1'):
    """The problems of a file as (path, message); empty if well formed. reader is '1.0' or '1.1'."""
    if not isinstance(f, dict):
        return [('$', 'must be a JSON object')]
    minor_of = lambda v: int(v[2:]) if isinstance(v, str) and re.fullmatch(r'1\.(0|[1-9][0-9]{0,3})', v) else -1
    reader_minor, file_minor = minor_of(reader), minor_of(f.get('bix'))
    if isinstance(f.get('bix'), str) and file_minor < 0:
        return [('$.bix', 'not a 1.x version')]
    minor = reader_minor if file_minor < 0 else min(file_minor, reader_minor)
    version = '1.%d' % minor
    later = file_minor > minor
    raw = []
    check_schema(dict(f, bix=version) if later else f, SCHEMAS[version], '$', raw, SCHEMAS[version], version)
    out = [(path, m) for path, m, unknown in raw if not (later and unknown)]
    p = f.get('payload')
    if not isinstance(p, dict):
        return out
    try:
        canonical(p)
    except ValueError as e:
        out.append(('$.payload', 'no canonical form: %s' % e))
    for text, path in strings(p, '$.payload'):
        if unicodedata.normalize('NFC', text) != text:
            out.append((path, 'not NFC'))
        if BAD_CHAR.search(text):
            out.append((path, 'control or broken character'))
    meta = p.get('meta') if isinstance(p.get('meta'), dict) else {}
    for key in ('issued', 'validUntil'):
        if is_date(meta.get(key)) and not real_date(meta[key]):
            out.append(('$.payload.meta.' + key, 'not a day in the calendar'))
    if isinstance(meta.get('validUntil'), str) and isinstance(meta.get('issued'), str) and meta['validUntil'] < meta['issued']:
        out.append(('$.payload.meta.validUntil', 'before the issue date'))
    pay = p.get('payment') if isinstance(p.get('payment'), dict) else {}
    accounts = pay.get('accounts') if isinstance(pay.get('accounts'), list) else []
    for i, a in enumerate(accounts):
        iban = a.get('iban') if isinstance(a, dict) else None
        if isinstance(iban, str) and re.fullmatch(r'[A-Z]{2}[0-9]{2}[A-Z0-9]{11,30}', iban) and not iban_valid(iban):
            out.append(('$.payload.payment.accounts[%d].iban' % i, 'IBAN check digits'))
    if sum(1 for a in accounts if isinstance(a, dict) and a.get('default') is True) > 1:
        out.append(('$.payload.payment.accounts', 'more than one default'))
    ibans = [json.dumps(a.get('iban')) if isinstance(a, dict) else None for a in accounts]
    if len(set(ibans)) != len(ibans):
        out.append(('$.payload.payment.accounts', 'same IBAN twice'))
    if minor >= 1:
        check_11(p, out)
    return out


# --- DNS digest record (section 13) ---------------------------------------------------------
DIGEST_TAGS = ('iban', 'vat', 'tax', 'bid', 'reg', 'peppol', 'leitweg', 'cid', 'mail')
DIGEST_MAX_BYTES = 1000
DIGEST_MAX_VALUES = 20
UPPER = str.maketrans('abcdefghijklmnopqrstuvwxyz', 'ABCDEFGHIJKLMNOPQRSTUVWXYZ')
LOWER = str.maketrans('ABCDEFGHIJKLMNOPQRSTUVWXYZ', 'abcdefghijklmnopqrstuvwxyz')
DOMAIN = re.compile(r'([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?')


def normalize_digest_value(tag, value):
    """The normalised value for a tag, or None if it cannot be checked under that tag."""
    v = unicodedata.normalize('NFC', value)
    alnum = re.sub(r'[^A-Z0-9]', '', v.translate(UPPER))
    if tag == 'iban':
        return alnum if iban_valid(alnum) else None
    if tag == 'vat':
        x = re.sub(r'[^A-Z0-9+*]', '', v.translate(UPPER))
        return x if re.fullmatch(r'[A-Z]{2}[A-Z0-9+*]{2,12}', x) else None
    if tag in ('tax', 'bid', 'reg'):
        return alnum or None
    if tag == 'cid':
        return alnum if re.fullmatch(r'[A-Z]{2}[0-9]{2}[A-Z0-9]{3}[A-Z0-9]{1,28}', alnum) else None
    if tag == 'peppol':
        x = re.sub(r'[ \t\r\n ]', '', v).translate(LOWER)
        if x.startswith('iso6523-actorid-upis::'):
            x = x[len('iso6523-actorid-upis::'):]
        return x if re.fullmatch(r'[0-9]{4}:\S+', x) else None
    if tag == 'leitweg':
        x = re.sub(r'[ \t\r\n ]', '', v).translate(UPPER)
        return x if re.fullmatch(r'[0-9]{2,12}(-[A-Z0-9]{1,30})?-[0-9]{2}', x) else None
    if tag == 'mail':
        x = v.strip(' \t\r\n').translate(LOWER)
        return x if re.fullmatch(r'[^\s@]+@[^\s@]+\.[^\s@]+', x) else None
    raise ValueError(tag)


def normalize_domain(d):
    d = d.strip().translate(LOWER)
    if d.endswith('.'):
        d = d[:-1]
    if not DOMAIN.fullmatch(d) or len(d) > 253:
        raise ValueError('not a domain: ' + d)
    return d


def digest_value(domain, tag, value, salt):
    """First 8 hex digits of scrypt(N=2^15, r=8, p=1, dkLen=32). maxmem must be raised: 128*N*r is 32 MiB."""
    password = ('BIX1D|%s|%s|%s' % (normalize_domain(domain), tag, value)).encode('utf-8')
    return hashlib.scrypt(password, salt=salt, n=2 ** 15, r=8, p=1, dklen=32, maxmem=64 * 1024 * 1024).hex()[:8]


def digest_values_of(p):
    e = p.get('entity', {})
    r = p.get('einvoice', {}).get('receive', {})
    pay = p.get('payment', {})
    mails = [r.get('email')]
    for c in p.get('contacts', []):
        if c.get('role') == 'invoicing':
            mails += [c.get('email')] + [x['value'] for x in c.get('emails', [])]
    raw = {'iban': [a['iban'] for a in pay.get('accounts', [])], 'vat': [e.get('vatId')], 'tax': [e.get('taxNumber')],
           'bid': [e.get('businessId')], 'reg': [e.get('register', {}).get('number')], 'peppol': [r.get('peppolId')],
           'leitweg': [r.get('leitwegId')], 'cid': [pay.get('creditorId')], 'mail': mails}
    out = {}
    for tag in DIGEST_TAGS:
        vals = []
        for x in raw[tag]:
            n = normalize_digest_value(tag, x) if isinstance(x, str) else None
            if n is not None and n not in vals:
                vals.append(n)
        if vals:
            out[tag] = vals
    return out


def b64u(b):
    return base64.urlsafe_b64encode(b).decode('ascii').rstrip('=')


def salt_bytes(s):
    if not re.fullmatch(r'[A-Za-z0-9_-]{22}', s):
        raise ValueError('salt must be 22 base64url characters')
    b = unb64u(s)
    if b64u(b) != s:
        raise ValueError('salt not canonical')
    return b


def digest_record(p, domain, salt, fields, current):
    vals = digest_values_of(p)
    parts = ['v=BIX1D', 's=' + salt]
    if current:
        parts.append('f=' + payload_hash(p)[:16])
    for tag in DIGEST_TAGS:
        if tag in fields and tag in vals:
            parts.append(tag + '=' + ','.join(digest_value(domain, tag, v, salt_bytes(salt)) for v in vals[tag]))
    return '; '.join(parts)


def parse_digest_record(txt):
    """(record, None) or (None, problem). A record is {'salt', 'current', 'digests'}."""
    if len(txt.encode('utf-8')) > DIGEST_MAX_BYTES:
        return None, 'too long'
    tags = []
    for part in txt.split(';'):
        t = part.strip(' \t')
        if not t:
            continue
        m = re.fullmatch(r'([a-z][a-z0-9]*)[ \t]*=[ \t]*(.*)', t, re.S)
        if not m:
            return None, 'not a tag=value pair'
        if m.group(1) in dict(tags):
            return None, 'tag twice'
        tags.append((m.group(1), m.group(2)))
    d = dict(tags)
    if not tags or tags[0] != ('v', 'BIX1D'):
        return None, 'does not start with v=BIX1D'
    if 's' not in d:
        return None, 'no salt'
    try:
        salt_bytes(d['s'])
    except ValueError as e:
        return None, str(e)
    rec = {'salt': d['s'], 'current': None, 'digests': {}}
    if 'f' in d:
        if not re.fullmatch(r'[0-9a-f]{16}', d['f']):
            return None, 'bad f'
        rec['current'] = d['f']
    for tag in DIGEST_TAGS:
        if tag not in d:
            continue
        lst = [x.strip(' \t') for x in d[tag].split(',')]
        if not all(re.fullmatch(r'[0-9a-f]{8}', x) for x in lst) or len(lst) > DIGEST_MAX_VALUES or len(set(lst)) != len(lst):
            return None, 'bad digest list for ' + tag
        rec['digests'][tag] = lst
    return rec, None


def read_digest_records(txts):
    """('found', record) | ('invalid', problem) | ('none', None)."""
    ours = [t for t in txts if re.match(r'v[ \t]*=[ \t]*BIX1D[ \t]*(;|$)', t.strip())]
    if not ours:
        return 'none', None
    if len(ours) > 1:
        return 'invalid', 'more than one record'
    rec, problem = parse_digest_record(ours[0].strip())
    return ('found', rec) if rec else ('invalid', problem)


def check_digest(domain, rec, values, file_hash=None):
    salt = salt_bytes(rec['salt'])
    out = []
    for tag in DIGEST_TAGS:
        for v in values.get(tag, []):
            pub = rec['digests'].get(tag)
            result = 'not-published' if pub is None else 'match' if digest_value(domain, tag, v, salt) in pub else 'mismatch'
            out.append({'tag': tag, 'value': v, 'result': result})
    current = file_hash.startswith(rec['current']) if rec['current'] and file_hash else None
    return out, current


def check_digest_vectors(d, check):
    salt = bytes.fromhex(d['saltHex'])
    check(b64u(salt) == d['salt'], 'digest: salt encoding')
    for v in d['values']:
        n = 'digest value %s %r' % (v['tag'], v['input'])
        check(normalize_digest_value(v['tag'], v['input']) == v['normalised'], n + ': normalised')
        if v['normalised'] is not None:
            check(digest_value(v['domain'], v['tag'], v['normalised'], salt) == v['digest'], n + ': digest')
    for m in d['make']:
        with open(os.path.join(ROOT, 'examples', 'src', m['example'] + '.json'), encoding='utf-8') as f:
            payload = json.load(f)
        check(digest_record(payload, m['domain'], d['salt'], m['fields'], m['current']) == m['record'], 'digest make: ' + m['name'])
    for r in d['records']:
        n = 'digest record: ' + r['name']
        status, rec = read_digest_records([''.join(x) for x in r['txt']])
        check(status == r['status'], n + ': status %s, expected %s' % (status, r['status']))
        if status == 'found':
            got, current = check_digest(r['domain'], rec, r.get('values', {}), r.get('fileHash'))
            if 'expect' in r:
                check(got == r['expect'], n + ': results %r' % got)
            check(current == r.get('current'), n + ': current')
    return len(d['values']) + len(d['make']) + len(d['records'])


# --- Transparency log (section 14) ----------------------------------------------------------
LOG_KINDS = ('key-publish', 'key-rotate', 'key-revoke', 'payment-change')
LOG_SALT = re.compile(r'[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]')
LOG_KEY = re.compile(r'[A-Za-z0-9_-]{43}')


def payment_commitment(domain, ibans, salt):
    if not LOG_SALT.fullmatch(salt):
        raise ValueError('bad logSalt')
    lst = sorted(set(re.sub(r'[^A-Z0-9]', '', i.translate(UPPER)) for i in ibans))
    msg = 'BIX1L-payment\n' + canonical({'domain': normalize_domain(domain), 'ibans': lst, 'salt': salt})
    return hashlib.sha256(msg.encode('utf-8')).hexdigest()


def commitment_of(p, domain):
    ibans = [a['iban'] for a in p.get('payment', {}).get('accounts', [])]
    salt = p.get('trust', {}).get('logSalt')
    return payment_commitment(domain, ibans, salt) if salt and ibans else None


def entry_message(e):
    return ('BIX1L\n' + canonical({k: v for k, v in e.items() if k != 'sigs'})).encode('utf-8')


def leaf_hash(leaf):
    return hashlib.sha256(b'\x00' + leaf).digest()


def node_hash(a, b):
    return hashlib.sha256(b'\x01' + a + b).digest()


def entry_leaf_hash(e):
    return leaf_hash(canonical(e).encode('utf-8'))


def split(n):
    k = 1
    while k * 2 < n:
        k *= 2
    return k


def mth(d):
    if not d:
        return hashlib.sha256(b'').digest()
    if len(d) == 1:
        return d[0]
    k = split(len(d))
    return node_hash(mth(d[:k]), mth(d[k:]))


def path(m, d):
    if len(d) == 1:
        return []
    k = split(len(d))
    return path(m, d[:k]) + [mth(d[k:])] if m < k else path(m - k, d[k:]) + [mth(d[:k])]


def subproof(m, d, whole):
    if m == len(d):
        return [] if whole else [mth(d)]
    k = split(len(d))
    return subproof(m, d[:k], whole) + [mth(d[k:])] if m <= k else subproof(m - k, d[k:], False) + [mth(d[:k])]


def verify_inclusion(leaf, index, size, proof, root):
    """RFC 9162 section 2.1.3.2."""
    if index >= size:
        return False
    fn, sn, r = index, size - 1, leaf
    for p in proof:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            r = node_hash(p, r)
            while not fn & 1 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            r = node_hash(r, p)
        fn >>= 1
        sn >>= 1
    return sn == 0 and r == root


def verify_consistency(m, n, proof, root_m, root_n):
    """RFC 9162 section 2.1.4.2, for 0 < m < n."""
    if not 0 < m < n or not proof:
        return False
    if m & (m - 1) == 0:
        proof = [root_m] + proof
    fn, sn = m - 1, n - 1
    while fn & 1:
        fn >>= 1
        sn >>= 1
    fr = sr = proof[0]
    for c in proof[1:]:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            fr, sr = node_hash(c, fr), node_hash(c, sr)
            while not fn & 1 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            sr = node_hash(sr, c)
        fn >>= 1
        sn >>= 1
    return sn == 0 and fr == root_m and sr == root_n


def note_key_hash(name, pub):
    return hashlib.sha256(name.encode('utf-8') + b'\n\x01' + pub).digest()[:4]


def open_checkpoint(note, origin, pub):
    """(origin, size, root) if a signature line of the log key holds; else raises."""
    cut = note.rindex('\n\n')
    text, sigs = note[:cut + 1], note[cut + 2:-1].split('\n')
    ok = False
    for line in sigs:
        if not line.startswith('\u2014 '):
            raise ValueError('signature line')
        name, b64 = line[2:].split(' ')
        raw = base64.b64decode(b64, validate=True)
        if name == origin and len(raw) == 68 and raw[:4] == note_key_hash(origin, pub) and ed25519_verify(pub, text.encode('utf-8'), raw[4:]):
            ok = True
    if not ok:
        raise ValueError('no signature of the log key')
    lines = text[:-1].split('\n')
    if lines[0] != origin or not re.fullmatch(r'0|[1-9][0-9]{0,15}', lines[1]):
        raise ValueError('not a checkpoint of this log')
    return lines[0], int(lines[1]), base64.b64decode(lines[2], validate=True)


def check_entry(e, prev):
    """(problems, reset): the rules of section 14.4."""
    out = []
    keys = e.get('keys') if isinstance(e.get('keys'), list) else []
    revoked = e.get('revoked', [])
    before = prev['keys'] if prev else []
    for name, lst in (('keys', keys), ('revoked', revoked)):
        if name == 'revoked' and 'revoked' not in e:
            continue
        if not 1 <= len(lst) <= 8 or not all(isinstance(k, str) and LOG_KEY.fullmatch(k) for k in lst) or lst != sorted(set(lst)):
            out.append(name)
    if e.get('v') != 'BIX1L' or e.get('kind') not in LOG_KINDS:
        out.append('v or kind')
    if set(e) - {'v', 'kind', 'domain', 'keys', 'revoked', 'payment', 'issued', 'prev', 'sigs'}:
        out.append('unknown member')
    try:
        if normalize_domain(e.get('domain', '')) != e.get('domain'):
            out.append('domain')
    except ValueError:
        out.append('domain')
    if (e.get('kind') == 'key-revoke') != ('revoked' in e):
        out.append('revoked')
    if any(k in keys for k in revoked):
        out.append('revoked key in keys')
    if 'payment' in e and not re.fullmatch(r'[0-9a-f]{64}', e['payment']):
        out.append('payment')
    if not re.fullmatch(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z', e.get('issued', '')):
        out.append('issued')
    if (prev is None) != ('prev' not in e):
        out.append('prev')
    if prev is not None:
        if e.get('prev') != entry_leaf_hash(prev).hex():
            out.append('prev is not the previous entry')
        if e['issued'] < prev['issued']:
            out.append('issued before prev')
        if e['kind'] == 'payment-change':
            if sorted(keys) != sorted(before) or e.get('payment') == prev.get('payment'):
                out.append('payment-change')
        elif e.get('payment') != prev.get('payment'):
            out.append('key entry changes the payment')
        if e['kind'] == 'key-publish' and not (all(k in keys for k in before) and len(keys) > len(before)):
            out.append('key-publish')
        if e['kind'] == 'key-rotate' and sorted(keys) == sorted(before):
            out.append('key-rotate')
        if e['kind'] == 'key-revoke' and not all(k in before for k in revoked):
            out.append('key-revoke')
    elif e.get('kind') != 'key-publish':
        out.append('first entry')
    sigs = e.get('sigs') if isinstance(e.get('sigs'), list) else []
    if not 1 <= len(sigs) <= 4 or len({s.get('key') for s in sigs}) != len(sigs):
        out.append('sigs')
    msg = entry_message(e)
    for s in sigs:
        if s['key'] not in keys and not (s['key'] in before and s['key'] not in revoked):
            out.append('signer not in force')
        if not ed25519_verify(unb64u(s['key']), msg, unb64u(s['sig'])):
            out.append('signature')
    if not any(s['key'] in keys for s in sigs):
        out.append('no signer in force after')
    reset = prev is not None and not any(s['key'] in before and s['key'] not in revoked for s in sigs)
    return out, reset


def days_between(a, b):
    t = lambda x: datetime.datetime.strptime(x, '%Y-%m-%dT%H:%M:%SZ')
    return (t(b) - t(a)).total_seconds() / 86400


def check_history(domain, entries, payload, signer_keys, now, recent=14):
    """(status, since, changed, warning codes): section 14.7."""
    d = normalize_domain(domain)
    c = commitment_of(payload, d)
    if not entries:
        return 'not-logged', None, None, []
    resets = []
    for i, e in enumerate(entries):
        if e.get('domain') != d or check_entry(e, entries[i - 1] if i else None)[0]:
            return 'invalid', None, None, ['log-history-invalid']
        if check_entry(e, entries[i - 1] if i else None)[1]:
            resets.append(e['issued'])
    w = []
    revoked = {k for e in entries for k in e.get('revoked', [])}
    if any(k in revoked for k in signer_keys):
        w.append('key-revoked-in-log')
    if resets and days_between(resets[-1], now) < recent:
        w.append('log-key-reset')
    if c is None:
        return 'no-commitment', None, None, w
    if entries[-1].get('payment') == c:
        i = len(entries) - 1
        while i > 0 and entries[i - 1].get('payment') == c:
            i -= 1
        changed = entries[i]['kind'] == 'payment-change'
        if changed and days_between(entries[i]['issued'], now) < recent:
            w.append('payment-changed-recently')
        return 'match', entries[i]['issued'], changed, w
    if any(e.get('payment') == c for e in entries):
        return 'outdated', None, None, w + ['payment-outdated-in-log']
    return 'not-in-log', None, None, w + ['payment-not-in-log']


def check_log_vectors(L, check):
    n = 0
    for c in L['commitments']:
        check(hashlib.sha256(c['message'].encode('utf-8')).hexdigest() == c['commitment'], 'log commitment message: ' + c['name'])
        check(payment_commitment(c['domain'], c['ibans'], c['salt']) == c['commitment'], 'log commitment: ' + c['name'])
        check(b64u(bytes.fromhex(c['saltHex'])) == c['salt'], 'log salt: ' + c['name'])
        n += 1
    same = [c['commitment'] for c in L['commitments']]
    check(same[0] == same[2] and same[0] != same[3] and same[0] != same[1], 'log commitment: order and spaces do not count, domain and salt do')
    entries = [x['entry'] for x in L['entries']]
    leaves = []
    for i, x in enumerate(L['entries']):
        e = x['entry']
        check(canonical(e) == x['canonical'], 'log entry %d: canonical' % i)
        check(entry_message(e).decode('utf-8') == x['signedMessage'], 'log entry %d: signed message' % i)
        check(entry_leaf_hash(e).hex() == x['leafHash'], 'log entry %d: leaf hash' % i)
        prev = next((p for p in reversed(entries[:i]) if p['domain'] == e['domain']), None)
        problems, reset = check_entry(e, prev)
        check(problems == [] and not reset, 'log entry %d: %r' % (i, problems))
        leaves.append(bytes.fromhex(x['leafHash']))
        n += 1
    roots = {r['size']: bytes.fromhex(r['root']) for r in L['roots']}
    for size, root in roots.items():
        check(mth(leaves[:size]) == root, 'log root %d' % size)
    for p in L['inclusion']:
        proof = [bytes.fromhex(h) for h in p['proof']]
        name = 'log inclusion %d in %d' % (p['index'], p['size'])
        check(path(p['index'], leaves[:p['size']]) == proof, name + ': proof')
        check(verify_inclusion(leaves[p['index']], p['index'], p['size'], proof, roots[p['size']]), name + ': verify')
        if proof:
            check(not verify_inclusion(leaves[p['index']], p['index'], p['size'], proof[:-1] + [bytes(32)], roots[p['size']]), name + ': a changed proof must fail')
        if p['size'] > 1:
            check(not verify_inclusion(leaves[p['index']], (p['index'] + 1) % p['size'], p['size'], proof, roots[p['size']]), name + ': another index must fail')
        n += 1
    for p in L['consistency']:
        proof = [bytes.fromhex(h) for h in p['proof']]
        name = 'log consistency %d to %d' % (p['from'], p['to'])
        check(subproof(p['from'], leaves[:p['to']], True) == proof, name + ': proof')
        check(verify_consistency(p['from'], p['to'], proof, roots[p['from']], roots[p['to']]), name + ': verify')
        check(not verify_consistency(p['from'], p['to'], proof, roots[p['from']], bytes(32)), name + ': another new root must fail')
        n += 1
    lk = L['logKey']
    pub = unb64u(lk['public'])
    check(lk['verifierKey'] == '%s+%s+%s' % (lk['origin'], note_key_hash(lk['origin'], pub).hex(), base64.b64encode(b'\x01' + pub).decode()), 'log verifier key')
    for c in L['checkpoints']:
        origin, size, root = open_checkpoint(c['note'], lk['origin'], pub)
        check(size == c['size'] and root == roots[size] and c['note'].startswith(c['text'] + '\n'), 'log checkpoint %d' % size)
        try:
            open_checkpoint(c['note'].replace('\n%d\n' % size, '\n%d\n' % (size + 1)), lk['origin'], pub)
            check(False, 'log checkpoint %d: a changed size must not open' % size)
        except ValueError:
            pass
        n += 1
    for h in L['histories']:
        es = h.get('entryList') or [entries[i] for i in h['entries']]
        status, since, changed, warnings = check_history(h['domain'], es, h['payload'], h['signerKeys'], h['now'])
        check(status == h['status'] and warnings == h['warnings'], 'log history %s: %s %r' % (h['name'], status, warnings))
        check(since == h.get('since') and changed == h.get('changed'), 'log history %s: since' % h['name'])
        n += 1
    return n


# --- EUID (section 3.2.1) -------------------------------------------------------------------
EUID_COUNTRIES = ['AT', 'BE', 'BG', 'CY', 'CZ', 'DE', 'DK', 'EE', 'EL', 'ES', 'FI', 'FR', 'HR', 'HU', 'IE', 'IS', 'IT',
                  'LI', 'LT', 'LU', 'LV', 'MT', 'NL', 'NO', 'PL', 'PT', 'RO', 'SE', 'SI', 'SK']
EUID_RE = re.compile(r'(' + '|'.join(EUID_COUNTRIES) + r')([A-Z0-9_]{1,20})\.([A-Za-z0-9][A-Za-z0-9./-]{0,56})')
EUID_DE_RE = re.compile(r'DE([A-Z][0-9]{4}[A-Z]?)\.((?:HRA|HRB|GnR|GsR|PR|VR)[0-9]+[A-Z]{0,4})')


def parse_euid(e):
    m = EUID_RE.fullmatch(e)
    if not m or len(e) > 80:
        return None
    return {'country': m.group(1), 'register': m.group(2), 'number': m.group(3)}


def euid_warnings(p):
    out = []
    reg_key = lambda s: re.sub(r'[^A-Z0-9]', '', s.upper())
    for x in p['entity'].get('ids', []):
        if x['scheme'] != 'EUID':
            continue
        e = parse_euid(x['id'])
        if e is None:
            out.append('euid-malformed')
            continue
        reg = p['entity'].get('register', {}).get('number')
        if e['country'] == 'DE' and reg and reg_key(e['number']) != reg_key(reg):
            out.append('euid-register-differs')
    return out


def check_euid_vectors(E, check):
    n = 0
    for v in E['valid']:
        parts = parse_euid(v['euid'])
        check(parts == {'country': v['country'], 'register': v['register'], 'number': v['number']}, 'euid %s: parts %r' % (v['euid'], parts))
        check(bool(EUID_DE_RE.fullmatch(v['euid'])) == v['germanForm'], 'euid %s: German form' % v['euid'])
        n += 1
    for v in E['invalid']:
        check(parse_euid(v['euid']) is None, 'euid %s must be refused (%s)' % (v['euid'], v['why']))
        n += 1
    for v in E['register']:
        ent = {'name': 'x', 'ids': [{'scheme': 'EUID', 'id': v['euid']}]}
        if v.get('register'):
            ent['register'] = {'number': v['register']}
        got = euid_warnings({'entity': ent})
        check(got == v['warnings'], 'euid %s beside %s: %r' % (v['euid'], v.get('register'), got))
        n += 1
    return n


# --- Invoice signature (section 15) ---------------------------------------------------------
import xml.etree.ElementTree as ET

UBL_INV = '{urn:oasis:names:specification:ubl:schema:xsd:Invoice-2}Invoice'
UBL_CN = '{urn:oasis:names:specification:ubl:schema:xsd:CreditNote-2}CreditNote'
CAC = '{urn:oasis:names:specification:ubl:schema:xsd:CommonAggregateComponents-2}'
CBC = '{urn:oasis:names:specification:ubl:schema:xsd:CommonBasicComponents-2}'
RSM = '{urn:un:unece:uncefact:data:standard:CrossIndustryInvoice:100}'
RAM = '{urn:un:unece:uncefact:data:standard:ReusableAggregateBusinessInformationEntity:100}'
UDT = '{urn:un:unece:uncefact:data:standard:UnqualifiedDataType:100}'


def text_of(e):
    if e is None:
        return None
    t = re.sub(r'\s+', ' ', ''.join(e.itertext())).strip()
    return t or None


def first(el, path):
    found = el.findall(path) if el is not None else []
    return found[0] if found else None


def invoice_values(xml):
    s = xml.decode('utf-8')
    if re.search(r'<!DOCTYPE', s, re.I):
        raise ValueError('DOCTYPE')
    r = ET.fromstring(xml)
    if r.tag in (UBL_INV, UBL_CN):
        party = first(r, CAC + 'AccountingSupplierParty/' + CAC + 'Party')
        schemes = party.findall(CAC + 'PartyTaxScheme') if party is not None else []

        def scheme(vat):
            for x in schemes:
                if (text_of(first(x, CAC + 'TaxScheme/' + CBC + 'ID')) == 'VAT') == vat:
                    return text_of(first(x, CBC + 'CompanyID'))
            return None
        v = {'syntax': 'ubl', 'number': text_of(first(r, CBC + 'ID')), 'issued': text_of(first(r, CBC + 'IssueDate')),
             'currency': text_of(first(r, CBC + 'DocumentCurrencyCode')),
             'amount': text_of(first(r, CAC + 'LegalMonetaryTotal/' + CBC + 'PayableAmount')),
             'accounts': [t for t in (text_of(x) for x in r.findall(CAC + 'PaymentMeans/' + CAC + 'PayeeFinancialAccount/' + CBC + 'ID')) if t],
             'seller': {'name': text_of(first(party, CAC + 'PartyLegalEntity/' + CBC + 'RegistrationName')), 'vatId': scheme(True),
                        'taxNumber': scheme(False), 'legalId': text_of(first(party, CAC + 'PartyLegalEntity/' + CBC + 'CompanyID'))}}
    elif r.tag == RSM + 'CrossIndustryInvoice':
        doc = first(r, RSM + 'ExchangedDocument')
        tx = first(r, RSM + 'SupplyChainTradeTransaction')
        st = first(tx, RAM + 'ApplicableHeaderTradeSettlement')
        seller = first(tx, RAM + 'ApplicableHeaderTradeAgreement/' + RAM + 'SellerTradeParty')

        def reg(sch):
            for x in (seller.findall(RAM + 'SpecifiedTaxRegistration/' + RAM + 'ID') if seller is not None else []):
                if x.get('schemeID') == sch:
                    return text_of(x)
            return None
        date = first(doc, RAM + 'IssueDateTime/' + UDT + 'DateTimeString')
        d = text_of(date)
        if d and date.get('format') == '102' and re.fullmatch(r'\d{8}', d):
            d = d[:4] + '-' + d[4:6] + '-' + d[6:]
        accounts = []
        for m in (st.findall(RAM + 'SpecifiedTradeSettlementPaymentMeans/' + RAM + 'PayeePartyCreditorFinancialAccount') if st is not None else []):
            a = text_of(first(m, RAM + 'IBANID')) or text_of(first(m, RAM + 'ProprietaryID'))
            if a:
                accounts.append(a)
        v = {'syntax': 'cii', 'number': text_of(first(doc, RAM + 'ID')), 'issued': d,
             'currency': text_of(first(st, RAM + 'InvoiceCurrencyCode')),
             'amount': text_of(first(st, RAM + 'SpecifiedTradeSettlementHeaderMonetarySummation/' + RAM + 'DuePayableAmount')),
             'accounts': accounts,
             'seller': {'name': text_of(first(seller, RAM + 'Name')), 'vatId': reg('VA'), 'taxNumber': reg('FC'),
                        'legalId': text_of(first(seller, RAM + 'SpecifiedLegalOrganization/' + RAM + 'ID'))}}
    else:
        raise ValueError('not an EN 16931 invoice')
    v['seller'] = {k: x for k, x in v['seller'].items() if x is not None}
    return {k: x for k, x in v.items() if x is not None}


def norm_account(a):
    return re.sub(r'[^A-Z0-9]', '', a.upper())


def norm_amount(a):
    m = re.fullmatch(r'\s*([+-]?)([0-9]+)(?:\.([0-9]{0,2}))?\s*', a or '')
    if not m:
        return None
    whole = m.group(2).lstrip('0') or '0'
    frac = (m.group(3) or '').ljust(2, '0')
    neg = m.group(1) == '-' and set(whole + frac) != {'0'}
    return ('-' if neg else '') + whole + '.' + frac


def invoice_statement(xml, fmt=None, bix=None):
    v = invoice_values(xml)
    s = v['seller']
    seller = {'name': s['name']}
    if 'vatId' in s:
        seller['vatId'] = re.sub(r'\s', '', s['vatId']).upper()
    for k in ('taxNumber', 'legalId'):
        if k in s:
            seller[k] = s[k]
    st = {'xml': hashlib.sha256(xml).hexdigest(), 'number': v['number'], 'issued': v['issued'], 'seller': seller,
          'due': {'amount': norm_amount(v['amount']), 'currency': v['currency']}}
    acc = sorted(set(norm_account(a) for a in v['accounts']))
    if acc:
        st['accounts'] = acc
    if fmt:
        st['format'] = fmt
    if bix:
        st['bix'] = bix
    return st


def invoice_message(st, s):
    head = {'alg': s['alg'], 'at': s['at'], 'domain': s['domain'], 'invoice': st, 'key': s['key'], 'kid': s['kid']}
    return ('BIX1-invoice\n' + canonical(head)).encode('utf-8')


HEX64 = re.compile(r'[0-9a-f]{64}')


def validate_invoice_sig(f):
    """True if the signature file is well formed (section 15.3)."""
    def text(v, n):
        return isinstance(v, str) and 1 <= len(v) <= n and unicodedata.normalize('NFC', v) == v and not re.search(r'[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]', v)
    if not isinstance(f, dict) or f.get('bixsig') != '1.1' or set(f) - {'bixsig', 'invoice', 'signatures'}:
        return False
    st = f.get('invoice')
    if not isinstance(st, dict) or set(st) - {'xml', 'pdf', 'format', 'number', 'issued', 'seller', 'accounts', 'due', 'bix'}:
        return False
    if not (isinstance(st.get('xml'), str) and HEX64.fullmatch(st['xml'])):
        return False
    for k in ('pdf', 'bix'):
        if k in st and not (isinstance(st[k], str) and HEX64.fullmatch(st[k])):
            return False
    if 'format' in st and not (isinstance(st['format'], str) and len(st['format']) <= 40 and re.fullmatch(r'[a-z0-9]+([.-][a-z0-9]+)*', st['format'])):
        return False
    if not text(st.get('number'), 200) or not (isinstance(st.get('issued'), str) and real_date(st['issued'])):
        return False
    se = st.get('seller')
    if not isinstance(se, dict) or set(se) - {'name', 'vatId', 'taxNumber', 'legalId'} or not text(se.get('name'), 200):
        return False
    if 'vatId' in se and not (isinstance(se['vatId'], str) and re.fullmatch(r'[A-Z]{2}[A-Z0-9+*]{2,12}', se['vatId'])):
        return False
    if ('taxNumber' in se and not text(se['taxNumber'], 40)) or ('legalId' in se and not text(se['legalId'], 100)):
        return False
    if 'accounts' in st:
        a = st['accounts']
        if not isinstance(a, list) or not 1 <= len(a) <= 10 or not all(isinstance(x, str) and re.fullmatch(r'[A-Z0-9]{1,34}', x) for x in a) or a != sorted(set(a)):
            return False
    d = st.get('due')
    if not isinstance(d, dict) or set(d) != {'amount', 'currency'}:
        return False
    if not (isinstance(d['amount'], str) and re.fullmatch(r'-?(0|[1-9][0-9]*)\.[0-9]{2}', d['amount']) and d['amount'] != '-0.00'):
        return False
    if not (isinstance(d['currency'], str) and re.fullmatch(r'[A-Z]{3}', d['currency'])):
        return False
    sigs = f.get('signatures')
    if not isinstance(sigs, list) or not 1 <= len(sigs) <= 4:
        return False
    for s in sigs:
        if not isinstance(s, dict) or set(s) != {'alg', 'domain', 'kid', 'key', 'at', 'sig'} or s['alg'] != 'Ed25519':
            return False
        if not (re.fullmatch(r'[0-9a-f]{16}', s['kid']) and re.fullmatch(r'[A-Za-z0-9_-]{43}', s['key']) and re.fullmatch(r'[A-Za-z0-9_-]{86}', s['sig'])
                and re.fullmatch(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z', s['at'])):
            return False
    return True


def judge_signature(holds, s, published, today):
    """(result, reason): the table of section 7."""
    if not holds:
        return 'invalid', 'signature-broken'
    keys = published.get(s['domain'])
    if not keys:
        return 'unknown', 'keys-not-available'
    k = next((x for x in keys if x['kid'] == s['kid'] and x['key'] == s['key']), None)
    if k is None:
        return 'invalid', 'key-not-published'
    if k.get('revoked'):
        return 'invalid', 'key-revoked'
    if k.get('until') and today > k['until']:
        return 'invalid', 'key-expired'
    if k.get('from') and s['at'][:10] < k['from']:
        return 'invalid', 'key-not-yet-valid'
    return 'confirmed', 'key-published'


def statement_differs(st, v):
    out = []
    if st['number'] != v.get('number'):
        out.append('number')
    if st['issued'] != v.get('issued'):
        out.append('issued')
    se, vs = st['seller'], v['seller']
    if se['name'] != vs.get('name'):
        out.append('seller.name')
    xv = re.sub(r'\s', '', vs['vatId']).upper() if 'vatId' in vs else None
    if se.get('vatId') != xv:
        out.append('seller.vatId')
    for k in ('taxNumber', 'legalId'):
        if k in se and se[k] != vs.get(k):
            out.append('seller.' + k)
    if st.get('accounts', []) != sorted(set(norm_account(a) for a in v['accounts'])):
        out.append('accounts')
    a = norm_amount(st['due']['amount'])
    if a is None or a != norm_amount(v.get('amount')):
        out.append('due.amount')
    if st['due']['currency'] != v.get('currency'):
        out.append('due.currency')
    return out


def invoice_warnings(v, sig, held, known):
    out = []
    accounts = list(dict.fromkeys(norm_account(a) for a in v['accounts']))
    if held is None:
        if accounts:
            out.append('invoice-no-file-held')
    else:
        have = {norm_account(i) for i in held['ibans']}
        out += ['invoice-iban-not-in-file' for a in accounts if a not in have]
        vat = re.sub(r'\s', '', v['seller']['vatId']).upper() if 'vatId' in v['seller'] else None
        name = v['seller'].get('name')
        if (held.get('vatId') and vat and held['vatId'] != vat) or (not (held.get('vatId') and vat) and name and held['name'] != name):
            out.append('invoice-seller-differs')
        b = (sig or {}).get('invoice', {}).get('bix') if isinstance((sig or {}).get('invoice'), dict) else None
        if isinstance(b, str) and HEX64.fullmatch(b) and b != held['hash']:
            out.append('invoice-card-differs')
    domains = {x.split('|')[0] for x in (held or {}).get('signers', [])} | ({known.lower()} if known else set())
    signers = [s.get('domain') for s in (sig or {}).get('signatures', []) if isinstance(s, dict) and isinstance(s.get('domain'), str)]
    if domains and signers and not any(d in domains for d in signers):
        out.append('invoice-domain-differs')
    return out


def verify_invoice(sig, xml, published, today, held=None, known=None):
    """(result, reason, differs, warning codes): section 15.5."""
    try:
        v = invoice_values(xml)
    except Exception:
        v = None
    w = invoice_warnings(v, sig, held, known) if v else []
    if sig is None:
        return 'unsigned', None, [], w
    if not validate_invoice_sig(sig):
        return 'invalid', 'malformed', [], w
    judged = []
    for s in sig['signatures']:
        try:
            pub = unb64u(s['key'])
            holds = hashlib.sha256(pub).hexdigest()[:16] == s['kid'] and ed25519_verify(pub, invoice_message(sig['invoice'], s), unb64u(s['sig']))
        except Exception:
            holds = False
        judged.append(judge_signature(holds, s, published, today))
    differs = statement_differs(sig['invoice'], v) if v else []
    if any(r == 'signature-broken' for _, r in judged):
        return 'invalid', 'signature-broken', differs, w
    if any(r == 'key-revoked' for _, r in judged):
        return 'revoked', 'key-revoked', differs, w
    bad = [r for res, r in judged if res == 'invalid']
    if bad:
        return 'invalid', bad[0], differs, w
    if hashlib.sha256(xml).hexdigest() != sig['invoice']['xml']:
        return 'mismatch', 'xml-hash-differs', differs, w
    if v is None:
        return 'mismatch', 'xml-unreadable', differs, w
    if differs:
        return 'mismatch', 'values-differ', differs, w
    return ('confirmed' if any(res == 'confirmed' for res, _ in judged) else 'unknown-key'), None, differs, w


def check_invoice_vectors(I, check):
    n = 0
    read = lambda p: open(os.path.join(ROOT, p), 'rb').read()
    for smp in I['samples']:
        x = read(smp['file'])
        check(hashlib.sha256(x).hexdigest() == smp['sha256'], 'invoice %s: sha256' % smp['file'])
        check(invoice_values(x) == smp['values'], 'invoice %s: values %r' % (smp['file'], invoice_values(x)))
        n += 1
    for t in I['statements']:
        st, s = t['statement'], t['signature']
        msg = invoice_message(st, s)
        check(msg.decode('utf-8') == t['signedMessage'], 'invoice statement %s: signed message' % st['number'])
        check(ed25519_verify(unb64u(s['key']), msg, unb64u(s['sig'])), 'invoice statement %s: signature' % st['number'])
        check(not ed25519_verify(unb64u(s['key']), ('BIX1\n' + msg.decode('utf-8')[13:]).encode('utf-8'), unb64u(s['sig'])), 'invoice statement %s: the prefix separates it' % st['number'])
        smp = next(x for x in I['samples'] if x['sha256'] == st['xml'])
        mine = invoice_statement(read(smp['file']), st.get('format'), st.get('bix'))
        check(mine == st, 'invoice statement %s: made again from the XML: %r' % (st['number'], mine))
        n += 1
    for c in I['cases']:
        x = read(c['xml'])
        if 'edit' in c:
            x = x.replace(c['edit']['from'].encode('utf-8'), c['edit']['to'].encode('utf-8'), 1)
        got = verify_invoice(c.get('sig'), x, c['published'], c['today'], c.get('held'), c.get('knownDomain'))
        want = (c['result'], c.get('reason'), c['differs'], c['warnings'])
        check(got == want, 'invoice case %s: got %r, want %r' % (c['name'], got, want))
        n += 1
    return n


def main():
    with open(os.path.join(HERE, 'vectors.json'), encoding='utf-8') as f:
        vectors = json.load(f)
    bad = 0

    def check(ok, what):
        nonlocal bad
        if not ok:
            bad += 1
            print('FAIL ' + what)

    for c in vectors['cases']:
        n = c['name']
        check(canonical(c['payload']) == c['canonical'], n + ': canonical form')
        h = payload_hash(c['payload'])
        check(h == c['hash'], n + ': hash')
        check(file_name(c['payload']) == c['fileName'], n + ': file name')
        s = c['signature']
        msg = signed_message(h, s)
        check(msg.hex() == c['signedMessageHex'], n + ': signed message')
        pub = unb64u(s['key'])
        check(hashlib.sha256(pub).hexdigest()[:16] == s['kid'], n + ': key id')
        check(ed25519_verify(pub, msg, unb64u(s['sig'])), n + ': signature')
        check(not ed25519_verify(pub, msg + b'x', unb64u(s['sig'])), n + ': signature must not fit other bytes')
    with open(os.path.join(HERE, 'well-formed.json'), encoding='utf-8') as f:
        well_formed = json.load(f)['cases']
    for c in well_formed:
        n = 'well formed: ' + c['name']
        problems = validate(c['file'], c['reader'])
        if 'problem' in c:
            check(any(path == c['problem'] for path, _ in problems), n + ': must report ' + c['problem'] + ', got ' + repr(problems))
        else:
            check(problems == [], n + ': must be accepted, got ' + repr(problems))
            check(payload_hash(c['file']['payload']) == c['hash'], n + ': hash')

    # Every example is well formed for a 1.1 reader and for a 1.0 reader; listed papers match.
    examples = 0
    for d in ('unsigned', 'signed', 'tampered', 'revisions/genuine', 'revisions/forged'):
        folder = os.path.join(ROOT, 'examples', d)
        for name in sorted(os.listdir(folder)):
            with open(os.path.join(folder, name), encoding='utf-8') as f:
                file = json.load(f)
            for reader in ('1.0', '1.1'):
                check(validate(file, reader) == [], '%s/%s as a %s reader: %r' % (d, name, reader, validate(file, reader)))
            for doc in file['payload'].get('documents', []):
                papers = os.path.join(ROOT, 'examples', 'documents')
                hashes = {hashlib.sha256(open(os.path.join(papers, x), 'rb').read()).hexdigest() for x in os.listdir(papers)}
                check(doc.get('hash') in hashes, '%s/%s: no sample paper has the hash of %s' % (d, name, doc['type']))
            examples += 1

    digests = check_digest_vectors(vectors['digest'], check)
    logs = check_log_vectors(vectors['log'], check)
    invoices = check_invoice_vectors(vectors['invoice'], check)
    euids = check_euid_vectors(vectors['euid'], check)

    print('python: %d vectors, %d well-formedness cases, %d example files, %d digest cases, %d log cases, %d invoice cases, %d EUID cases, %s' % (len(vectors['cases']), len(well_formed), examples, digests, logs, invoices, euids, 'all reproduced' if not bad else '%d failures' % bad))
    return 1 if bad else 0


if __name__ == '__main__':
    sys.exit(main())
