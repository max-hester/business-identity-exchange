#!/usr/bin/env python3
"""A second implementation of the BIX 1.0 and 1.1 core, in plain Python with no packages.

It recomputes the canonical form, the content hash, the default file name and the signed
message of every case in vectors.json, and checks every signature with the Ed25519 reference
code of RFC 8032. It also checks well-formedness by the published JSON Schemas
(spec/bix-1.0.schema.json, spec/bix-1.1.schema.json) and the rules a schema cannot say, as a
1.0 reader and as a 1.1 reader. It also implements the DNS digest record of section 13
(normalisation, scrypt digest, record parser, check) and reproduces its vectors. If this file
and the TypeScript tool agree, the spec can be implemented twice.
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

    print('python: %d vectors, %d well-formedness cases, %d example files, %d digest cases, %s' % (len(vectors['cases']), len(well_formed), examples, digests, 'all reproduced' if not bad else '%d failures' % bad))
    return 1 if bad else 0


if __name__ == '__main__':
    sys.exit(main())
