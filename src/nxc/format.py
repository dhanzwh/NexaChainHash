"""NXC v1 candidate framing and validation helpers."""
from __future__ import annotations
import json, struct, unicodedata
from dataclasses import dataclass

MAGIC = bytes.fromhex('4e58430d0a1a0a00')
HEADER_SIZE = 140
HEADER_PREFIX_SIZE = 68
RECORD_SIZE = 76
TAG_SIZE = 16
MAX_CHUNK = 16 * 1024 * 1024
MAX_PAYLOAD = 17 * 1024 * 1024
MAX_MANIFEST = 64 * 1024 * 1024
MAX_FOOTER = 1024 * 1024
MAX_JSON_DEPTH = 64
MIN_KDF_MEMORY_KIB = 65536
MAX_KDF_MEMORY_KIB = 524288
MIN_KDF_PASSES = 2
MAX_KDF_PASSES = 10
MAX_KDF_LANES = 16
HEADER = struct.Struct('<8sHHIIHHIII16s16s24s32s16s')
RECORD = struct.Struct('<BBHQ16sIHHQQ24s')

class FormatError(Exception): pass

@dataclass
class Record:
    kind: int; flags: int; sequence: int; object_id: bytes; chunk_index: int
    compression: int; plain_length: int; payload_length: int; nonce: bytes
    offset: int; raw_header: bytes; payload_offset: int

def canonical_json(value) -> bytes:
    # The defined schemas contain only strings, safe integers, arrays, objects and null.
    # All schema keys are ASCII, matching JCS UTF-16 key order.
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':'), allow_nan=False).encode('utf-8')

def _pairs_no_duplicates(pairs):
    out = {}
    for k, v in pairs:
        if k in out: raise FormatError('duplicate JSON object key')
        out[k] = v
    return out

def _check_json_depth(raw: bytes) -> None:
    """Reject excessive JSON nesting before invoking the recursive decoder."""
    depth = 0
    in_string = False
    escaped = False
    for byte in raw:
        if in_string:
            if escaped:
                escaped = False
            elif byte == 0x5c:
                escaped = True
            elif byte == 0x22:
                in_string = False
            continue
        if byte == 0x22:
            in_string = True
        elif byte in (0x5b, 0x7b):
            depth += 1
            if depth > MAX_JSON_DEPTH:
                raise FormatError('JSON nesting exceeds the local depth limit')
        elif byte in (0x5d, 0x7d):
            depth -= 1


def parse_canonical_json(raw: bytes):
    if not isinstance(raw, bytes):
        raise FormatError('JSON input must be bytes')
    _check_json_depth(raw)
    try:
        value = json.loads(raw.decode('utf-8'), object_pairs_hook=_pairs_no_duplicates,
                           parse_constant=lambda _: (_ for _ in ()).throw(FormatError('invalid JSON constant')))
        encoded = canonical_json(value)
    except FormatError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError, TypeError,
            ValueError, OverflowError) as e:
        raise FormatError('invalid UTF-8 JSON') from e
    if encoded != raw: raise FormatError('JSON is not canonical')
    return value

def normalize_password(password: str) -> bytes:
    if unicodedata.unidata_version != '15.1.0':
        raise FormatError(f'Python Unicode database is {unicodedata.unidata_version}; NXC v1 requires 15.1.0')
    if any(0xD800 <= ord(c) <= 0xDFFF for c in password): raise FormatError('password contains invalid Unicode scalar input')
    return unicodedata.normalize('NFC', password).encode('utf-8')

def validate_path(path: str) -> str:
    if not isinstance(path, str) or not path or '\x00' in path: raise FormatError('empty or invalid path')
    if unicodedata.unidata_version != '15.1.0': raise FormatError('Unicode 15.1.0 data is required')
    if unicodedata.normalize('NFC', path) != path: raise FormatError('path is not NFC-normalized')
    if path.startswith('/') or path.endswith('/') or '\\' in path or ':' in path:
        raise FormatError('absolute paths, trailing separators, backslashes and colons are forbidden')
    parts = path.split('/')
    if any(p in ('', '.', '..') for p in parts): raise FormatError('unsafe path component')
    reserved = {'CON','PRN','AUX','NUL','CONIN$','CONOUT$','CLOCK$'}
    for p in parts:
        if any(ord(c) < 32 or 0x7f <= ord(c) <= 0x9f for c in p): raise FormatError('control character in path')
        if any(c in '<>:"/\\|?*' for c in p) or p.endswith((' ', '.')): raise FormatError('non-portable path component')
        stem = p.split('.', 1)[0].upper()
        if stem in reserved or stem in {f'COM{i}' for i in range(1,10)} | {f'LPT{i}' for i in range(1,10)} or (len(stem)>=4 and stem[:3] in ('COM','LPT') and stem[3:] in ('¹','²','³')):
            raise FormatError('reserved Windows device name')
        if len(p.encode('utf-8')) > 255: raise FormatError('path component exceeds 255 UTF-8 bytes')
    if len(path.encode('utf-16-le')) // 2 > 240: raise FormatError('path exceeds 240 UTF-16 code units')
    return path

def validate_path_set(paths):
    exact=set(); folded={}; parent_spellings={}; kinds={}
    for path, kind in paths:
        validate_path(path)
        if path in exact: raise FormatError('duplicate path')
        exact.add(path)
        key=unicodedata.normalize('NFC', path.casefold())
        if key in folded: raise FormatError('case-folding path collision')
        folded[key]=path
        parts=path.split('/')
        for i in range(1,len(parts)+1):
            prefix='/'.join(parts[:i]); fkey=unicodedata.normalize('NFC',prefix.casefold())
            if fkey in parent_spellings and parent_spellings[fkey] != prefix:
                raise FormatError('parent directory spelling collision')
            parent_spellings[fkey]=prefix
        kinds[key]=kind
    for path, kind in paths:
        parts=path.split('/')
        for i in range(1,len(parts)):
            pkey=unicodedata.normalize('NFC','/'.join(parts[:i]).casefold())
            if kinds.get(pkey) == 'file': raise FormatError('file is also a parent directory')

def validate_kdf_params(memory_kib, passes, lanes):
    if any(type(value) is not int for value in (memory_kib, passes, lanes)):
        raise FormatError('KDF parameters must be integers')
    if not MIN_KDF_MEMORY_KIB <= memory_kib <= MAX_KDF_MEMORY_KIB:
        raise FormatError('KDF memory is outside local safety limits')
    if not MIN_KDF_PASSES <= passes <= MAX_KDF_PASSES:
        raise FormatError('KDF passes are outside local safety limits')
    if not 1 <= lanes <= MAX_KDF_LANES:
        raise FormatError('KDF lanes are outside local safety limits')

def pack_header(memory_kib, passes, lanes, salt, archive_id, nonce, wrapped):
    validate_kdf_params(memory_kib, passes, lanes)
    fields = ((salt, 16), (archive_id, 16), (nonce, 24), (wrapped, 48))
    if any(not isinstance(value, (bytes, bytearray, memoryview)) for value, _ in fields):
        raise FormatError('header salt, archive ID, nonce, and wrapped key must be bytes-like')
    if any(len(value) != expected for value, expected in fields):
        raise FormatError('invalid header salt, archive ID, nonce, or wrapped key length')
    salt, archive_id, nonce, wrapped = (bytes(value) for value, _ in fields)
    try:
        raw = HEADER.pack(MAGIC, 1, 0, HEADER_SIZE, 0, 1, 1,
                          memory_kib, passes, lanes, salt, archive_id, nonce,
                          wrapped[:32], wrapped[32:])
    except (struct.error, OverflowError, TypeError, ValueError) as exc:
        raise FormatError('header field is outside its binary representation') from exc
    unpack_header(raw)
    return raw

def unpack_header(raw: bytes):
    if len(raw) != HEADER_SIZE: raise FormatError('truncated NXC header')
    magic,major,minor,hsize,flags,suite,kdf,memory,passes,lanes,salt,aid,nonce,ct,tag=HEADER.unpack(raw)
    if magic != MAGIC or major != 1 or minor != 0 or hsize != HEADER_SIZE or flags != 0 or suite != 1 or kdf != 1:
        raise FormatError('unsupported or malformed NXC header')
    validate_kdf_params(memory, passes, lanes)
    return {'raw':raw,'prefix':raw[:68],'memory':memory,'passes':passes,'lanes':lanes,'salt':salt,'archive_id':aid,'nonce':nonce,'wrapped':ct+tag}

def pack_record(kind, sequence, object_id, chunk_index, compression, plain_length, payload_length, nonce):
    integer_fields = (kind, sequence, chunk_index, compression, plain_length, payload_length)
    if any(type(value) is not int for value in integer_fields):
        raise FormatError('record fields must be integers')
    if not isinstance(object_id, (bytes, bytearray, memoryview)) or not isinstance(nonce, (bytes, bytearray, memoryview)):
        raise FormatError('record object ID and nonce must be bytes-like')
    try:
        raw = RECORD.pack(kind, 0, 0, sequence, bytes(object_id), chunk_index,
                          compression, 0, plain_length, payload_length, bytes(nonce))
    except (struct.error, OverflowError, TypeError, ValueError) as exc:
        raise FormatError('record field is outside its binary representation') from exc
    # Keep writer-side validation identical to the parser's structural rules.
    unpack_record(raw, 0, RECORD_SIZE)
    return raw

def unpack_record(raw: bytes, offset: int, payload_offset: int):
    if len(raw) != RECORD_SIZE: raise FormatError('truncated record header')
    kind,flags,res1,seq,oid,index,codec,res2,plain,payload,nonce=RECORD.unpack(raw)
    if flags or res1 or res2: raise FormatError('nonzero reserved record field')
    if kind not in (1,2,3): raise FormatError('unknown record type')
    if kind == 1:
        if oid == bytes(16) or codec not in (0,1) or not 1 <= plain <= MAX_CHUNK or not 1 <= payload <= MAX_PAYLOAD:
            raise FormatError('invalid DATA record fields')
        if codec == 0 and payload != plain: raise FormatError('stored DATA length mismatch')
        if codec == 1 and payload >= plain: raise FormatError('compressed DATA payload must be smaller than plaintext')
    else:
        limit=MAX_MANIFEST if kind == 2 else MAX_FOOTER
        if oid != bytes(16) or index or codec or plain or not 1 <= payload <= limit:
            raise FormatError('invalid metadata record fields')
    return Record(kind,flags,seq,oid,index,codec,plain,payload,nonce,offset,raw,payload_offset)
