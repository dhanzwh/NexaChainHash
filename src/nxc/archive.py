from __future__ import annotations
import os, secrets, stat, tempfile
from pathlib import Path
from .crypto import argon2id, hkdf_sha512, aead_encrypt, aead_decrypt
from .format import (HEADER_SIZE, RECORD_SIZE, TAG_SIZE, MAX_CHUNK, MAX_PAYLOAD, MAX_MANIFEST,
                     FormatError, pack_header, unpack_header, pack_record, unpack_record,
                     canonical_json, parse_canonical_json, validate_path_set, normalize_password,
                     validate_kdf_params)
from . import zstd_codec

KDF_MEMORY=262144; KDF_PASSES=3; KDF_LANES=4; CHUNK_SIZE=4*1024*1024
MAX_LOCAL_EXTRACT_BYTES=1 << 40
MAX_LOCAL_RECORDS=262_144
MAX_LOCAL_ENTRIES=250_000

class ArchiveError(Exception): pass

def _keys(master, aid):
    return (hkdf_sha512(master,aid,b'NXC-v1/data'), hkdf_sha512(master,aid,b'NXC-v1/manifest'), hkdf_sha512(master,aid,b'NXC-v1/footer'))

def _write_record(f, header_prefix, key, kind, seq, oid, idx, codec, plain_len, payload):
    nonce=secrets.token_bytes(24)
    rh=pack_record(kind,seq,oid,idx,codec,plain_len,len(payload),nonce)
    encrypted=aead_encrypt(key,nonce,payload,header_prefix+rh)
    offset=f.tell(); f.write(rh); f.write(encrypted)
    return offset

def _stat_is_reparse_point(info):
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    return stat.S_ISLNK(info.st_mode) or bool(getattr(info, "st_file_attributes", 0) & reparse_flag)



def _fsync_directory(directory_fd, description):
    """Persist directory-entry or directory-metadata changes where supported."""
    try:
        os.fsync(directory_fd)
    except OSError as exc:
        raise ArchiveError(f"unable to confirm {description} durability: {exc}") from exc



def _open_existing_absolute_directory(path):
    if not hasattr(os, "O_NOFOLLOW") or not hasattr(os, "O_DIRECTORY"):
        raise ArchiveError("platform lacks no-follow directory operations")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    current = os.open(os.path.sep, flags)
    try:
        for part in path.parts[1:]:
            child = os.open(part, flags, dir_fd=current)
            os.close(current)
            current = child
        return current
    except OSError as exc:
        os.close(current)
        raise ArchiveError(f"output parent is missing or contains a symlink/non-directory: {exc}") from exc


def _append_input_entry(entries, entry):
    if len(entries) >= MAX_LOCAL_ENTRIES:
        raise ArchiveError("local file-count limit exceeded")
    entries.append(entry)


def _source_identity(info):
    change_time = info.st_ctime_ns if os.name == "posix" else 0
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, change_time, info.st_mode)


def _walk_posix_directory(root_name, root_path, entries):
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    try:
        root_fd = os.open(root_path, flags)
    except OSError as exc:
        raise ArchiveError(f"unable to open source directory safely: {root_path}") from exc
    try:
        root_info = os.fstat(root_fd)
        path_info = root_path.lstat()
        if not stat.S_ISDIR(root_info.st_mode) or _source_identity(root_info) != _source_identity(path_info):
            raise ArchiveError(f"input changed during archive enumeration: {root_path}")
        _append_input_entry(entries, (root_name, root_path, "directory", _source_identity(root_info)))

        def visit(directory_fd, relative):
            try:
                with os.scandir(directory_fd) as scan:
                    for entry in scan:
                        name = entry.name
                        try:
                            info = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
                        except OSError as exc:
                            raise ArchiveError(f"source changed during archive enumeration: {relative / name}") from exc
                        child_relative = relative / name
                        child_path = root_path / child_relative
                        archive_path = (Path(root_name) / child_relative).as_posix()
                        identity = _source_identity(info)
                        if stat.S_ISDIR(info.st_mode):
                            try:
                                child_fd = os.open(name, flags, dir_fd=directory_fd)
                            except OSError as exc:
                                raise ArchiveError(f"source directory changed during archive enumeration: {child_path}") from exc
                            try:
                                opened = os.fstat(child_fd)
                                if _source_identity(opened) != identity:
                                    raise ArchiveError(f"source directory changed during archive enumeration: {child_path}")
                                _append_input_entry(entries, (archive_path, child_path, "directory", identity))
                                visit(child_fd, child_relative)
                            finally:
                                os.close(child_fd)
                        elif stat.S_ISREG(info.st_mode):
                            _append_input_entry(entries, (archive_path, child_path, "file", identity))
                        else:
                            raise ArchiveError("special files and symlinks are not supported")
            except OSError as exc:
                raise ArchiveError(f"unable to enumerate source directory: {relative}") from exc

        visit(root_fd, Path())
    finally:
        os.close(root_fd)


def _walk_inputs(sources):
    entries=[]; seen=set()
    for source in sources:
        p=Path(source).expanduser().absolute()
        try:
            info=p.lstat()
        except FileNotFoundError:
            raise ArchiveError(f'input does not exist: {p}') from None
        if _stat_is_reparse_point(info):
            raise ArchiveError('symlinks are not supported')
        root_name=p.name
        if stat.S_ISREG(info.st_mode):
            _append_input_entry(entries, (root_name,p,'file',_source_identity(info)))
        elif stat.S_ISDIR(info.st_mode):
            if os.name == "posix":
                _walk_posix_directory(root_name, p, entries)
            else:
                _append_input_entry(entries, (root_name,p,'directory',_source_identity(info)))
                for base, dirs, files in os.walk(p, topdown=True, followlinks=False):
                    basep=Path(base)
                    for d in list(dirs):
                        dp=basep/d
                        dinfo=dp.lstat()
                        if _stat_is_reparse_point(dinfo) or not stat.S_ISDIR(dinfo.st_mode):
                            raise ArchiveError('symlinks and special files are not supported')
                        rel=(Path(root_name)/dp.relative_to(p)).as_posix()
                        _append_input_entry(entries, (rel,dp,'directory',_source_identity(dinfo)))
                    for name in files:
                        fp=basep/name
                        finfo=fp.lstat()
                        if _stat_is_reparse_point(finfo) or not stat.S_ISREG(finfo.st_mode):
                            raise ArchiveError('special files and symlinks are not supported')
                        rel=(Path(root_name)/fp.relative_to(p)).as_posix()
                        _append_input_entry(entries, (rel,fp,'file',_source_identity(finfo)))
        else:
            raise ArchiveError('only regular files and directories are supported')
    for path,_,kind,_ in entries:
        if path in seen: raise ArchiveError(f'duplicate input path: {path}')
        seen.add(path)
    validate_path_set([(x[0],x[2]) for x in entries])
    return sorted(entries,key=lambda x:x[0].encode('utf-8'))


def _validate_input_limits(entries):
    if len(entries) > MAX_LOCAL_ENTRIES:
        raise ArchiveError("local file-count limit exceeded")
    total_size = 0
    estimated_records = 0
    for _, _, kind, identity in entries:
        if kind != "file":
            continue
        size = identity[2]
        total_size += size
        estimated_records += (size + CHUNK_SIZE - 1) // CHUNK_SIZE
        if total_size > MAX_LOCAL_EXTRACT_BYTES:
            raise ArchiveError("input exceeds the local 1 TiB archive budget")
        if estimated_records > MAX_LOCAL_RECORDS:
            raise ArchiveError("input exceeds the local DATA record-count limit")


def _open_source_file(src, expected_identity):
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
    if os.name == "posix":
        if not hasattr(os, "O_NOFOLLOW"):
            raise ArchiveError("platform lacks no-follow source-file opens")
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(src, flags)
    except OSError as exc:
        raise ArchiveError(f"unable to open source file safely: {src}") from exc
    try:
        opened = os.fstat(fd)
        if not stat.S_ISREG(opened.st_mode) or _source_identity(opened) != expected_identity:
            raise ArchiveError(f"input changed during archive creation: {src}")
        return os.fdopen(fd, "rb")
    except Exception:
        os.close(fd)
        raise

def create_archive(output, sources, password: str, kdf_profile=(KDF_MEMORY,KDF_PASSES,KDF_LANES)):
    memory_kib, passes, lanes = kdf_profile
    try:
        validate_kdf_params(memory_kib, passes, lanes)
    except FormatError as exc:
        raise ArchiveError(f"unsafe KDF profile: {exc}") from exc
    out=Path(output).expanduser().absolute()
    if out.exists(): raise ArchiveError('output already exists; refusing to overwrite')
    if not out.parent.is_dir(): raise ArchiveError('output parent directory does not exist')
    if os.name == "nt":
        for component in (out.parent, *out.parent.parents):
            if _is_reparse_point(component):
                raise ArchiveError("output parent contains a symlink or reparse point")
            if component.exists() and not component.is_dir():
                raise ArchiveError("output parent contains a non-directory")
    entries=_walk_inputs(sources)
    if not entries: raise ArchiveError('no input files')
    _validate_input_limits(entries)
    pw=bytearray(normalize_password(password))
    master=bytearray(secrets.token_bytes(32)); salt=secrets.token_bytes(16); aid=secrets.token_bytes(16); wrap_nonce=secrets.token_bytes(24)
    parent_fd=None; tmp_name=None; tmp_path=None; fd=None; tmp_created=False; published=False; parent_identity=None
    try:
        if os.name == "posix":
            parent_fd=_open_existing_absolute_directory(out.parent)
            _fsync_directory(parent_fd, "archive output parent before creation")
            parent_stat=os.fstat(parent_fd)
            parent_identity=(parent_stat.st_dev,parent_stat.st_ino)
            try:
                os.stat(out.name, dir_fd=parent_fd, follow_symlinks=False)
            except FileNotFoundError:
                pass
            else:
                raise ArchiveError('output already exists; refusing to overwrite')
            flags=os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
            for _ in range(16):
                tmp_name=f".nxc-{secrets.token_hex(12)}.tmp"
                try:
                    fd=os.open(tmp_name, flags, 0o600, dir_fd=parent_fd)
                    tmp_created=True
                    break
                except FileExistsError:
                    continue
            if fd is None:
                raise ArchiveError("unable to allocate a unique temporary archive name")
        else:
            if out.exists(): raise ArchiveError('output already exists; refusing to overwrite')
            if not out.parent.is_dir(): raise ArchiveError('output parent directory does not exist')
            fd,tmp_path=tempfile.mkstemp(prefix='.nxc-',suffix='.tmp',dir=out.parent)

        with os.fdopen(fd,'w+b') as f:
            fd=None
            prefix=pack_header(memory_kib,passes,lanes,salt,aid,wrap_nonce,bytes(48))[:68]
            kek=argon2id(bytes(pw),salt,memory_kib,passes,lanes)
            wrapped=aead_encrypt(bytes(kek),wrap_nonce,bytes(master),prefix)
            header=pack_header(memory_kib,passes,lanes,salt,aid,wrap_nonce,wrapped)
            f.write(header)
            data_key,manifest_key,footer_key=_keys(bytes(master),aid)
            manifest_files=[]; seq=0; total_bytes_read=0
            for path,src,kind,source_identity in entries:
                st=src.lstat(); oid=secrets.token_bytes(16)
                item={'id':oid.hex(),'path':path,'kind':kind,'size':str(st.st_size if kind=='file' else 0),
                      'mtime_ns':str(st.st_mtime_ns) if hasattr(st,'st_mtime_ns') else None,
                      'mode':stat.S_IMODE(st.st_mode) & 0o777,'chunks':[]}
                if kind=='file':
                    bytes_read=0
                    with _open_source_file(src, source_identity) as inp:
                        index=0
                        while True:
                            plain=inp.read(CHUNK_SIZE)
                            if not plain:
                                after=os.fstat(inp.fileno())
                                break
                            bytes_read += len(plain)
                            total_bytes_read += len(plain)
                            if total_bytes_read > MAX_LOCAL_EXTRACT_BYTES:
                                raise ArchiveError('input exceeds the local 1 TiB archive budget')
                            if seq >= MAX_LOCAL_RECORDS:
                                raise ArchiveError('input exceeds the local DATA record-count limit')
                            compressed=zstd_codec.compress(plain,3)
                            if len(compressed) <= MAX_PAYLOAD and len(compressed) < len(plain):
                                codec=1; payload=compressed
                            else: codec=0; payload=plain
                            offset=_write_record(f,header[:68],data_key,1,seq,oid,index,codec,len(plain),payload)
                            item['chunks'].append({'sequence':str(seq),'index':index,'offset':str(offset),'plain_length':str(len(plain))})
                            seq+=1; index+=1
                    try:
                        current=src.lstat()
                    except FileNotFoundError:
                        raise ArchiveError(f'input changed while being archived: {src}') from None
                    if (bytes_read != st.st_size or
                            _source_identity(after) != source_identity or
                            _source_identity(current) != source_identity):
                        raise ArchiveError(f'input changed while being archived: {src}')
                manifest_files.append(item)
            manifest={'schema':1,'archive_id':aid.hex(),'files':manifest_files}
            manifest_raw=canonical_json(manifest)
            if len(manifest_raw)>MAX_MANIFEST: raise ArchiveError('manifest exceeds 64 MiB')
            manifest_offset=_write_record(f,header[:68],manifest_key,2,seq,bytes(16),0,0,0,manifest_raw)
            footer={'schema':1,'data_record_count':str(seq),'manifest_sequence':str(seq),
                    'manifest_offset':str(manifest_offset),'total_record_count':str(seq+2)}
            footer_raw=canonical_json(footer)
            _write_record(f,header[:68],footer_key,3,seq+1,bytes(16),0,0,0,footer_raw)
            f.flush(); os.fsync(f.fileno())
        if os.name == "posix":
            os.link(tmp_name,out.name,src_dir_fd=parent_fd,dst_dir_fd=parent_fd,follow_symlinks=False)
            published=True
            os.unlink(tmp_name,dir_fd=parent_fd)
            tmp_name=None
            _fsync_directory(parent_fd, "archive output parent after publication")
            try:
                current_parent=out.parent.lstat()
                current_identity=(current_parent.st_dev,current_parent.st_ino)
            except OSError:
                current_identity=None
            if current_identity != parent_identity:
                os.unlink(out.name,dir_fd=parent_fd)
                published=False
                raise ArchiveError('output parent changed during archive creation')
        else:
            os.link(tmp_path,out)
            os.unlink(tmp_path)
            tmp_path=None
        return out

    except Exception:
        if fd is not None:
            try: os.close(fd)
            except OSError: pass
        if parent_fd is not None and published:
            try:
                os.unlink(out.name,dir_fd=parent_fd)
                _fsync_directory(parent_fd, "archive output parent after failed-publication cleanup")
            except Exception:
                pass
        if parent_fd is not None and tmp_name is not None and tmp_created:
            try: os.unlink(tmp_name,dir_fd=parent_fd)
            except OSError: pass
        if tmp_path is not None:
            try: os.unlink(tmp_path)
            except OSError: pass
        raise
    finally:
        if parent_fd is not None:
            os.close(parent_fd)
        for secret in (pw,master):
            for i in range(len(secret)): secret[i]=0
        if 'kek' in locals():
            for i in range(len(kek)): kek[i]=0


def _accumulate_data_budget(total_plain, total_payload, record):
    total_plain += record.plain_length
    total_payload += record.payload_length
    if total_plain > MAX_LOCAL_EXTRACT_BYTES or total_payload > MAX_LOCAL_EXTRACT_BYTES:
        raise ArchiveError("DATA records exceed the local 1 TiB aggregate byte budget")
    return total_plain, total_payload

def _scan(path, password: str):
    f=open(path,'rb')
    try:
        raw=f.read(HEADER_SIZE); h=unpack_header(raw)
        pw=bytearray(normalize_password(password)); kek=argon2id(bytes(pw),h['salt'],h['memory'],h['passes'],h['lanes'])
        try: master=bytearray(aead_decrypt(bytes(kek),h['nonce'],h['wrapped'],h['prefix']))
        except Exception as e: raise ArchiveError('incorrect password or damaged archive') from e
        finally:
            for i in range(len(kek)): kek[i]=0
            for i in range(len(pw)): pw[i]=0
        data_key,manifest_key,footer_key=_keys(bytes(master),h['archive_id'])
        for i in range(len(master)): master[i]=0
        records=[]; expected=0; total_data_plain=0; total_data_payload=0; manifest_rec=None; footer_rec=None; nonces={1:set(),2:set(),3:set()}
        while True:
            offset=f.tell(); rh=f.read(RECORD_SIZE)
            if not rh: break
            if len(rh)!=RECORD_SIZE: raise ArchiveError('truncated record header')
            rec=unpack_record(rh,offset,f.tell())
            if rec.sequence != expected: raise ArchiveError('non-contiguous record sequence')
            expected+=1
            if rec.nonce in nonces[rec.kind]: raise ArchiveError('duplicate nonce under record key')
            nonces[rec.kind].add(rec.nonce)
            if len(nonces[rec.kind]) > MAX_LOCAL_RECORDS: raise ArchiveError('local record-count limit exceeded')
            if rec.kind==1:
                if manifest_rec or footer_rec: raise ArchiveError('DATA record after metadata')
                total_data_plain,total_data_payload=_accumulate_data_budget(total_data_plain,total_data_payload,rec)
                records.append(rec)
            elif rec.kind==2:
                if manifest_rec or footer_rec: raise ArchiveError('duplicate or misplaced MANIFEST')
                manifest_rec=rec
            else:
                if not manifest_rec or footer_rec: raise ArchiveError('FOOTER must immediately follow MANIFEST')
                footer_rec=rec
            f.seek(rec.payload_length+TAG_SIZE,1)
            if f.tell()>os.fstat(f.fileno()).st_size: raise ArchiveError('truncated record payload')
            if rec.kind==3 and f.tell()!=os.fstat(f.fileno()).st_size: raise ArchiveError('trailing bytes after FOOTER')
        if not manifest_rec or not footer_rec: raise ArchiveError('archive is incomplete: MANIFEST or FOOTER missing')
        if footer_rec.sequence != len(records)+1 or manifest_rec.sequence != len(records): raise ArchiveError('metadata sequence mismatch')
        def decrypt_record(rec,key):
            f.seek(rec.payload_offset); encrypted=f.read(rec.payload_length+TAG_SIZE)
            if len(encrypted)!=rec.payload_length+TAG_SIZE: raise ArchiveError('truncated encrypted record')
            try: return aead_decrypt(key,rec.nonce,encrypted,h['prefix']+rec.raw_header)
            except Exception as e: raise ArchiveError('incorrect password or damaged archive') from e
        manifest_raw=decrypt_record(manifest_rec,manifest_key)
        footer_raw=decrypt_record(footer_rec,footer_key)
        manifest=parse_canonical_json(manifest_raw); footer=parse_canonical_json(footer_raw)
        _validate_manifest(manifest,h['archive_id'],records)
        expected_footer={'schema':1,'data_record_count':str(len(records)),'manifest_sequence':str(len(records)),
                         'manifest_offset':str(manifest_rec.offset),'total_record_count':str(len(records)+2)}
        if not isinstance(footer,dict) or set(footer)!=set(expected_footer) or type(footer.get('schema')) is not int or footer != expected_footer:
            raise ArchiveError('FOOTER fields do not match scanned archive')
        return f,h,manifest,records,data_key
    except Exception:
        f.close(); raise

def _validate_manifest(m, aid, records):
    if not isinstance(m,dict) or set(m)!={'schema','archive_id','files'} or type(m['schema']) is not int or m['schema'] != 1 or m['archive_id'] != aid.hex() or not isinstance(m['files'],list):
        raise ArchiveError('invalid MANIFEST schema')
    if len(m['files'])>MAX_LOCAL_ENTRIES: raise ArchiveError('file-count limit exceeded')
    paths=[]; ids=set(); referenced=set(); record_by_seq={r.sequence:r for r in records}
    prev=None; aggregate_size=0
    for item in m['files']:
        if not isinstance(item,dict) or set(item)!={'id','path','kind','size','mtime_ns','mode','chunks'}: raise ArchiveError('invalid file entry schema')
        oid=item['id']; path=item['path']; kind=item['kind']; chunks=item['chunks']
        if not isinstance(oid,str) or len(oid)!=32 or oid.lower()!=oid: raise ArchiveError('invalid file ID')
        try: ob=bytes.fromhex(oid)
        except ValueError as e: raise ArchiveError('invalid file ID') from e
        if len(ob)!=16 or ob==bytes(16) or ob in ids: raise ArchiveError('duplicate or zero file ID')
        ids.add(ob)
        if kind not in ('file','directory') or not isinstance(chunks,list): raise ArchiveError('invalid file kind or chunks')
        if not isinstance(item['size'],str) or not item['size'].isascii() or not item['size'].isdigit() or len(item['size']) > 20 or (len(item['size'])>1 and item['size'][0]=='0'): raise ArchiveError('invalid file size')
        size=int(item['size'])
        if size>2**64-1: raise ArchiveError('file size overflow')
        aggregate_size += size
        if aggregate_size > MAX_LOCAL_EXTRACT_BYTES: raise ArchiveError('archive exceeds the local 1 TiB extraction budget')
        if item['mtime_ns'] is not None and (not isinstance(item['mtime_ns'],str) or not item['mtime_ns'].isascii() or len(item['mtime_ns']) > 20 or not _signed_decimal(item['mtime_ns'])): raise ArchiveError('invalid mtime')
        mode=item['mode']
        if mode is not None and (not isinstance(mode,int) or isinstance(mode,bool) or not 0<=mode<=0o777): raise ArchiveError('invalid mode')
        if not isinstance(path,str): raise ArchiveError('invalid path')
        paths.append((path,kind))
        encoded=path.encode('utf-8')
        if prev is not None and encoded<=prev: raise ArchiveError('manifest paths are not bytewise sorted')
        prev=encoded
        if kind=='directory' and (size!=0 or chunks): raise ArchiveError('directory must have zero size and no chunks')
        if kind=='file' and ((size==0 and chunks) or (size>0 and not chunks)): raise ArchiveError('empty/non-empty file chunk mismatch')
        total=0
        for ix,ch in enumerate(chunks):
            if not isinstance(ch,dict) or set(ch)!={'sequence','index','offset','plain_length'}: raise ArchiveError('invalid chunk descriptor')
            limits={'sequence':20,'offset':20,'plain_length':8}
            for field, max_digits in limits.items():
                value=ch[field]
                if not isinstance(value,str) or not value.isascii() or not value.isdigit() or len(value)>max_digits or (len(value)>1 and value[0]=='0'):
                    raise ArchiveError(f'invalid chunk {field}')
            seq=int(ch['sequence']); offset=int(ch['offset']); plen=int(ch['plain_length'])
            if seq>2**64-1 or offset>2**64-1: raise ArchiveError('chunk sequence or offset overflow')
            if type(ch['index']) is not int or ch['index'] != ix or not 0<=ch['index']<=0xffffffff or not 1<=plen<=MAX_CHUNK: raise ArchiveError('invalid chunk index or length')
            rec=record_by_seq.get(seq)
            if rec is None or rec.offset!=offset or rec.object_id!=ob or rec.chunk_index!=ix or rec.plain_length!=plen: raise ArchiveError('chunk descriptor does not match DATA record')
            if seq in referenced: raise ArchiveError('DATA record referenced more than once')
            referenced.add(seq); total+=plen
            if total>2**64-1: raise ArchiveError('file size overflow')
        if total!=size: raise ArchiveError('chunk lengths do not equal file size')
    try: validate_path_set(paths)
    except FormatError as e: raise ArchiveError(str(e)) from e
    if referenced != set(record_by_seq): raise ArchiveError('unreferenced DATA record')

def _signed_decimal(s):
    if s=='0': return True
    if s.startswith('-'): return len(s)>1 and s[1]!='0' and s[1:].isdigit() and -(2**63)<=int(s)<=2**63-1
    return s.isdigit() and s[0]!='0' and int(s)<=2**63-1

def inspect_archive(path,password: str,verify_data=False):
    f,h,m,records,data_key=_scan(path,password)
    try:
        if verify_data:
            for rec in records: _read_data(f,h,rec,data_key)
        return m
    finally: f.close()

def _read_data(f,h,rec,key):
    f.seek(rec.payload_offset); enc=f.read(rec.payload_length+TAG_SIZE)
    if len(enc)!=rec.payload_length+TAG_SIZE: raise ArchiveError('truncated DATA payload')
    try: compressed=aead_decrypt(key,rec.nonce,enc,h['prefix']+rec.raw_header)
    except Exception as e: raise ArchiveError('incorrect password or damaged archive') from e
    if rec.compression==0:
        if len(compressed)!=rec.plain_length: raise ArchiveError('stored chunk length mismatch')
        return compressed
    try: return zstd_codec.decompress(compressed,rec.plain_length)
    except Exception as e: raise ArchiveError(f'invalid Zstandard chunk: {e}') from e

def _dir_open_flags():
    if not hasattr(os, "O_NOFOLLOW") or not hasattr(os, "O_DIRECTORY"):
        raise ArchiveError("platform lacks no-follow directory operations")
    return os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW


def _open_absolute_directory(path):
    flags = _dir_open_flags()
    current = os.open(os.path.sep, flags)
    try:
        for part in path.parts[1:]:
            try:
                child = os.open(part, flags, dir_fd=current)
            except FileNotFoundError:
                created = False
                try:
                    os.mkdir(part, mode=0o755, dir_fd=current)
                    created = True
                except FileExistsError:
                    pass
                if created:
                    _fsync_directory(current, "destination parent after directory creation")
                child = os.open(part, flags, dir_fd=current)
            os.close(current)
            current = child
        return current
    except ArchiveError:
        os.close(current)
        raise
    except OSError as exc:
        os.close(current)
        raise ArchiveError(f"destination path contains a symlink or non-directory: {exc}") from exc


def _assert_extraction_root_identity(root, root_fd):
    """Abort when the destination path no longer names the opened root."""
    try:
        path_info = root.lstat()
        opened_info = os.fstat(root_fd)
    except OSError as exc:
        raise ArchiveError("extraction destination changed during extraction") from exc
    if (not stat.S_ISDIR(path_info.st_mode) or
            (path_info.st_dev, path_info.st_ino) !=
            (opened_info.st_dev, opened_info.st_ino)):
        raise ArchiveError("extraction destination changed during extraction")


def _open_child_directory(parent_fd, name, create):
    flags = _dir_open_flags()
    try:
        return os.open(name, flags, dir_fd=parent_fd)
    except FileNotFoundError:
        if not create:
            raise
        created = False
        try:
            os.mkdir(name, mode=0o755, dir_fd=parent_fd)
            created = True
        except FileExistsError:
            pass
        if created:
            _fsync_directory(parent_fd, "destination parent after directory creation")
        try:
            return os.open(name, flags, dir_fd=parent_fd)
        except OSError as exc:
            raise ArchiveError(f"unsafe extraction directory: {name}") from exc
    except OSError as exc:
        raise ArchiveError(f"unsafe extraction directory: {name}") from exc


def _open_relative_parent(root_fd, parts, create):
    current = os.dup(root_fd)
    try:
        for part in parts:
            child = _open_child_directory(current, part, create)
            os.close(current)
            current = child
        return current
    except Exception:
        os.close(current)
        raise


def _extract_posix(f, h, manifest, records, data_key, root):
    root_fd = _open_absolute_directory(root)
    try:
        _fsync_directory(root_fd, "extraction destination root before writing")
        _assert_extraction_root_identity(root, root_fd)
        # Existing parents are opened by handle; absent parents are created
        # beneath the already-open root, never by re-resolving an absolute path.
        for item in manifest["files"]:
            parts = item["path"].split("/")
            try:
                parent_fd = _open_relative_parent(root_fd, parts[:-1], create=False)
            except FileNotFoundError:
                # A not-yet-created parent cannot contain a pre-existing leaf.
                continue
            try:
                try:
                    os.stat(parts[-1], dir_fd=parent_fd, follow_symlinks=False)
                except FileNotFoundError:
                    pass
                else:
                    raise ArchiveError(f"refusing to overwrite existing path: {item['path']}")
            finally:
                os.close(parent_fd)
        _assert_extraction_root_identity(root, root_fd)

        for item in manifest["files"]:
            parts = item["path"].split("/")
            parent_fd = _open_relative_parent(root_fd, parts[:-1], create=True)
            try:
                leaf = parts[-1]
                if item["kind"] == "directory":
                    try:
                        os.mkdir(leaf, mode=0o755, dir_fd=parent_fd)
                    except FileExistsError as exc:
                        raise ArchiveError(f"refusing to overwrite existing path: {item['path']}") from exc
                    _fsync_directory(parent_fd, "extraction parent after directory creation")
                    _assert_extraction_root_identity(root, root_fd)
                    continue

                temp_name = f".nxc-extract-{secrets.token_hex(12)}.tmp"
                flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
                fd = os.open(temp_name, flags, 0o600, dir_fd=parent_fd)
                try:
                    with os.fdopen(fd, "wb") as out:
                        for chunk in item["chunks"]:
                            rec = records[int(chunk["sequence"])]
                            out.write(_read_data(f, h, rec, data_key))
                        out.flush()
                        if item["mode"] is not None:
                            os.fchmod(out.fileno(), item["mode"] & 0o777)
                        if item["mtime_ns"] is not None:
                            ns = int(item["mtime_ns"])
                            os.utime(out.fileno(), ns=(ns, ns))
                        os.fsync(out.fileno())
                    os.link(temp_name, leaf, src_dir_fd=parent_fd,
                            dst_dir_fd=parent_fd, follow_symlinks=False)
                finally:
                    try:
                        os.unlink(temp_name, dir_fd=parent_fd)
                    except FileNotFoundError:
                        pass
                _fsync_directory(parent_fd, "extraction parent after file publication")
            finally:
                os.close(parent_fd)
            _assert_extraction_root_identity(root, root_fd)

        directories = sorted(
            (item for item in manifest["files"] if item["kind"] == "directory"),
            key=lambda item: item["path"].count("/"), reverse=True
        )
        for item in directories:
            directory_fd = _open_relative_parent(
                root_fd, item["path"].split("/"), create=False
            )
            try:
                if item["mode"] is not None:
                    os.fchmod(directory_fd, item["mode"] & 0o777)
                if item["mtime_ns"] is not None:
                    ns = int(item["mtime_ns"])
                    os.utime(directory_fd, ns=(ns, ns))
                _fsync_directory(directory_fd, "extracted directory metadata")
            finally:
                os.close(directory_fd)
            _assert_extraction_root_identity(root, root_fd)
        _fsync_directory(root_fd, "extraction destination root after completion")
        _assert_extraction_root_identity(root, root_fd)
        return root
    finally:
        os.close(root_fd)



def _is_reparse_point(path):
    """Return whether a path is a symlink or Windows reparse point.

    This is a preflight check, not a race-free handle traversal primitive.
    """
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return False
    return _stat_is_reparse_point(info)


def _validate_destination_root(root):
    # Non-POSIX fallback only. POSIX uses anchored directory descriptors.
    for component in (root, *root.parents):
        if _is_reparse_point(component):
            raise ArchiveError('extraction destination path contains a symlink or reparse point')
        if component.exists() and not component.is_dir():
            raise ArchiveError('extraction destination path contains a non-directory')


def _extract_path_based(f, h, m, records, data_key, root):
    _validate_destination_root(root)
    root.mkdir(parents=True, exist_ok=True)
    for item in m['files']:
        target = root.joinpath(*item['path'].split('/'))
        if os.path.lexists(target):
            raise ArchiveError(f'refusing to overwrite existing path: {item["path"]}')
        parent = target.parent
        while parent != root and root in parent.parents:
            if _is_reparse_point(parent) or (parent.exists() and not parent.is_dir()):
                raise ArchiveError('unsafe extraction parent')
            parent = parent.parent
    for item in m['files']:
        target = root.joinpath(*item['path'].split('/'))
        if item['kind'] == 'directory':
            _safe_mkdirs(root, target)
            continue
        _safe_mkdirs(root, target.parent)
        fd, tmp = tempfile.mkstemp(prefix='.nxc-extract-', dir=target.parent)
        try:
            with os.fdopen(fd, 'wb') as out:
                for chunk in item['chunks']:
                    rec = records[int(chunk['sequence'])]
                    out.write(_read_data(f, h, rec, data_key))
                out.flush()
                os.fsync(out.fileno())
            os.link(tmp, target)
            os.unlink(tmp)
            if item['mode'] is not None:
                os.chmod(target, item['mode'] & 0o777)
            if item['mtime_ns'] is not None:
                ns = int(item['mtime_ns'])
                os.utime(target, ns=(ns, ns))
        except Exception:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
    for item in sorted((x for x in m['files'] if x['kind'] == 'directory'),
                       key=lambda x: x['path'].count('/'), reverse=True):
        target = root.joinpath(*item['path'].split('/'))
        if item['mode'] is not None:
            os.chmod(target, item['mode'] & 0o777)
        if item['mtime_ns'] is not None:
            ns = int(item['mtime_ns'])
            os.utime(target, ns=(ns, ns))
    return root


def extract_archive(path, destination, password: str):
    f, h, m, records, data_key = _scan(path, password)
    root = Path(os.path.abspath(Path(destination).expanduser()))
    try:
        if os.name == "posix":
            return _extract_posix(f, h, m, records, data_key, root)
        return _extract_path_based(f, h, m, records, data_key, root)
    finally:
        f.close()


def _safe_mkdirs(root, target):
    rel = target.relative_to(root)
    cur = root
    for part in rel.parts:
        cur = cur / part
        try:
            cur.mkdir()
        except FileExistsError:
            if _is_reparse_point(cur) or not cur.is_dir():
                raise ArchiveError('unsafe existing extraction path')
