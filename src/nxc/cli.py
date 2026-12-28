from __future__ import annotations
import argparse, getpass, sys
from .archive import create_archive, inspect_archive, extract_archive, ArchiveError
from .format import FormatError
from .crypto import CryptoError

def _password(confirm=False):
    p=getpass.getpass('NXC password: ')
    if confirm:
        q=getpass.getpass('Confirm password: ')
        if p != q: raise ArchiveError('password confirmation did not match')
    if not p: raise ArchiveError('empty passwords are not accepted by the CLI')
    return p

def main(argv=None):
    parser=argparse.ArgumentParser(prog='nxc',description='Experimental NXC encrypted archive CLI')
    sub=parser.add_subparsers(dest='command',required=True)
    c=sub.add_parser('create',help='create an encrypted .nxc archive')
    c.add_argument('archive'); c.add_argument('sources',nargs='+')
    l=sub.add_parser('list',help='authenticate and list archive metadata')
    l.add_argument('archive')
    v=sub.add_parser('verify',help='authenticate metadata and every data chunk')
    v.add_argument('archive')
    e=sub.add_parser('extract',help='safely extract an archive')
    e.add_argument('archive'); e.add_argument('destination')
    args=parser.parse_args(argv)
    try:
        password=_password(confirm=args.command=='create')
        if args.command=='create':
            out=create_archive(args.archive,args.sources,password)
            print(f'Created {out}')
        elif args.command=='list':
            m=inspect_archive(args.archive,password)
            for item in m['files']:
                suffix='/' if item['kind']=='directory' else ''
                print(f"{item['size']:>12}  {item['path']}{suffix}")
            print(f"{len(m['files'])} entries")
        elif args.command=='verify':
            m=inspect_archive(args.archive,password,verify_data=True)
            print(f"OK: authenticated {len(m['files'])} entries and all DATA chunks")
        elif args.command=='extract':
            dest=extract_archive(args.archive,args.destination,password)
            print(f'Extracted to {dest}')
        return 0
    except (ArchiveError,FormatError,CryptoError,OSError,ValueError,EOFError) as exc:
        print(f'nxc: error: {exc}',file=sys.stderr)
        return 2

if __name__=='__main__': raise SystemExit(main())
