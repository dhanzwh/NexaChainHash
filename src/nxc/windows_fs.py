"""Isolated Windows handle-relative filesystem proof of concept.

This module is not yet wired into archive operations. It uses NtCreateFile
RootDirectory-relative operations, opens reparse points themselves, and
rejects them after querying attributes on the returned handle.
"""
from __future__ import annotations

import ctypes
import ntpath
import os


_FILE_LIST_DIRECTORY = 0x0001
_FILE_ADD_FILE = 0x0002
_FILE_ADD_SUBDIRECTORY = 0x0004
_FILE_TRAVERSE = 0x0020
_DELETE_CHILD = 0x0040
_FILE_READ_ATTRIBUTES = 0x0080
_FILE_WRITE_DATA = 0x0002
_FILE_WRITE_ATTRIBUTES = 0x0100
_DELETE = 0x00010000
_GENERIC_WRITE = 0x40000000
_SYNCHRONIZE = 0x00100000
_FILE_SHARE_READ = 0x00000001
_FILE_SHARE_WRITE = 0x00000002
_FILE_SHARE_DELETE = 0x00000004
_OPEN_EXISTING = 3
_FILE_ATTRIBUTE_NORMAL = 0x00000080
_FILE_ATTRIBUTE_DIRECTORY = 0x00000010
_FILE_ATTRIBUTE_REPARSE_POINT = 0x00000400
_FILE_FLAG_BACKUP_SEMANTICS = 0x02000000
_FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000
_FILE_OPEN = 1
_FILE_CREATE = 2
_FILE_DIRECTORY_FILE = 0x00000001
_FILE_NON_DIRECTORY_FILE = 0x00000040
_FILE_SYNCHRONOUS_IO_NONALERT = 0x00000020
_FILE_OPEN_REPARSE_POINT = 0x00200000
_OBJ_CASE_INSENSITIVE = 0x00000040
_FILE_ATTRIBUTE_TAG_INFO_CLASS = 9
_FILE_RENAME_INFO_CLASS = 3
_DIRECTORY_READ_ACCESS = (
    _FILE_LIST_DIRECTORY | _FILE_TRAVERSE | _FILE_READ_ATTRIBUTES | _SYNCHRONIZE
)
_DIRECTORY_ACCESS = (
    _DIRECTORY_READ_ACCESS | _FILE_ADD_FILE | _FILE_ADD_SUBDIRECTORY | _DELETE_CHILD
)
_SHARE_ACCESS = _FILE_SHARE_READ | _FILE_SHARE_WRITE | _FILE_SHARE_DELETE

_API = None


def _load_api():
    global _API
    if _API is not None:
        return _API
    if os.name != "nt":
        raise OSError("Windows handle-relative filesystem APIs are only available on Windows")

    class _UnicodeString(ctypes.Structure):
        _fields_ = [
            ("Length", ctypes.c_ushort),
            ("MaximumLength", ctypes.c_ushort),
            ("Buffer", ctypes.POINTER(ctypes.c_wchar)),
        ]

    class _ObjectAttributes(ctypes.Structure):
        _fields_ = [
            ("Length", ctypes.c_ulong),
            ("RootDirectory", ctypes.c_void_p),
            ("ObjectName", ctypes.POINTER(_UnicodeString)),
            ("Attributes", ctypes.c_ulong),
            ("SecurityDescriptor", ctypes.c_void_p),
            ("SecurityQualityOfService", ctypes.c_void_p),
        ]

    class _IoStatusUnion(ctypes.Union):
        _fields_ = [
            ("Status", ctypes.c_long),
            ("Pointer", ctypes.c_void_p),
        ]

    class _IoStatusBlock(ctypes.Structure):
        _anonymous_ = ("Value",)
        _fields_ = [
            ("Value", _IoStatusUnion),
            ("Information", ctypes.c_size_t),
        ]

    class _FileAttributeTagInfo(ctypes.Structure):
        _fields_ = [
            ("FileAttributes", ctypes.c_ulong),
            ("ReparseTag", ctypes.c_ulong),
        ]

    class _FileLinkUnion(ctypes.Union):
        _fields_ = [
            ("ReplaceIfExists", ctypes.c_ubyte),
            ("Flags", ctypes.c_uint32),
        ]

    class _FileLinkInfo(ctypes.Structure):
        _anonymous_ = ("LinkFlags",)
        _fields_ = [
            ("LinkFlags", _FileLinkUnion),
            ("RootDirectory", ctypes.c_void_p),
            ("FileNameLength", ctypes.c_uint32),
            ("FileName", ctypes.c_wchar * 1),
        ]

    class _FileDispositionInfo(ctypes.Structure):
        _fields_ = [("DeleteFile", ctypes.c_ubyte)]

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    ntdll = ctypes.WinDLL("ntdll")

    kernel32.CreateFileW.argtypes = [
        ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32,
        ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p,
    ]
    kernel32.CreateFileW.restype = ctypes.c_void_p
    kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
    kernel32.CloseHandle.restype = ctypes.c_int
    kernel32.GetFileInformationByHandleEx.argtypes = [
        ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32,
    ]
    kernel32.GetFileInformationByHandleEx.restype = ctypes.c_int
    kernel32.SetFileInformationByHandle.argtypes = [
        ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32,
    ]
    kernel32.SetFileInformationByHandle.restype = ctypes.c_int
    kernel32.WriteFile.argtypes = [
        ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_uint32), ctypes.c_void_p,
    ]
    kernel32.WriteFile.restype = ctypes.c_int
    kernel32.FlushFileBuffers.argtypes = [ctypes.c_void_p]
    kernel32.FlushFileBuffers.restype = ctypes.c_int

    ntdll.NtCreateFile.argtypes = [
        ctypes.POINTER(ctypes.c_void_p), ctypes.c_uint32,
        ctypes.POINTER(_ObjectAttributes), ctypes.POINTER(_IoStatusBlock),
        ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32,
        ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p, ctypes.c_uint32,
    ]
    ntdll.NtCreateFile.restype = ctypes.c_long
    ntdll.NtSetInformationFile.argtypes = [
        ctypes.c_void_p, ctypes.POINTER(_IoStatusBlock), ctypes.c_void_p,
        ctypes.c_uint32, ctypes.c_uint32,
    ]
    ntdll.NtSetInformationFile.restype = ctypes.c_long
    ntdll.RtlNtStatusToDosError.argtypes = [ctypes.c_long]
    ntdll.RtlNtStatusToDosError.restype = ctypes.c_uint32

    _API = {
        "kernel32": kernel32,
        "ntdll": ntdll,
        "UnicodeString": _UnicodeString,
        "ObjectAttributes": _ObjectAttributes,
        "IoStatusBlock": _IoStatusBlock,
        "FileAttributeTagInfo": _FileAttributeTagInfo,
        "FileLinkInfo": _FileLinkInfo,
        "FileDispositionInfo": _FileDispositionInfo,
    }
    return _API


def _win_error(message: str, error_code: int | None = None) -> OSError:
    if error_code is None:
        error_code = ctypes.get_last_error()
    return OSError(error_code, f"{message} (Windows error {error_code})")


def _query_attributes(handle) -> tuple[int, int]:
    api = _load_api()
    info = api["FileAttributeTagInfo"]()
    ok = api["kernel32"].GetFileInformationByHandleEx(
        handle, _FILE_ATTRIBUTE_TAG_INFO_CLASS, ctypes.byref(info), ctypes.sizeof(info)
    )
    if not ok:
        raise _win_error("unable to query opened handle attributes")
    return int(info.FileAttributes), int(info.ReparseTag)


def _validate_directory_handle(handle, context: str) -> None:
    attributes, _tag = _query_attributes(handle)
    if attributes & _FILE_ATTRIBUTE_REPARSE_POINT:
        raise OSError(f"refusing reparse-point directory: {context}")
    if not attributes & _FILE_ATTRIBUTE_DIRECTORY:
        raise NotADirectoryError(f"opened object is not a directory: {context}")


def _validate_file_handle(handle, context: str) -> None:
    attributes, _tag = _query_attributes(handle)
    if attributes & _FILE_ATTRIBUTE_REPARSE_POINT:
        raise OSError(f"refusing reparse-point file: {context}")
    if attributes & _FILE_ATTRIBUTE_DIRECTORY:
        raise IsADirectoryError(f"opened object is a directory: {context}")


def _validate_component(name: str) -> None:
    if (
        not isinstance(name, str)
        or not name
        or name in {".", ".."}
        or any(ord(char) < 32 or char in '<>:"/\\|?*' for char in name)
        or name.endswith((" ", "."))
    ):
        raise ValueError("child name must be one ordinary Windows path component")


class _OwnedHandle:
    __slots__ = ("_handle",)

    def __init__(self, handle):
        self._handle = handle.value if isinstance(handle, ctypes.c_void_p) else handle

    @property
    def value(self):
        if self._handle is None:
            raise ValueError("handle is closed")
        return self._handle

    def close(self):
        if self._handle is None:
            return
        handle, self._handle = self._handle, None
        if not _load_api()["kernel32"].CloseHandle(handle):
            raise _win_error("unable to close file handle")

    def __enter__(self):
        self.value
        return self

    def __exit__(self, _exc_type, _exc, _tb):
        self.close()


class DirectoryHandle(_OwnedHandle):
    """Owned Windows directory handle with explicit close semantics."""


class FileHandle(_OwnedHandle):
    """Owned Windows file handle with explicit close semantics."""


def _open_directory_path(path, desired_access: int) -> DirectoryHandle:
    api = _load_api()
    path = os.fspath(path)
    if not isinstance(path, str) or not path:
        raise ValueError("directory path must be a non-empty string")
    handle = api["kernel32"].CreateFileW(
        path,
        desired_access,
        _SHARE_ACCESS,
        None,
        _OPEN_EXISTING,
        _FILE_FLAG_BACKUP_SEMANTICS | _FILE_FLAG_OPEN_REPARSE_POINT,
        None,
    )
    invalid_handle = ctypes.c_void_p(-1).value
    if handle is None or handle == invalid_handle:
        raise _win_error("unable to open directory handle")
    try:
        _validate_directory_handle(handle, path)
    except Exception:
        api["kernel32"].CloseHandle(handle)
        raise
    return DirectoryHandle(handle)


def open_directory(path) -> DirectoryHandle:
    """Open an existing directory path without following a reparse point at its leaf.

    This convenience helper checks only the final component. Use
    open_directory_tree() when every ancestor must be traversed by handle.
    """
    return _open_directory_path(path, _DIRECTORY_ACCESS)


def open_directory_tree(path) -> DirectoryHandle:
    """Walk an absolute local-drive path one component at a time from its volume root.

    UNC paths and volume-GUID/device paths are deliberately rejected by this
    first proof of concept. Intermediate handles are read/traverse-only; the
    final directory handle is opened with child-creation rights.
    """
    path = os.fspath(path)
    if not isinstance(path, str) or not path:
        raise ValueError("directory path must be a non-empty string")
    normalized = path.replace("/", "\\")
    drive, tail = ntpath.splitdrive(normalized)
    valid_drive = (
        len(drive) == 2 and drive[1] == ":" and drive[0].isalpha()
    ) or (
        len(drive) == 6 and drive.startswith("\\\\?\\")
        and drive[5] == ":" and drive[4].isalpha()
    )
    if not valid_drive or not tail.startswith("\\"):
        raise ValueError("only absolute local drive-letter paths are supported")
    components_text = tail.lstrip("\\")
    components = components_text.split("\\") if components_text else []
    if components and components[-1] == "":
        components.pop()
    if any(not component for component in components):
        raise ValueError("directory path contains an empty component")

    current = _open_directory_path(drive + "\\", _DIRECTORY_READ_ACCESS)
    try:
        for index, component in enumerate(components):
            child = open_child_directory(
                current, component, writable=(index == len(components) - 1)
            )
            current.close()
            current = child
        return current
    except Exception:
        current.close()
        raise


def _open_relative(parent: DirectoryHandle, name: str, *, desired_access: int,
                   disposition: int, create_options: int, file_attributes: int,
                   is_directory: bool):
    if not isinstance(parent, DirectoryHandle):
        raise TypeError("parent must be a DirectoryHandle")
    _validate_component(name)
    api = _load_api()
    encoded_length = len(name.encode("utf-16-le"))
    name_buffer = ctypes.create_unicode_buffer(name)
    unicode_name = api["UnicodeString"](
        encoded_length,
        encoded_length + ctypes.sizeof(ctypes.c_wchar),
        ctypes.cast(name_buffer, ctypes.POINTER(ctypes.c_wchar)),
    )
    object_attributes = api["ObjectAttributes"]()
    object_attributes.Length = ctypes.sizeof(object_attributes)
    object_attributes.RootDirectory = parent.value
    object_attributes.ObjectName = ctypes.pointer(unicode_name)
    object_attributes.Attributes = _OBJ_CASE_INSENSITIVE
    io_status = api["IoStatusBlock"]()
    child_handle = ctypes.c_void_p()

    status = api["ntdll"].NtCreateFile(
        ctypes.byref(child_handle),
        desired_access,
        ctypes.byref(object_attributes),
        ctypes.byref(io_status),
        None,
        file_attributes,
        _SHARE_ACCESS,
        disposition,
        create_options | _FILE_OPEN_REPARSE_POINT | _FILE_SYNCHRONOUS_IO_NONALERT,
        None,
        0,
    )
    if status < 0:
        error_code = int(api["ntdll"].RtlNtStatusToDosError(status))
        raise _win_error(f"unable to open relative child {name!r}", error_code)
    if child_handle.value is None:
        raise OSError(f"NtCreateFile returned no handle for child {name!r}")
    try:
        if is_directory:
            _validate_directory_handle(child_handle.value, name)
        else:
            _validate_file_handle(child_handle.value, name)
    except Exception:
        api["kernel32"].CloseHandle(child_handle.value)
        raise
    return child_handle


def open_child_directory(parent: DirectoryHandle, name: str, *, writable: bool = True) -> DirectoryHandle:
    """Open one existing child directory relative to parent, rejecting reparse points."""
    handle = _open_relative(
        parent, name,
        desired_access=_DIRECTORY_ACCESS if writable else _DIRECTORY_READ_ACCESS,
        disposition=_FILE_OPEN,
        create_options=_FILE_DIRECTORY_FILE,
        file_attributes=_FILE_ATTRIBUTE_DIRECTORY,
        is_directory=True,
    )
    return DirectoryHandle(handle)


def create_child_directory(parent: DirectoryHandle, name: str) -> DirectoryHandle:
    """Create one new child directory relative to parent; fail if it exists."""
    handle = _open_relative(
        parent, name,
        desired_access=_DIRECTORY_ACCESS,
        disposition=_FILE_CREATE,
        create_options=_FILE_DIRECTORY_FILE,
        file_attributes=_FILE_ATTRIBUTE_DIRECTORY,
        is_directory=True,
    )
    return DirectoryHandle(handle)


def create_child_file(parent: DirectoryHandle, name: str) -> FileHandle:
    """Create one new regular child file relative to parent; fail if it exists."""
    handle = _open_relative(
        parent, name,
        desired_access=_GENERIC_WRITE | _FILE_READ_ATTRIBUTES | _DELETE | _SYNCHRONIZE,
        disposition=_FILE_CREATE,
        create_options=_FILE_NON_DIRECTORY_FILE,
        file_attributes=_FILE_ATTRIBUTE_NORMAL,
        is_directory=False,
    )
    return FileHandle(handle)


def write_all(file_handle: FileHandle, data) -> None:
    """Write all bytes to an open staged file handle, handling partial writes."""
    if not isinstance(file_handle, FileHandle):
        raise TypeError("file_handle must be a FileHandle")
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError("file data must be bytes-like")
    view = memoryview(data)
    if not view.contiguous:
        view = memoryview(bytes(view))
    api = _load_api()
    offset = 0
    while offset < len(view):
        chunk = bytes(view[offset:offset + 1024 * 1024])
        buffer = ctypes.create_string_buffer(chunk, len(chunk))
        written = ctypes.c_uint32()
        ok = api["kernel32"].WriteFile(
            file_handle.value,
            ctypes.cast(buffer, ctypes.c_void_p),
            len(chunk),
            ctypes.byref(written),
            None,
        )
        if not ok:
            raise _win_error("unable to write staged file data")
        if written.value == 0:
            raise OSError("WriteFile returned success without writing bytes")
        offset += written.value


def flush_file(file_handle: FileHandle) -> None:
    """Flush buffered file data to the storage device; does not flush its parent directory."""
    if not isinstance(file_handle, FileHandle):
        raise TypeError("file_handle must be a FileHandle")
    if not _load_api()["kernel32"].FlushFileBuffers(file_handle.value):
        raise _win_error("unable to flush staged file data")


def publish_file_link_in_parent(file_handle: FileHandle, name: str) -> None:
    """Create a no-overwrite NTFS hard link beside the staged file, then delete its temp name."""
    if not isinstance(file_handle, FileHandle):
        raise TypeError("file_handle must be a FileHandle")
    _validate_component(name)
    api = _load_api()
    encoded_name = name.encode("utf-16-le")
    info_type = api["FileLinkInfo"]
    name_offset = info_type.FileName.offset
    buffer = ctypes.create_string_buffer(name_offset + len(encoded_name) + 2)
    info = ctypes.cast(buffer, ctypes.POINTER(info_type)).contents
    info.ReplaceIfExists = 0
    # The new link is in the same directory as the staged source file.
    info.RootDirectory = None
    info.FileNameLength = len(encoded_name)
    ctypes.memmove(ctypes.addressof(info) + name_offset, encoded_name, len(encoded_name))

    io_status = api["IoStatusBlock"]()
    status = api["ntdll"].NtSetInformationFile(
        file_handle.value,
        ctypes.byref(io_status),
        ctypes.byref(buffer),
        ctypes.sizeof(buffer),
        72,  # FileLinkInformation
    )
    if status < 0:
        error_code = int(api["ntdll"].RtlNtStatusToDosError(status))
        raise _win_error(f"unable to publish file link as {name!r}", error_code)

    disposition = api["FileDispositionInfo"]()
    disposition.DeleteFile = 1
    ok = api["kernel32"].SetFileInformationByHandle(
        file_handle.value,
        4,  # FileDispositionInfo
        ctypes.byref(disposition),
        ctypes.sizeof(disposition),
    )
    if not ok:
        raise _win_error(
            f"file link {name!r} was published but its temporary name could not be marked for deletion"
        )
