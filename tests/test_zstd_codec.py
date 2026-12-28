import pytest

from nxc import zstd_codec


def test_zstd_round_trip_uses_declared_output_size():
    plain = (b"NXC bounded Zstandard payload " * 8192) + bytes(range(256))
    frame = zstd_codec.compress(plain)
    assert zstd_codec.decompress(frame, len(plain)) == plain


@pytest.mark.parametrize("declared_size", [0, 1, 16 * 1024 * 1024 + 1])
def test_zstd_rejects_invalid_declared_output_size(declared_size):
    frame = zstd_codec.compress(b"payload")
    with pytest.raises(zstd_codec.ZstdError):
        zstd_codec.decompress(frame, declared_size)


def test_zstd_rejects_frame_content_size_mismatch():
    frame = zstd_codec.compress(b"payload")
    with pytest.raises(zstd_codec.ZstdError, match="profile"):
        zstd_codec.decompress(frame, len(b"payload") + 1)


@pytest.mark.parametrize("suffix", [b"trailing", zstd_codec.compress(b"second frame")])
def test_zstd_rejects_trailing_bytes_and_concatenated_frames(suffix):
    frame = zstd_codec.compress(b"first frame")
    with pytest.raises(zstd_codec.ZstdError, match="concatenated frames or trailing bytes"):
        zstd_codec.decompress(frame + suffix, len(b"first frame"))


def test_zstd_rejects_empty_input():
    with pytest.raises(zstd_codec.ZstdError, match="invalid Zstandard input"):
        zstd_codec.decompress(b"", 1)

def test_zstd_rejects_truncated_frame():
    frame = zstd_codec.compress(b"truncation must be detected")
    with pytest.raises(zstd_codec.ZstdError):
        zstd_codec.decompress(frame[:-1], len(b"truncation must be detected"))



def test_zstd_rejects_window_larger_than_profile_limit():
    # Zstandard frame header: 32 MiB window, declared content size 1 byte.
    frame = bytes.fromhex("28b52ffd40780100")
    with pytest.raises(zstd_codec.ZstdError, match="profile"):
        zstd_codec.decompress(frame, 1)
