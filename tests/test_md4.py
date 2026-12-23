import pytest

from ad_replay.md4 import md4


@pytest.mark.parametrize(
    "msg, hexdigest",
    [
        (b"", "31d6cfe0d16ae931b73c59d7e0c089c0"),
        (b"a", "bde52cb31de33e46245e05fbdbd6fb24"),
        (b"abc", "a448017aaf21d8525fc10ae87aa6729d"),
        (b"message digest", "d9130a8164549fe818874806e1c7014b"),
        (b"abcdefghijklmnopqrstuvwxyz", "d79e1c308aa5bbcdeea8ed63df412da9"),
    ],
)
def test_md4_rfc1320_vectors(msg, hexdigest):
    assert md4(msg).hex() == hexdigest


def test_md4_returns_16_bytes():
    assert len(md4(b"anything")) == 16
