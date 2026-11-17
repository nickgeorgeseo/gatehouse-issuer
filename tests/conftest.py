import time

import pytest

from gatehouse_issuer.keys import KeyRing
from gatehouse_issuer.keys.localfile import LocalFileKeyBackend

from .support import Minter


@pytest.fixture
def minter(tmp_path):
    backend = LocalFileKeyBackend.initialise(tmp_path / "keys.json", now=int(time.time()) - 10)
    return Minter(KeyRing(backend, retain_seconds=330, publish_lead_seconds=300))
