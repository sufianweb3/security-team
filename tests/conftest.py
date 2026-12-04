import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
os.environ["SENTINEL_ROOT"] = str(ROOT)

sys.path.insert(0, str(ROOT / "scripts"))
import pytest  # noqa: E402
from materialize_fixture import materialize  # noqa: E402

materialize()  # the fake-credential fixture file is generated, not committed


@pytest.fixture
def fixture_dir():
    return ROOT / "fixtures" / "vulnapp"
