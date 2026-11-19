import copy
import pytest
from vpclens.demo import build_demo_snapshot


@pytest.fixture
def demo():
    return copy.deepcopy(build_demo_snapshot())
