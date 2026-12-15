import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from phishlab import dkimcheck, generate_samples          # noqa: E402
from phishlab.analyze import analyze                      # noqa: E402
from phishlab.parser import parse_eml                     # noqa: E402


@pytest.fixture(scope="session")
def samples_dir(tmp_path_factory):
    d = tmp_path_factory.mktemp("samples")
    generate_samples.write_samples(d)
    return d


@pytest.fixture(scope="session")
def dkim_dir(tmp_path_factory):
    d = tmp_path_factory.mktemp("dkim")
    dkimcheck.make_demo(d)
    return d


@pytest.fixture(scope="session")
def parsed(samples_dir):
    return {f.stem: parse_eml(f) for f in sorted(samples_dir.glob("*.eml"))}


@pytest.fixture(scope="session")
def analyses(parsed):
    return {k: analyze(v) for k, v in parsed.items()}


def rule_ids(analysis):
    return {f.rule_id for f in analysis.findings}
