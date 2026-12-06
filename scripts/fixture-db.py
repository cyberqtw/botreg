#!/usr/bin/env python3
"""Build the offline test registry (tests/fixtures) into a database file, for CI end-to-end runs.
Usage: scripts/fixture-db.py PATH.sqlite"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from tests.helpers import fixture_store  # noqa: E402

fixture_store(sys.argv[1]).close()
