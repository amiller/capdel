import pytest


def pytest_configure(config):
    config.addinivalue_line("markers", "darwin: needs macOS sandbox-exec (skipped on every other platform)")
    config.addinivalue_line("markers", "integration: runs a real kernel confinement primitive, not just pure code")
