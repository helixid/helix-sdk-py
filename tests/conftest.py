# Copyright 2026 DgVerse LLP
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#    http://www.apache.org/licenses/LICENSE-2.0
"""The gate sends audit by itself when HELIX_API_KEY is set: never from a test
run with a developer's own key. Every test starts with the three variables
the gate's audit reads set to empty (the twin of the ``env`` block in
mcp-middleware's vitest.config.ts); a test that needs one sets it itself, or
passes ``env=`` to the gate."""

from __future__ import annotations

import pytest


@pytest.fixture(autouse=True)
def _no_gate_audit_from_the_developers_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("HELIX_API_KEY", "HELIX_API_URL", "DEFAULT_HELIX_API_URL"):
        monkeypatch.setenv(name, "")
