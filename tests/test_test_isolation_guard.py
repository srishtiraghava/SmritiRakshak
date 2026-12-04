"""M3 regression: instance-level patches on the shared memory_service must be caught.

The conftest guard ``_memory_service_singleton_has_no_instance_patches`` fails
any test that leaves a callable in the singleton's instance __dict__ (which is
exactly what monkeypatch.setattr on the instance leaves behind on teardown).
"""

from __future__ import annotations

from app.services import memory_service as memory_service_module
from app.services.memory_service import MemoryService


def test_singleton_starts_without_instance_attributes():
    assert not [k for k, v in vars(memory_service_module.memory_service).items() if callable(v)]


def test_class_level_patch_is_visible_through_singleton(monkeypatch):
    sentinel = object()
    monkeypatch.setattr(MemoryService, "review_quarantined_memory", lambda self, **k: sentinel)
    assert memory_service_module.memory_service.review_quarantined_memory() is sentinel


def test_monkeypatch_instance_restore_leaves_shadowing_attribute():
    """Documents the pytest behaviour that caused the order-dependent DB failures."""
    import pytest

    mp = pytest.MonkeyPatch()
    mp.setattr(memory_service_module.memory_service, "review_quarantined_memory", lambda **k: None)
    mp.undo()
    try:
        assert "review_quarantined_memory" in vars(memory_service_module.memory_service)
    finally:
        del memory_service_module.memory_service.review_quarantined_memory
