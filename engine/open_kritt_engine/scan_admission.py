"""Opt-in admission of queued scans into free concurrent-scan slots.

A scan launched with the ``queue`` policy normally waits until no scan is
active, so queued scans run strictly one after another whatever
``ENGINE_MAX_CONCURRENT_SCANS`` says. With ``ENGINE_QUEUED_SCANS_FILL_SLOTS=true``
queued scans also fill free slots, oldest first and after every waiting
``pending`` scan. The default keeps the original behavior.
"""

from __future__ import annotations

from typing import Any

from .runtime_config import runtime_bool

QUEUED_SCANS_FILL_SLOTS_SETTING = "ENGINE_QUEUED_SCANS_FILL_SLOTS"


def queued_scans_fill_slots(data_dir: str | None) -> bool:
    return runtime_bool(QUEUED_SCANS_FILL_SLOTS_SETTING, False, data_dir=data_dir)


def claim_scan_options(data_dir: str | None) -> dict[str, Any]:
    """Extra ``claim_scans`` keyword arguments; empty unless the setting is on."""

    return {"queued_scans_fill_slots": True} if queued_scans_fill_slots(data_dir) else {}
