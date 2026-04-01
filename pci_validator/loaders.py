"""
pci_validator/loaders.py
========================
File parsers for all three input formats. Intentionally thin — all
detection and validation logic lives in validator.py.

Each loader raises a specific, actionable exception on bad input so
main.py can surface a clear error message rather than a raw traceback.
"""
from __future__ import annotations

import json
import logging
from pathlib import Path

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Security groups
# ---------------------------------------------------------------------------

def load_security_groups(path: str | Path) -> list[dict]:
    """
    Load AWS Security Groups from a JSON file.

    Accepts two forms:
      Wrapped : {"security_groups": [...], "_meta": {...}}
      Bare    : [{...}, {...}]

    Raises
    ------
    FileNotFoundError   – path does not exist
    json.JSONDecodeError – file is not valid JSON
    TypeError           – parsed content is not a list or valid wrapped object
    """
    p   = Path(path)
    raw = json.loads(p.read_text(encoding="utf-8"))

    if isinstance(raw, dict):
        sgs = raw.get("security_groups")
        if sgs is None:
            raise TypeError(
                f"{path}: expected key 'security_groups' in object. "
                f"Found keys: {list(raw.keys())}"
            )
    elif isinstance(raw, list):
        sgs = raw
    else:
        raise TypeError(
            f"{path}: expected a JSON object or array, got {type(raw).__name__}"
        )

    if not isinstance(sgs, list):
        raise TypeError(
            f"{path}: 'security_groups' must be a JSON array, got {type(sgs).__name__}"
        )

    logger.info("Loaded %d security group(s) from %s", len(sgs), path)
    return sgs


# ---------------------------------------------------------------------------
# Justification register
# ---------------------------------------------------------------------------

def load_justifications(path: str | Path) -> list[dict]:
    """
    Load the accepted-risk register from a JSON file.

    Returns an empty list when the file does not exist — the register is
    optional; its absence means no accepted risks are on file.

    Accepts two forms:
      Wrapped : {"justifications": [...]}
      Bare    : [{...}, {...}]
    """
    p = Path(path)
    if not p.exists():
        logger.warning(
            "Justification file not found at %s — proceeding with no accepted risks.", path
        )
        return []

    raw = json.loads(p.read_text(encoding="utf-8"))

    if isinstance(raw, dict):
        jtf = raw.get("justifications", [])
    elif isinstance(raw, list):
        jtf = raw
    else:
        raise TypeError(
            f"{path}: expected a JSON object or array, got {type(raw).__name__}"
        )

    logger.info("Loaded %d justification(s) from %s", len(jtf), path)
    return jtf


# ---------------------------------------------------------------------------
# Rule engine config
# ---------------------------------------------------------------------------

def load_rules_config(path: str | Path) -> dict:
    """
    Load and return the raw rule-engine configuration dict.

    Used by RuleEngine internally and exposed here so callers can inspect
    or validate the config before passing it to the validator.

    Raises
    ------
    FileNotFoundError   – path does not exist
    json.JSONDecodeError – file is not valid JSON
    """
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(
            f"Rule config not found at '{path}'. "
            "Ensure data/rules_config.json exists or pass --rules <path>."
        )
    config = json.loads(p.read_text(encoding="utf-8"))
    logger.info(
        "Loaded rule config from %s (%d rule(s))",
        path,
        len(config.get("rules", [])),
    )
    return config
