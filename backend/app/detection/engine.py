"""
Detection Engine
================
Provides a rule registry and evaluation pipeline.

Connectors fetch raw cloud state; rules here evaluate that state and
produce raw finding dicts consumed by the normalization layer.

Usage:
    from app.detection.engine import evaluate_rules

    raw_findings = evaluate_rules(provider="AWS", category="STORAGE", resources=resources)
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Callable

logger = logging.getLogger(__name__)

# Type alias: a rule function receives a list of resource dicts and returns
# a list of raw finding dicts (same schema the normalizer expects).
RuleFunc = Callable[[list[dict]], list[dict]]


@dataclass
class Rule:
    """Metadata wrapper around a detection rule function."""
    rule_id:    str
    provider:   str          # "AWS" | "AZURE"
    category:   str          # "STORAGE" | "NETWORKING" | "IAM" | …
    name:       str
    func:       RuleFunc
    enabled:    bool = True


# ── Global Rule Registry ─────────────────────────────────────────────
_RULES: list[Rule] = []


def register_rule(
    rule_id: str,
    provider: str,
    category: str,
    name: str,
    enabled: bool = True,
) -> Callable[[RuleFunc], RuleFunc]:
    """Decorator that registers a detection rule function."""
    def decorator(fn: RuleFunc) -> RuleFunc:
        _RULES.append(Rule(
            rule_id=rule_id,
            provider=provider.upper(),
            category=category.upper(),
            name=name,
            func=fn,
            enabled=enabled,
        ))
        return fn
    return decorator


def get_rules(provider: str | None = None, category: str | None = None) -> list[Rule]:
    """Return registered rules, optionally filtered by provider/category."""
    result = [r for r in _RULES if r.enabled]
    if provider:
        result = [r for r in result if r.provider == provider.upper()]
    if category:
        result = [r for r in result if r.category == category.upper()]
    return result


def evaluate_rules(
    provider: str,
    category: str,
    resources: list[dict],
) -> list[dict]:
    """
    Run all matching rules against the supplied resources.
    Returns a flat list of raw finding dicts.
    """
    rules = get_rules(provider=provider, category=category)
    all_findings: list[dict] = []
    for rule in rules:
        try:
            findings = rule.func(resources)
            all_findings.extend(findings)
        except Exception:
            logger.exception("Rule %s (%s) raised an error", rule.rule_id, rule.name)
    return all_findings


def load_all_rules() -> None:
    """Import all rule modules so that their @register_rule decorators fire."""
    import app.detection.rules.aws_storage_rules       # noqa: F401
    import app.detection.rules.aws_network_rules       # noqa: F401
    import app.detection.rules.aws_iam_rules           # noqa: F401
    import app.detection.rules.azure_storage_rules     # noqa: F401
    import app.detection.rules.azure_network_rules     # noqa: F401
    import app.detection.rules.azure_iam_rules         # noqa: F401
    import app.detection.rules.azure_database_rules    # noqa: F401
    import app.detection.rules.azure_compute_rules     # noqa: F401
