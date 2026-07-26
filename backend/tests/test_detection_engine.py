"""Tests for the detection engine (rule registry + evaluation pipeline)."""

from app.detection.engine import (
    Rule,
    _RULES,
    register_rule,
    get_rules,
    evaluate_rules,
)


class TestRuleRegistry:
    def test_load_all_rules_populates_registry(self):
        """After conftest import, load_all_rules has already run (via app import)."""
        # The app startup imports all rule modules
        from app.detection.engine import load_all_rules
        load_all_rules()
        assert len(_RULES) > 0

    def test_get_rules_returns_enabled_only(self):
        rules = get_rules()
        assert all(r.enabled for r in rules)

    def test_get_rules_filter_by_provider(self):
        aws_rules = get_rules(provider="AWS")
        assert len(aws_rules) > 0
        assert all(r.provider == "AWS" for r in aws_rules)

        azure_rules = get_rules(provider="AZURE")
        assert len(azure_rules) > 0
        assert all(r.provider == "AZURE" for r in azure_rules)

    def test_get_rules_filter_by_category(self):
        storage_rules = get_rules(category="STORAGE")
        assert len(storage_rules) > 0
        assert all(r.category == "STORAGE" for r in storage_rules)

    def test_get_rules_filter_combined(self):
        rules = get_rules(provider="AWS", category="IAM")
        assert len(rules) >= 4  # AWS-IAM-001 through AWS-IAM-004
        for r in rules:
            assert r.provider == "AWS"
            assert r.category == "IAM"

    def test_nonexistent_filter_returns_empty(self):
        assert get_rules(provider="GCP") == []
        assert get_rules(category="SERVERLESS") == []


class TestEvaluateRules:
    def test_returns_findings_for_matching_resources(self):
        resources = [{
            "bucket_name": "open-bucket",
            "public_access_block": None,
            "acl_grants": [],
            "region": "us-east-1",
        }]
        findings = evaluate_rules(provider="AWS", category="STORAGE", resources=resources)
        assert len(findings) >= 1
        assert findings[0]["rule_id"] == "AWS-S3-001"

    def test_no_findings_for_compliant_resources(self):
        resources = [{
            "bucket_name": "secure-bucket",
            "public_access_block": {
                "BlockPublicAcls": True,
                "IgnorePublicAcls": True,
                "BlockPublicPolicy": True,
                "RestrictPublicBuckets": True,
            },
            "acl_grants": [],
            "region": "us-east-1",
        }]
        findings = evaluate_rules(provider="AWS", category="STORAGE", resources=resources)
        assert findings == []

    def test_empty_resources_returns_empty(self):
        findings = evaluate_rules(provider="AWS", category="STORAGE", resources=[])
        assert findings == []

    def test_rule_error_is_caught(self, monkeypatch):
        """A failing rule should not crash the pipeline."""
        def bad_rule(resources):
            raise RuntimeError("boom")

        # Temporarily add a bad rule
        bad = Rule(
            rule_id="TEST-BAD",
            provider="AWS",
            category="STORAGE",
            name="Bad Rule",
            func=bad_rule,
            enabled=True,
        )
        _RULES.append(bad)
        try:
            # Should not raise
            findings = evaluate_rules(provider="AWS", category="STORAGE", resources=[{"bucket_name": "x"}])
            # Other rules still produce findings
            assert isinstance(findings, list)
        finally:
            _RULES.remove(bad)


class TestRegisterRuleDecorator:
    def test_decorator_registers_rule(self):
        initial_count = len(_RULES)

        @register_rule(
            rule_id="TEST-DEC-001",
            provider="TEST",
            category="TEST",
            name="Test Decorator Rule",
        )
        def test_rule(resources):
            return []

        assert len(_RULES) == initial_count + 1
        registered = _RULES[-1]
        assert registered.rule_id == "TEST-DEC-001"
        assert registered.func is test_rule

        # Cleanup
        _RULES.pop()
