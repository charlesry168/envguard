"""Tests for envguard secret detection."""
import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import envguard as eg


def findings(content: str):
    return eg.scan_content(content, "test.env", "abc123", "2026-01-01")


def test_detect_password():
    f = findings("DB_PASSWORD=supersecret123")
    assert len(f) == 1
    assert f[0].pattern_name == "credential"


def test_detect_api_key():
    f = findings("OPENAI_API_KEY=sk-abc123def456ghi789jkl012mno345pqr")
    assert len(f) >= 1
    types = [x.pattern_name for x in f]
    assert "openai_key" in types or "credential" in types


def test_github_token_detected():
    # ghp_ prefix detected — either as github_token or credential
    f = findings("GH_TOKEN=ghp_abcdefghijklmnopqrstuvwxyz123456")
    assert len(f) >= 1


def test_notion_key_detected():
    f = findings("NOTION_KEY=ntn_abcdefghijklmnopqrstuvwxyz123456789")
    assert len(f) >= 1


def test_aws_key_detected():
    # AKIA prefix pattern for standalone AWS access keys
    f = findings("AWS_ACCESS_KEY_ID=AKIAIOSFODNN7ZXCVBN12")
    assert len(f) >= 1


def test_placeholder_not_detected():
    f = findings("API_KEY=your_key_here")
    assert len(f) == 0


def test_placeholder_changeme():
    f = findings("PASSWORD=changeme")
    assert len(f) == 0


def test_comment_line_ignored():
    f = findings("# PASSWORD=actualrealpassword123abc")
    assert len(f) == 0


def test_empty_value_ignored():
    f = findings('SECRET=""')
    assert len(f) == 0


def test_short_value_ignored():
    f = findings("SECRET=abc")
    assert len(f) == 0


def test_multiple_findings():
    content = """
DB_PASSWORD=mypassword123secure
API_KEY=sk-abcdefghijklmnopqrstuvwxyz123456
SAFE_VAR=hello
"""
    f = findings(content)
    assert len(f) >= 2


def test_is_placeholder():
    assert eg.is_placeholder("your_key_here")
    assert eg.is_placeholder("changeme")
    assert eg.is_placeholder("PLACEHOLDER")
    assert not eg.is_placeholder("actualrealpassword123")
