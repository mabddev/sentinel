"""Tests for hash format identification."""

import pytest

from sentinel.modules.hashes.identification import HashIdentification, identify_hash, identify_hashes


def test_identify_md5():
    result = identify_hash("5d41402abc4b2a76b9719d911017c592")
    assert result is not None
    assert "MD5" in result.candidates
    assert result.is_ambiguous is True  # 32 hex chars could be MD5/MD4/NTLM


def test_identify_sha256():
    result = identify_hash("a" * 64)
    assert result is not None
    assert "SHA-256" in result.candidates
    assert result.is_ambiguous is True  # Could be SHA-256 or SHA3-256


def test_identify_bcrypt():
    # Valid bcrypt: $2a$cost$salt(22)hash(31) = 53 chars after cost
    result = identify_hash("$2a$12$abcdefghijklmnopqrstuvABCDEFGHIJKLMNOP123456789012345")
    assert result is not None
    assert "bcrypt" in result.candidates


def test_identify_unknown():
    assert identify_hash("not-a-hash") is None
    assert identify_hash("") is None
    assert identify_hash(None) is None


def test_identify_returns_identification_object():
    result = identify_hash("5d41402abc4b2a76b9719d911017c592")
    assert isinstance(result, HashIdentification)
    assert result.hash_value == "5d41402abc4b2a76b9719d911017c592"
    assert result.note  # non-empty note about probabilistic nature


def test_identify_hashes_multiple():
    results = identify_hashes(
        [
            "5d41402abc4b2a76b9719d911017c592",
            "not-a-hash",
            "a" * 64,
            "$2a$12$abcdefghijklmnopqrstuvABCDEFGHIJKLMNOP123456789012345",
        ]
    )
    assert len(results) == 4
    assert results["5d41402abc4b2a76b9719d911017c592"] is not None
    assert results["not-a-hash"] is None
    assert results["a" * 64] is not None
    assert results["$2a$12$abcdefghijklmnopqrstuvABCDEFGHIJKLMNOP123456789012345"] is not None


def test_identification_to_dict():
    result = identify_hash("5d41402abc4b2a76b9719d911017c592")
    d = result.to_dict()
    assert "hash_length" in d
    assert "candidates" in d
    assert "is_ambiguous" in d
    assert "note" in d
    assert d["hash_length"] == 32

