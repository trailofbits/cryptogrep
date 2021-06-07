from cryptogrep.evidence import Evidence, ApiType
from cryptogrep.caching import EvidenceCache
from datetime import datetime
from pathlib import Path

import pytest


TEST_DB_PATH = ":memory:"


def test_empty_evidence():
    evd_cache = EvidenceCache(database_path=TEST_DB_PATH)
    test_path = Path("/test.c")
    assert evd_cache.get_evidence(test_path) == []


def test_roundtrip_evidence():
    evd_cache = EvidenceCache(database_path=TEST_DB_PATH)
    test_path = Path("/test.c")
    expected_evd = [
        Evidence(
            source_path=test_path,
            root_path=Path("/"),
            start_line=1,
            start_column=1,
            end_line=1,
            end_column=12,
            evidence_type="library/Test",
            library_name="LibraryName0",
            module_name="test_0.h",
            matching_str="FunctionCall0",
            api_type=ApiType.FUNCTION_CALL,
        ),
        Evidence(
            source_path=test_path,
            root_path=Path("/"),
            start_line=2,
            start_column=1,
            end_line=1,
            end_column=12,
            evidence_type="library/Test",
            library_name="LibraryName1",
            module_name="test_1.h",
            matching_str="FunctionCall1",
            api_type=ApiType.FUNCTION_CALL,
        ),
    ]
    evd_cache.set_evidence(test_path, expected_evd)
    actual_evd = evd_cache.get_evidence(test_path)
    assert set(actual_evd) == set(expected_evd)


def test_replace_evidence():
    evd_cache = EvidenceCache(database_path=TEST_DB_PATH)
    test_path = Path("/test.c")
    first_evd = [
        Evidence(
            source_path=test_path,
            root_path=Path("/"),
            start_line=1,
            start_column=1,
            end_line=1,
            end_column=12,
            evidence_type="library/Test",
            library_name="LibraryName1",
            module_name="test_1.h",
            matching_str="FunctionCall1",
            api_type=ApiType.FUNCTION_CALL,
        )
    ]
    second_evd = [
        Evidence(
            source_path=test_path,
            root_path=Path("/"),
            start_line=2,
            start_column=1,
            end_line=2,
            end_column=12,
            evidence_type="library/Test",
            library_name="LibraryName2",
            module_name="test_2.h",
            matching_str="FunctionCall2",
            api_type=ApiType.FUNCTION_CALL,
        ),
        Evidence(
            source_path=test_path,
            root_path=Path("/"),
            start_line=3,
            start_column=1,
            end_line=3,
            end_column=12,
            evidence_type="library/Test",
            library_name="LibraryName3",
            module_name="test_3.h",
            matching_str="FunctionCall3",
            api_type=ApiType.FUNCTION_CALL,
        ),
    ]
    evd_cache.set_evidence(test_path, first_evd)
    assert set(first_evd) == set(evd_cache.get_evidence(test_path))
    evd_cache.set_evidence(test_path, second_evd)
    assert set(second_evd) == set(evd_cache.get_evidence(test_path))


def test_empty_modified_time():
    evd_cache = EvidenceCache(database_path=TEST_DB_PATH)
    test_path = Path("/test.c")
    assert evd_cache.get_modified_time(test_path) is None


def test_roundtrip_modified_time():
    evd_cache = EvidenceCache(database_path=TEST_DB_PATH)
    test_path = Path("/test.c")
    expected_time = datetime.now()
    evd_cache.set_modified_time(test_path, expected_time)
    actual_time = evd_cache.get_modified_time(test_path)
    assert actual_time == expected_time


def test_replace_modified_time():
    evd_cache = EvidenceCache(database_path=TEST_DB_PATH)
    test_path = Path("/test.c")
    other_path = Path("/other.h")
    first_time = datetime.now()
    evd_cache.set_modified_time(test_path, first_time)
    second_time = first_time.replace(second=first_time.second + 1)
    evd_cache.set_modified_time(test_path, second_time)
    third_time = second_time.replace(second=second_time.second + 1)
    evd_cache.set_modified_time(other_path, third_time)
    assert second_time == evd_cache.get_modified_time(test_path)
