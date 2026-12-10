import pytest
from datetime import datetime
from src.ingestion.schema import NormalizedLog
from src.detection.ml.feature_extractor import (
    build_content_text,
    build_content_text_from_record,
)

@pytest.fixture
def sample_log():
    return NormalizedLog(
        timestamp=datetime.now(),
        source_ip="192.168.1.1",
        method="GET",
        path="/test.php",
        status_code=200,
        source="nginx",
        user_agent="Mozilla/5.0",
        query_string="id=1 OR 1=1"
    )

def test_build_content_text(sample_log):
    text = build_content_text(sample_log)
    assert "/test.php" in text
    assert "id=1 OR 1=1" in text
    assert "Mozilla/5.0" in text

def test_record_matches_normalized_log(sample_log):
    record = {
        "path": sample_log.path,
        "query": sample_log.query_string,
        "content": sample_log.content,
        "user_agent": sample_log.user_agent,
    }
    assert build_content_text_from_record(record) == build_content_text(sample_log)
