import pytest
from webscope.core.validator import validate_target

def test_validate_valid_domains():
    assert validate_target("example.com") == "example.com"
    assert validate_target("sub.domain.co.uk") == "sub.domain.co.uk"
    assert validate_target("localhost") == "localhost"
    assert validate_target("http://example.com/path") == "example.com"
    assert validate_target("https://sub.example.com:8443/foo") == "sub.example.com"

def test_validate_valid_ips():
    assert validate_target("192.168.1.1") == "192.168.1.1"
    assert validate_target("127.0.0.1") == "127.0.0.1"
    assert validate_target("8.8.8.8") == "8.8.8.8"

def test_validate_invalid_targets():
    with pytest.raises(ValueError):
        validate_target("")
    with pytest.raises(ValueError):
        validate_target("not a valid target !@#")
    with pytest.raises(ValueError):
        validate_target("http://-invalid-.com")
