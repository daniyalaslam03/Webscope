from webscope.core.config import ConfigManager

def test_config_loading():
    cm = ConfigManager()
    assert cm.get("scan") is not None
    assert cm.get("scan").get("timeout") == 300
    assert cm.get_profile("standard") is not None
    assert "dnsx" in cm.get_profile("standard").get("tools")
