from webscope.tools.registry import ToolRegistry
from webscope.tools.echo import EchoAdapter


def test_register_and_get():
    reg = ToolRegistry()
    reg.register(EchoAdapter())
    assert reg.get("echo").name == "echo"
    assert reg.names() == ["echo"]


def test_unknown_tool_raises():
    reg = ToolRegistry()
    reg.register(EchoAdapter())
    try:
        reg.get("nmap")
    except KeyError:
        return
    raise AssertionError("expected KeyError for unregistered tool")


def test_for_profile_honours_disabled_flag():
    reg = ToolRegistry()
    reg.register(EchoAdapter())
    adapters = reg.for_profile(["echo"], config_tools={"echo": {"enabled": False}})
    assert adapters == []
    adapters = reg.for_profile(["echo"], config_tools={"echo": {"enabled": True}})
    assert len(adapters) == 1


def test_missing_adapters_reported():
    reg = ToolRegistry()
    assert reg.missing_adapters(["nmap", "httpx"]) == ["nmap", "httpx"]
    assert reg.missing_adapters([]) == []
