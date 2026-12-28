"""Phase 4 parser tests against representative tool output.

Samples are taken from the actual tools on the Kali VM.
"""

import json
from webscope.tools.nuclei import NucleiAdapter
from webscope.tools.sslscan import SslscanAdapter
from webscope.tools.testssl import TestsslAdapter
from webscope.tools.nikto import NiktoAdapter
from webscope.tools.wafw00f import Wafw00fAdapter
from webscope.tools.gobuster import GobusterAdapter

SAMPLE_NUCLEI = json.dumps({"template-id": "tech-detect", "name": "Python detect", "severity": "info", "type": "http", "host": "127.0.0.1", "matched-at": "http://127.0.0.1:80", "info": {"tags": ["tech"]}}) + "\n"

SAMPLE_SSLSCAN = """
SSLv2      disabled
SSLv3      disabled
TLSv1.0    enabled
TLSv1.1    enabled
TLSv1.2    enabled
TLSv1.3    enabled
Preferred  TLSv1.3  128 bits  TLS_AES_128_GCM_SHA256
Accepted   TLSv1.3  256 bits  TLS_AES_256_GCM_SHA384
"""

SAMPLE_TESTSSL = """
 TLS 1.2    offered (OK)
 TLS 1.3    offered (OK): final
 Grade          A+
 Test number    12345
 Low: weak cipher detected
"""

SAMPLE_NIKTO = """
+ [600720] SimpleHTTP/0.6 appears to be outdated.
+ Suggested security header missing: csp.
"""

SAMPLE_WAFW00F = """
[+] Generic Detection results:
Detected WAF: Cloudflare
"""

SAMPLE_GOBUSTER = """
/admin               (Status: 301) [Size: 0]
/login.php           (Status: 200) [Size: 500]
"""

def test_nuclei_parser():
    obs = NucleiAdapter().parse(SAMPLE_NUCLEI, None)
    assert obs[0]["total"] == 1
    assert obs[0]["findings"][0]["id"] == "tech-detect"

def test_sslscan_parser():
    obs = SslscanAdapter().parse(SAMPLE_SSLSCAN, None)
    assert obs[0]["protocols"]["TLSv1.3"] == "enabled"
    assert "TLSv1.0 enabled" in obs[0]["weak_enabled"]
    assert obs[0]["preferred"][0]["cipher"] == "TLS_AES_128_GCM_SHA256"

def test_testssl_parser():
    obs = TestsslAdapter().parse(SAMPLE_TESTSSL, None)
    assert obs[0]["grade"] == "A+"
    assert obs[0]["protocols"]["TLS 1.3"] == "offered"
    assert any("weak cipher" in w for w in obs[0]["weak_ciphers"])

def test_testssl_unsupported_if_no_grade():
    obs = TestsslAdapter().parse("partial output\n", None)
    assert obs[0]["unsupported_format"] is True
    assert "truncated" in obs[0]["warning"]

def test_nikto_parser():
    obs = NiktoAdapter().parse(SAMPLE_NIKTO, None)
    assert obs[0]["finding_count"] == 1
    assert obs[0]["findings"][0]["id"] == "600720"
    assert "Suggested security header" in obs[0]["informational"][0]

def test_wafw00f_parser():
    obs = Wafw00fAdapter().parse(SAMPLE_WAFW00F, None)
    assert obs[0]["detected_wafs"] == ["Cloudflare"]
    assert obs[0]["waf_present"] is True

def test_gobuster_parser():
    obs = GobusterAdapter().parse(SAMPLE_GOBUSTER, None)
    assert obs[0]["count"] == 2
    assert obs[0]["findings"][0]["path"] == "/admin"
    assert obs[0]["findings"][1]["status"] == "200"
