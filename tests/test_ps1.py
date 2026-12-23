import pytest
import yara
from lxml import etree

import app as backend
import static_analysis
import yara_gen


def api(category, cls="Lx/Y;", mitre="T0000"):
    return {"category": category, "class": cls, "method": "m", "call_count": 1, "mitre": mitre}


def verdict(f):
    r = backend._rule_based_verdict(f)
    return r["verdict"], r["confidence"]


def test_clean_app_is_benign(features):
    assert verdict(features()) == ("benign", 0.5)


@pytest.mark.parametrize("overrides", [
    {"suspicious_apis": [api("reflection")] * 50},
    {"suspicious_strings": [{"kind": "url", "value": "https://example.com/a"}] * 25},
    {"certificate": {"self_signed": True, "is_debug": False}},
])
def test_signals_deliberately_excluded_from_score(features, overrides):
    assert verdict(features(**overrides)) == ("benign", 0.5)


def test_api_category_scores_once(features):
    one = verdict(features(suspicious_apis=[api("sms_control")]))
    many = verdict(features(suspicious_apis=[api("sms_control")] * 10))
    assert one == many == ("benign", 0.6)


def test_permission_points_are_capped(features):
    assert verdict(features(dangerous_permissions=["p"] * 5)) == ("suspicious", 0.65)
    assert verdict(features(dangerous_permissions=["p"] * 20)) == ("suspicious", 0.65)


@pytest.mark.parametrize("n_perms, categories, is_debug, expected", [
    (4, [], True, ("benign", 0.65)),  # score 0.29, one step below the first cut-off
    (5, [], False, ("suspicious", 0.65)),  # 0.30
    (4, ["sms_control", "dynamic_code_loading"], False, ("suspicious", 0.82)),  # 0.64
    (1, ["sms_control", "dynamic_code_loading", "accessibility_service"], False, ("malicious", 0.83)),  # 0.66
])
def test_verdict_thresholds(features, n_perms, categories, is_debug, expected):
    f = features(dangerous_permissions=["p"] * n_perms, suspicious_apis=[api(c) for c in categories],
                 certificate={"is_debug": is_debug})
    assert verdict(f) == expected


@pytest.mark.parametrize("url, flagged", [
    ("http://10.0.0.1/x", True), ("http://evil.test:8688/x", True),
    ("https://evil.test:443/x", False), ("https://evil.test/x", False),
    ("http://[broken", False),
])
def test_only_bare_ip_or_odd_port_urls_score(features, url, flagged):
    f = features(suspicious_strings=[{"kind": "url", "value": url}])
    assert (verdict(f)[1] > 0.5) == flagged


@pytest.mark.parametrize("name", ["match_01_apk", "c2match_01_apk", "nomatch_01_apk"])
def test_recorded_demo_verdicts_reproduce(demo, name):
    recorded = demo(name)
    got, confidence = verdict(recorded["raw_features"])
    assert got == recorded["verdict"]
    assert confidence == pytest.approx(recorded["confidence"], abs=0.011)  # float order, see test_api


def test_llm_cannot_change_the_verdict(features, monkeypatch):
    import sys
    import types
    fake = types.ModuleType("rag_report")
    fake.generate_report = lambda f: {"verdict": "malicious", "confidence": 1.0, "rationale": "LLM text"}
    monkeypatch.setitem(sys.modules, "rag_report", fake)
    report = backend._try_llm_narrative(features(), backend._rule_based_verdict(features()))
    assert (report["verdict"], report["confidence"]) == ("benign", 0.5)
    assert report["rationale"] == "LLM text"


def test_yara_never_generated_for_benign(features):
    f = features(dangerous_permissions=["p1", "p2", "p3"])
    assert yara_gen.generate_yara(f, {"verdict": "benign", "confidence": 0.5}) is None


def test_yara_needs_two_indicators(features):
    f = features(dangerous_permissions=["p1"])
    assert yara_gen.generate_yara(f, {"verdict": "suspicious", "confidence": 0.7}) is None


def test_yara_rule_compiles_and_matches_only_apks(features):
    f = features(dangerous_permissions=["android.permission.SEND_SMS"],
                 suspicious_strings=[{"kind": "shell", "value": 'su "quoted" \\back\nslash'}])
    rule = yara.compile(source=yara_gen.generate_yara(f, {"verdict": "malicious", "confidence": 0.9}))
    body = b'android.permission.SEND_SMS su "quoted" \\back slash'
    assert rule.match(data=b"PK\x03\x04" + body)
    assert not rule.match(data=b"XXXX" + body)
    assert not rule.match(data=b"PK\x03\x04android.permission.SEND_SMS")


def test_manifest_exported_components():
    manifest = etree.fromstring("""
      <manifest xmlns:android="http://schemas.android.com/apk/res/android"><application>
        <activity android:name=".Main"><intent-filter><action android:name="MAIN"/></intent-filter></activity>
        <activity android:name=".Hidden" android:exported="false"><intent-filter/></activity>
        <receiver android:name="com.other.R"/>
        <provider android:name=".P"/>
        <service android:name=".Acc" android:exported="true"><intent-filter>
          <action android:name="android.accessibilityservice.AccessibilityService"/></intent-filter></service>
      </application></manifest>""")
    exported, accessibility = static_analysis._extract_exported_components(manifest, "com.app")
    assert [c["name"] for c in exported] == ["com.app.Main", "com.app.Acc"]
    assert accessibility == ["com.app.Acc"]
