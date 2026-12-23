import pytest

import confusion_matrix_validation as cmv
from matcher import _normalize_host, extract_ioc_from_ps1, match_account_to_apk


@pytest.mark.parametrize("value, kind, expected", [
    ("185.44.22.10", "ip", "185.44.22.10"),
    ("http://yessign.net:8688/upload.php", "url", "yessign.net"),
    ("HTTPS://User@Example.COM./x?q=1", "url", "example.com"),
    ("yessign.net", None, "yessign.net"),
    ("yessign.net:8688", None, "yessign.net"),
    ("", "url", None),
    (None, None, None),
])
def test_normalize_host(value, kind, expected):
    assert _normalize_host(value, kind) == expected


def ioc(cert=None, *strings):
    return extract_ioc_from_ps1({
        "certificate": {"sha256": cert},
        "suspicious_strings": [{"kind": k, "value": v} for k, v in strings],
    })


@pytest.mark.parametrize("linked, apk, matched_on", [
    ({"cert_hash": "aa"}, ioc("aa"), "cert_hash"),
    ({"c2_host": "Evil.test"}, ioc(None, ("url", "http://evil.test:81/x")), "c2_host"),
    ({"cert_hash": "aa"}, ioc("ab"), None),
    ({"c2_host": "evil.test"}, ioc(None, ("url", "http://not-evil.test/")), None),
    ({"c2_host": "evil.test"}, ioc(None, ("url", "http://evil.test.example/")), None),
    ({"c2_host": "evil.test"}, ioc(None, ("shell", "evil.test")), None),
    ({"cert_hash": None, "c2_host": None}, ioc(None), None),
])
def test_match_is_exact_and_never_on_empty(linked, apk, matched_on):
    result = match_account_to_apk("acct", apk, ground_truth={"acct": linked})
    assert (result and result["matched_on"]) == matched_on


def test_unknown_account_does_not_match():
    assert match_account_to_apk("other", ioc("aa"), ground_truth={"acct": {"cert_hash": "aa"}}) is None


def test_confusion_matrix_from_any_directory(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    truth = cmv.build_synthetic_ground_truth(cmv.load_ps2_accounts(cmv.FIXTURE_PATH))
    results = cmv.run_matcher(truth, extract_ioc_from_ps1(cmv.REFERENCE_APK_ANALYSIS), cmv.unsigned_apk_ioc)
    assert cmv.score_results(results) == {"tp": 10, "fp": 0, "fn": 0, "tn": 90}
