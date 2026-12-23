import io

import pytest

import app as backend
import static_analysis


def upload(client, url, field, data, name):
    return client.post(url, data={field: (io.BytesIO(data), name)})


@pytest.fixture
def analyze(client, monkeypatch):
    """POST an APK whose extraction step returns the given features."""
    def run(feats):
        monkeypatch.setattr(static_analysis, "analyze_apk", lambda path: feats)
        r = upload(client, "/api/analyze_apk", "apk", b"PK", "a.apk")
        assert r.status_code == 200
        return r.get_json()
    return run


@pytest.fixture
def score(client):
    def run(df):
        r = upload(client, "/api/analyze_dataset", "dataset", df.to_csv().encode(), "d.csv")
        assert r.status_code == 200, r.get_json()
        return r.get_json()
    return run


def test_health(client):
    assert client.get("/").get_json()["status"] == "ok"


# --- analyze_apk ---

def test_apk_missing_file(client):
    assert client.post("/api/analyze_apk").status_code == 400


def test_corrupt_apk_goes_to_manual_review(client, tmp_path):
    r = upload(client, "/api/analyze_apk", "apk", b"not an apk", "bad.apk")
    assert r.status_code == 200
    assert r.get_json()["status"] == "requires_manual_review"
    assert list(tmp_path.iterdir()) == []  # upload is not left on disk


def test_oversized_apk_rejected(client, monkeypatch):
    monkeypatch.setattr(backend, "MAX_APK_UPLOAD_MB", 0.001)
    r = upload(client, "/api/analyze_apk", "apk", b"x" * 5000, "big.apk")
    assert r.status_code == 413
    assert r.get_json()["status"] == "rejected"


@pytest.mark.parametrize("name", ["match_01_apk", "c2match_01_apk", "nomatch_01_apk"])
def test_apk_response_matches_recorded_demo(analyze, demo, name):
    recorded = demo(name)
    got = analyze(recorded["raw_features"])
    for key in ("package", "verdict", "severity", "cert_sha256", "c2_candidates", "api_iocs", "mitre",
                "verdict_source"):
        assert got[key] == recorded[key], key
    # The scorer adds floats in set order, which changes per process, so the score can move by 0.01.
    assert got["confidence"] == pytest.approx(recorded["confidence"], abs=0.011)
    assert got["risk_score"] == pytest.approx(recorded["risk_score"], abs=1)
    assert got["family_verdict"].split(" (")[0] == recorded["family_verdict"].split(" (")[0]
    assert got["yara"]["compiles"] == recorded["yara"]["compiles"]
    rule_body = lambda r: r["yara"]["yar_text"].split("strings:")[1]
    assert rule_body(got) == rule_body(recorded)
    assert got["narrative_source"] == "unavailable"


def test_nul_byte_indicator_degrades_instead_of_failing(analyze, features):
    f = features(dangerous_permissions=[f"p{i}" for i in range(5)],
                 suspicious_strings=[{"kind": "url", "value": "http://evil.test/\x00"}])
    assert analyze(f)["yara"]["compiles"] is False


def test_unnamed_component_and_missing_cert_are_tolerated(analyze, features):
    f = features(exported_components=[{"type": "activity", "name": None, "intent_actions": []}],
                 certificate={"subject": None, "issuer": None, "sha256": None, "is_debug": False})
    assert analyze(f)["verdict"] == "benign"


def test_play_signing_is_display_only(analyze, features):
    f = features(dangerous_permissions=["p1", "p2"])
    plain = analyze(f)
    play = analyze({**f, "certificate": {**f["certificate"], "issuer": "CN: x, Organization: Google Inc."}})
    assert (plain["play_signing"]["detected"], play["play_signing"]["detected"]) == (False, True)
    for key in ("verdict", "confidence", "risk_score", "severity"):
        assert plain[key] == play[key]


# --- analyze_dataset ---

def test_dataset_missing_file(client):
    assert client.post("/api/analyze_dataset").status_code == 400


@pytest.mark.parametrize("csv", [b"a,b\n1,2\n", b"F115,F321\n"])
def test_unusable_dataset_rejected(client, csv):
    r = upload(client, "/api/analyze_dataset", "dataset", csv, "d.csv")
    assert r.status_code == 400


def test_dataset_scoring(score, accounts):
    r = score(accounts(range(40)))
    assert sum(r["tier_counts"].values()) == r["audit"]["n_rows"] == 40
    scores = [a["score"] for a in r["top_alerts"]]
    assert len(scores) == 15 and scores == sorted(scores, reverse=True)
    assert all(len(a["shap_drivers"]) == 3 for a in r["top_alerts"])
    assert r["holdout_aucpr"] == backend.PS2_ARTIFACT["repeated_splits"]["aucpr_distribution"]["median"]


def test_leaky_and_label_columns_do_not_affect_scores(score, accounts):
    df = accounts(range(10))
    clean = score(df)
    leaky = score(df.assign(F3912=1, F2230=7, F3924=[1] + [0] * 9))
    assert leaky["top_alerts"] == clean["top_alerts"]
    assert set(leaky["audit"]["flagged_columns"]) == {"F3912", "F2230"}
    assert leaky["audit"]["prevalence_pct"] == 10.0


# --- bridge ---

def test_bridge_without_analyses(client):
    r = client.post("/api/bridge")
    assert (r.status_code, r.get_json()["field"]) == (409, "apk_id")


@pytest.mark.parametrize("apk_id, status", [("ds_12345678", 400), ("apk_00000000", 404)])
def test_bridge_bad_id_does_not_fall_back(client, analyze, features, apk_id, status):
    analyze(features())
    assert client.post("/api/bridge", json={"apk_id": apk_id}).status_code == status


@pytest.mark.parametrize("name, account, matched_on", [
    ("match_01_apk", "9072", "cert_hash"),
    ("c2match_01_apk", "9062", "c2_host"),
    ("nomatch_01_apk", None, None),
])
def test_bridge_end_to_end(client, analyze, score, accounts, demo, name, account, matched_on):
    analyze(demo(name)["raw_features"])
    score(accounts([9062, 9072, 1, 2]))
    r = client.post("/api/bridge").get_json()
    assert [(l["account_hash"], l["matched_on"]) for l in r["links"]] == ([(account, matched_on)] if account else [])
    assert (r["matched"], r["account_hash"]) == (bool(account), account)


def test_bridge_uses_requested_analysis_not_latest(client, analyze, score, accounts, demo):
    wanted = analyze(demo("match_01_apk")["raw_features"])["analysis_id"]
    analyze(demo("nomatch_01_apk")["raw_features"])
    score(accounts([9072]))
    assert client.post("/api/bridge", json={"apk_id": wanted}).get_json()["matched"] is True
    assert client.post("/api/bridge").get_json()["matched"] is False


def test_expired_analysis_is_not_used(client, analyze, features):
    entry_id = analyze(features())["analysis_id"]
    backend._ANALYSES[entry_id]["created_at"] -= backend._ANALYSES_TTL_SEC + 1
    assert client.post("/api/bridge", json={"apk_id": entry_id}).status_code == 404


def test_store_evicts_oldest():
    ids = [backend.store_analysis("apk", "x", {}) for _ in range(backend._ANALYSES_MAX + 1)]
    assert backend.get_analysis(ids[0], "apk") is None
    assert backend.get_analysis(ids[-1], "apk") is not None
