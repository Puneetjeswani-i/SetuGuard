import pytest

import app as backend
from ps2_features import BANK_FINALIZED_FEATURES, EXCLUDED_ALERT_DERIVED, EXCLUDED_LEAKY_FEATURES, TARGET_COLUMN
from train_ps2_model import assert_no_excluded_features

EXCLUDED = EXCLUDED_LEAKY_FEATURES + EXCLUDED_ALERT_DERIVED


@pytest.mark.parametrize("column", EXCLUDED)
def test_leakage_guard_rejects_excluded_column(column):
    with pytest.raises(RuntimeError, match=column):
        assert_no_excluded_features(BANK_FINALIZED_FEATURES + [column])


def test_leakage_guard_accepts_bank_features():
    assert_no_excluded_features(BANK_FINALIZED_FEATURES)


def test_model_was_trained_on_bank_features_only():
    encoded = backend.PS2_ARTIFACT["encoded_feature_names"]
    assert {name.split("_")[0] for name in encoded} == set(BANK_FINALIZED_FEATURES)
    assert not {name.split("_")[0] for name in encoded} & {*EXCLUDED, TARGET_COLUMN}


@pytest.mark.parametrize("p, tier", [
    (0, "T1"), (0.249, "T1"), (0.25, "T2"), (0.499, "T2"),
    (0.5, "T3"), (0.749, "T3"), (0.75, "T4"), (1, "T4"),
])
def test_served_tier_cutoffs(p, tier):
    assert backend._assign_tier(p) == tier


def test_encoding_matches_model_columns_when_upload_is_partial(accounts):
    df = accounts([1, 2])[["F115", "F3891"]]
    X = backend._encode_ps2_features(df, list(df.columns))
    assert list(X.columns) == backend.PS2_ARTIFACT["encoded_feature_names"]
    assert X["F321"].isna().all()
    dummies = [c for c in X if c.startswith("F3889_")]
    assert dummies and (X[dummies] == 0).all().all()
