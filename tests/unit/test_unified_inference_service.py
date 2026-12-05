"""Unit tests for UnifiedInferenceService and SequenceBufferManager."""

from __future__ import annotations

import pytest

from xrlids.features.definitions import R10_FEATURES
from xrlids.models.inference_service import SequenceBufferManager, UnifiedInferenceService


@pytest.fixture
def sample_r10_features():
    return {
        "flow_duration_ms": 1250.0,
        "flow_packets_per_s": 150.0,
        "flow_bytes_per_s": 85000.0,
        "packet_length_mean": 566.6,
        "packet_length_std": 240.2,
        "syn_count": 1.0,
        "ack_count": 1.0,
        "rst_count": 0.0,
        "fin_count": 0.0,
        "syn_ack_ratio": 1.0,
    }


def test_sequence_buffer_manager():
    """Verify SequenceBufferManager isolates sessions and tracks buffer lengths."""
    mgr = SequenceBufferManager(seq_len=5)
    key_a = "192.168.1.10:80"
    key_b = "192.168.1.20:443"

    import numpy as np

    v1 = np.ones(10, dtype=np.float32)

    # First 4 flows for session A
    for i in range(4):
        seq, count = mgr.add_flow_vector(key_a, v1 * (i + 1))
        assert seq is None
        assert count == i + 1

    # Session B flow does not interfere with A
    seq_b, count_b = mgr.add_flow_vector(key_b, v1)
    assert seq_b is None
    assert count_b == 1

    # 5th flow for session A triggers sequence creation
    seq_a, count_a = mgr.add_flow_vector(key_a, v1 * 5)
    assert seq_a is not None
    assert count_a == 5
    assert seq_a.shape == (1, 5, 10)


def test_unified_inference_service_rf(sample_r10_features):
    """Verify single-flow inference produces RF output."""
    service = UnifiedInferenceService()
    res = service.infer(
        features=sample_r10_features,
        session_key="single_flow_session",
        benchmark="cicids2017",
        primary_detector="random_forest",
    )
    assert res.inference_source == "RANDOM_FOREST"
    assert res.rf_score >= 0.0
    assert res.lstm_score is None
    assert res.fusion_score is None
    assert res.latency_ms > 0.0


def test_unified_inference_service_xgboost(sample_r10_features):
    """Verify single-flow inference produces XGBoost output when selected."""
    service = UnifiedInferenceService()
    res = service.infer(
        features=sample_r10_features,
        session_key="single_flow_session_xgb",
        benchmark="cicids2017",
        primary_detector="xgboost",
    )
    assert res.inference_source == "XGBOOST"
    assert res.xgb_score is not None
    assert res.attack_score == res.xgb_score
    assert res.lstm_score is None
    assert res.fusion_score is None
    assert res.latency_ms > 0.0


def test_unified_inference_feature_validation(sample_r10_features):
    """Verify validation rejects missing features and non-numeric inputs."""
    service = UnifiedInferenceService()

    bad_features = dict(sample_r10_features)
    del bad_features["syn_count"]
    with pytest.raises(ValueError, match="Missing required features"):
        service.infer(bad_features, session_key="s1")

    bad_val = dict(sample_r10_features)
    bad_val["syn_count"] = float("nan")
    with pytest.raises(ValueError, match="invalid value"):
        service.infer(bad_val, session_key="s2")


def test_unified_inference_service_r78_champion():
    """Verify Enterprise 79-column (R78) inference executes XGBoost champion and RF challenger."""
    from xrlids.features.enterprise_79col import ENTERPRISE_78_FEATURES
    from xrlids.models.manager import ModelManager

    r78_features = {col: 1.0 for col in ENTERPRISE_78_FEATURES}
    r78_features["flow_duration_ms"] = 500.0
    r78_features["total_fwd_packets"] = 4.0
    r78_features["total_bwd_packets"] = 4.0

    service = UnifiedInferenceService()
    res = service.infer(
        features=r78_features,
        session_key="r78_session",
        benchmark="cicids2017",
        contract="R78",
    )
    assert res.feature_contract == "R78"
    assert res.inference_source == "XGBOOST"
    assert res.xgb_score is not None
    assert 0.0 <= res.xgb_score <= 1.0
    assert res.rf_score is None
    assert res.xgb_model_id == "xgboost_cicids2017_r78.json"
    assert res.rf_model_id is None

    rf_res = service.infer(
        features=r78_features,
        session_key="r78_session_rf",
        benchmark="cicids2017",
        contract="R78",
        primary_detector="random_forest",
    )
    assert rf_res.feature_contract == "R78"
    assert rf_res.inference_source == "RANDOM_FOREST"
    assert rf_res.rf_score is not None and 0.0 <= rf_res.rf_score <= 1.0
    assert rf_res.rf_model_id == "random_forest_cicids2017_r78.joblib"

    mgr = ModelManager(feature_contract="R78", dataset="cicids2017")
    flow_res = mgr.predict_flow(r78_features, flow_id="r78-flow-1")
    assert flow_res.model_type == "xgboost"
    assert flow_res.feature_contract == "R78"
    assert 0.0 <= flow_res.attack_score <= 1.0

