from wifisec.core.channel_analysis import analyze_channel_congestion


def test_channel_analysis_recommends_least_overlapped_24ghz_channel():
    networks = [
        {"Channel": "1", "Frequency": "2.412 GHz"},
        {"Channel": "2", "Frequency": "2.417 GHz"},
        {"Channel": "6", "Frequency": "2.437 GHz"},
        {"Channel": "36", "Frequency": "5.180 GHz"},
    ]

    result = analyze_channel_congestion(networks)

    bands = {entry["band"]: entry for entry in result["bands"]}
    assert result["network_count"] == 4
    assert "Channel 11" in bands["2.4 GHz"]["recommendation"]
    assert bands["2.4 GHz"]["channels"] == [
        {"channel": 1, "networks": 1, "overlap_score": 2},
        {"channel": 2, "networks": 1, "overlap_score": 3},
        {"channel": 6, "networks": 1, "overlap_score": 2},
    ]
    assert bands["5 GHz"]["channels"] == [
        {"channel": 36, "networks": 1, "overlap_score": None},
    ]
    assert "regulatory plan" in bands["5 GHz"]["recommendation"]


def test_channel_analysis_estimates_band_from_channel_when_frequency_missing():
    result = analyze_channel_congestion([{"Channel": "11"}])

    assert result["bands"][0]["band"] == "2.4 GHz (estimated)"
    assert "region" in result["bands"][0]["recommendation"]


def test_channel_analysis_skips_invalid_channel_values():
    result = analyze_channel_congestion([
        {"Channel": "N/A"},
        {"Channel": "0"},
        {"Channel": "not a channel"},
    ])

    assert result["network_count"] == 3
    assert result["bands"] == []
