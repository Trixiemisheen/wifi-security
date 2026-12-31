"""Fictional sample data for developer-mode demos and screenshots."""

DEMO_NETWORKS = [
    {"ESSID": "DemoNet-5G", "BSSID": "3C:15:C2:10:20:30", "Channel": "36",
     "Encryption": "WPA3", "Signal": "-42 dBm", "Quality(%)": 92,
     "Security Level": "STRONG (WPA3)", "WPS": False},
    {"ESSID": "DemoNet", "BSSID": "3C:15:C2:10:20:31", "Channel": "6",
     "Encryption": "WPA2", "Signal": "-55 dBm", "Quality(%)": 76,
     "Security Level": "MODERATE (WPA2)", "WPS": True},
    {"ESSID": "DemoCafe_Guest", "BSSID": "50:C7:BF:40:50:60", "Channel": "1",
     "Encryption": "OPEN", "Signal": "-68 dBm", "Quality(%)": 54,
     "Security Level": "WEAK (OPEN)", "WPS": None},
    {"ESSID": "DemoOldRouter", "BSSID": "00:1D:7E:70:80:90", "Channel": "11",
     "Encryption": "WEP", "Signal": "-74 dBm", "Quality(%)": 38,
     "Security Level": "WEAK (WEP)", "WPS": True},
    # Fictional evil twin of DemoNet-5G: same name, foreign vendor, open
    # security, suspiciously strong signal.
    {"ESSID": "DemoNet-5G", "BSSID": "AA:BB:CC:DD:EE:01", "Channel": "36",
     "Encryption": "OPEN", "Signal": "-35 dBm", "Quality(%)": 98,
     "Security Level": "WEAK (OPEN)", "WPS": None},
]

# Baseline the demo scan is judged against: DemoNet-5G is known as a
# WPA3 access point from one vendor, so the open copy above scores as a
# likely twin while the real one stays clear.
DEMO_TWIN_BASELINE = {
    "DemoNet-5G": {
        "3C:15:C2:10:20:30": {
            "encryption": "WPA3", "channels": ["36"], "max_quality": 92,
            "trusted": True,
        },
    },
}

# Fictional saved profiles for the Password Strength Auditor demo.
# Fake passwords only -- graded examples from very weak to excellent,
# including a reused pair.
DEMO_PROFILES = [
    {"name": "DemoNet-5G", "index": 1,
     "password": "cobalt-harbour-lantern-meadow-42"},
    {"name": "DemoNet", "index": 2, "password": "Sunshine2024!"},
    {"name": "DemoNet-Guest", "index": 3, "password": "Sunshine2024!"},
    {"name": "DemoOldRouter", "index": 4, "password": "12345678"},
    {"name": "DemoCafe_Guest", "index": 5, "password": ""},
]
