from intelligence_engine import analyze_event

sample_event = {
    "id": 1,
    "event_time": "2026-12-09T12:00:00Z",
    "event_type": "Authentication",
    "source": "Windows 11 Lab",
    "severity": "High",
    "description": "Repeated authentication failures in simulation",
    "source_ip": "192.0.2.108",
    "status": "New"
}

result = analyze_event(sample_event)

print("CYBERSCOPE INTELLIGENCE RESULT")
print("--------------------------------")

for key, value in result.items():
    print(f"{key}: {value}")