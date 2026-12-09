# --------------------------------------------------
# CYBERSCOPE EVENT INTELLIGENCE ENGINE
# --------------------------------------------------

def analyze_event(event):
    """
    Analyse a security event using predefined
    defensive rules.

    This engine provides review guidance.
    It does not confirm that an attack occurred.
    """

    event_type = str(event["event_type"]).lower()
    description = str(event["description"]).lower()
    severity = str(event["severity"]).lower()

    classification = "General Security Event"
    risk_level = "Informational"
    matched_rule = "CS-RULE-000"

    recommendation = (
        "Review the event details and compare with "
        "normal activity in the environment."
    )

    # --------------------------------------------------
    # RULE 1 - AUTHENTICATION ACTIVITY
    # --------------------------------------------------

    if any(word in description for word in [
        "failed login",
        "unsuccessful login",
        "authentication failure",
        "repeated authentication"
    ]):

        classification = "Authentication Anomaly"
        matched_rule = "CS-RULE-001"

        recommendation = (
            "Review authentication records and verify "
            "whether the activity is expected."
        )

    # --------------------------------------------------
    # RULE 2 - PRIVILEGE ACTIVITY
    # --------------------------------------------------

    elif any(word in description for word in [
        "privilege",
        "administrator permission",
        "privileged account"
    ]):

        classification = "Privilege Change"
        matched_rule = "CS-RULE-002"

        recommendation = (
            "Verify whether the permission change was "
            "authorised and properly documented."
        )

    # --------------------------------------------------
    # RULE 3 - DATABASE ACTIVITY
    # --------------------------------------------------

    elif (
        "database" in event_type
        or any(word in description for word in [
            "database access",
            "database query",
            "database security",
            "database policy"
        ])
    ):

        classification = "Database Security Activity"
        matched_rule = "CS-RULE-003"

        recommendation = (
            "Review database audit records and verify "
            "whether the activity matches expected usage."
        )

    # --------------------------------------------------
    # RULE 4 - APPLICATION SECURITY
    # --------------------------------------------------

    elif any(word in description for word in [
        "input validation",
        "application security",
        "application alert"
    ]):

        classification = "Application Security Event"
        matched_rule = "CS-RULE-004"

        recommendation = (
            "Review the application security logs and "
            "check the related application activity."
        )

    # --------------------------------------------------
    # RULE 5 - NETWORK ACTIVITY
    # --------------------------------------------------

    elif (
        "network" in event_type
        or "network" in description
    ):

        classification = "Network Security Activity"
        matched_rule = "CS-RULE-005"

        recommendation = (
            "Review the network event and compare it "
            "with the configured network policies."
        )

    # --------------------------------------------------
    # RULE 6 - FILE AND CONFIGURATION ACTIVITY
    # --------------------------------------------------

    elif any(word in description for word in [
        "configuration file",
        "file modification",
        "configuration change"
    ]):

        classification = "Configuration Change"
        matched_rule = "CS-RULE-006"

        recommendation = (
            "Verify whether the configuration change "
            "was expected and authorised."
        )

    # --------------------------------------------------
    # RULE 7 - SYSTEM ACTIVITY
    # --------------------------------------------------

    elif "system" in event_type:

        classification = "System Activity"
        matched_rule = "CS-RULE-007"

        recommendation = (
            "Review the system activity and verify "
            "whether the operation was expected."
        )

    # --------------------------------------------------
    # RISK ASSESSMENT
    # --------------------------------------------------

    if severity == "critical":
        risk_level = "High"

    elif severity == "high":
        risk_level = "High"

    elif severity == "medium":
        risk_level = "Medium"

    elif severity == "low":
        risk_level = "Low"

    else:
        risk_level = "Unclassified"

    # --------------------------------------------------
    # ANALYSIS RESULT
    # --------------------------------------------------

    return {
        "classification": classification,
        "risk_level": risk_level,
        "matched_rule": matched_rule,
        "recommendation": recommendation
    }


# --------------------------------------------------
# ANALYSE MULTIPLE EVENTS
# --------------------------------------------------

def analyze_events(events):
    """Analyse a collection of security events."""

    results = []

    for event in events:

        result = analyze_event(event)

        results.append({
            "id": event["id"],
            "event_time": event["event_time"],
            "event_type": event["event_type"],
            "source": event["source"],
            "severity": event["severity"],
            "description": event["description"],
            "source_ip": event["source_ip"],
            "classification": result["classification"],
            "risk_level": result["risk_level"],
            "matched_rule": result["matched_rule"],
            "recommendation": result["recommendation"]
        })

    return results