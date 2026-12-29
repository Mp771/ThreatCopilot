def generate_report(events):
    source_ips = sorted({
        str(event["source_ip"])
        for event in events
        if isinstance(event, dict) and event.get("source_ip")
    })

    count = len(events)

    lines = [
        "ThreatCopilot Event Summary",
        "==========================",
        "",
        "Report type: Legacy event summary",
        "Verification status: Not evidence-grounded",
        "",
        f"Total supplied events: {count}",
        "",
        "Source IPs:",
        ", ".join(source_ips) if source_ips else "None available",
        "",
        "Findings:",
    ]

    if count == 0:
        lines.extend([
            "No events were supplied for this report.",
            "This does not establish the absence of suspicious activity.",
            "No attack attribution or remediation action is justified.",
            "",
            "Suggested next steps:",
            "- Confirm the selected search filters and time range.",
            "- Verify that the relevant log sources are available.",
        ])
    else:
        lines.extend([
            "The supplied records require analyst review.",
            "Their presence alone does not establish malicious activity.",
            "",
            "Suggested next steps:",
            "- Review the original event records and their provenance.",
            "- Correlate relevant events with additional evidence.",
            "- Use the grounded investigation workflow before drawing conclusions.",
        ])

    lines.extend([
        "",
        "Limitations:",
        "This report summarizes client-supplied events.",
        "Evidence identifiers and claims have not been independently verified.",
        "No MITRE ATT&CK attribution is established by this report.",
    ])

    return "\n".join(lines)
