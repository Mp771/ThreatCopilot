def generate_summary(alert, mitre, evidence):

    return (
        f"The source IP {alert['source_ip']} generated "
        f"{evidence['connection_count']} retrieved matching network records.\n\n"
        f"The available evidence does not independently establish a threshold breach "
        f"or a specific MITRE ATT&CK technique.\n\n"
        f"MITRE mapping status: {mitre['id']} ({mitre['name']}), "
        f"{mitre['tactic']}.\n\n"
        f"The host communicated with "
        f"{evidence['unique_destinations']} unique destinations.\n\n"
        f"Recommended analyst actions include reviewing "
        f"associated processes, validating destination "
        f"reputation, and correlating related events."
    )