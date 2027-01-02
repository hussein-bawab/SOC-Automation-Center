# SOC Automation Center
### Intrusion Detection and Security Monitoring System with Real-Time Alerting and SOC Dashboard

## Overview

SOC Automation Center is a web-based Security Operations Center (SOC) monitoring and incident management platform developed as a Computer Science graduation project.

The system integrates Wazuh security monitoring with a centralized Flask application to help security teams monitor alerts, investigate suspicious activities, manage incidents, coordinate response actions, and improve security operations through machine-learning-based anomaly detection.

The platform provides three operational roles: **L1 Analyst, L2 Analyst, and Supervisor**, each with dedicated responsibilities and access permissions.

## Key Features

- **Security Monitoring:** Integration with Wazuh SIEM to collect and display security alerts.
- **SOC Dashboard:** Centralized dashboard for monitoring security activity and alert statistics.
- **Alert Management:** Alert ownership, assignment, prioritization, tracking, and escalation.
- **L1/L2 Investigation:** Structured investigation workflows with separate responsibilities and investigation history.
- **Incident Management:** Creation, tracking, and management of security incidents.
- **Machine Learning:** Isolation Forest-based anomaly detection to identify unusual patterns in Sysmon security alerts.
- **Incident Response:** Response action requests, execution tracking, and result management.
- **Role-Based Access Control:** Dedicated permissions and workflows for L1 Analysts, L2 Analysts, and Supervisors.
- **Team Management:** Management of SOC teams and analyst assignments.
- **Real-Time Notifications:** Browser push notifications for relevant security events.
- **Automatic Alert Assignment:** Automated assignment and escalation workflows based on configured conditions.

## User Roles

### L1 Analyst
- Monitor and review assigned security alerts.
- Claim and investigate alerts.
- Add investigation notes.
- Escalate suspicious alerts to L2.
- Request authorized incident response actions.

### L2 Analyst
- Review alerts escalated from L1.
- Access previous L1 investigation history.
- Perform advanced security investigations.
- Provide investigation feedback.
- Classify alerts and resolve investigations.

### Supervisor
- Monitor security alerts and incidents across the SOC.
- Manage users and teams.
- Assign and reassign alerts.
- Monitor analyst activities and escalation workflows.
- Review system activity and operational information.
- Oversee incident response operations.

## Technology Stack

| Component | Technology |
|---|---|
| Backend | Python, Flask |
| Frontend | HTML, CSS, JavaScript |
| Database | SQLite |
| SIEM | Wazuh Manager 4.14.8 |
| Endpoint Monitoring | Microsoft Sysmon |
| Machine Learning | Python, scikit-learn, Isolation Forest |
| ML Feature Processing | NumPy, DictVectorizer |
| Notifications | Browser Push Notifications |
| Development Environment | Visual Studio Code |
| Virtualization | Oracle VirtualBox |

## System Architecture

The SOC Automation Center follows a centralized security monitoring and response workflow:

1. Sysmon collects security-related activity from monitored Windows endpoints.
2. The Wazuh agent forwards configured endpoint events to Wazuh Manager.
3. Wazuh processes the events and generates security alerts based on its detection rules.
4. The SOC application retrieves and processes Wazuh alerts.
5. Alerts are stored and displayed in the centralized SOC dashboard.
6. L1 Analysts investigate alerts and document their findings.
7. Suspicious or complex alerts can be escalated to L2 Analysts for advanced investigation.
8. Supervisors oversee assignments, teams, escalations, and incident management.
9. The Isolation Forest model analyzes eligible Sysmon alerts and identifies unusual patterns to support alert prioritization.
10. Authorized response actions can be requested, tracked, and reviewed through the application.

## Machine Learning — Anomaly Detection

The project integrates **Isolation Forest**, an unsupervised machine learning algorithm, to identify unusual patterns in Sysmon-related security alerts.

The model extracts relevant features from security events, including:
- Wazuh rule information and severity.
- Process and parent-process information.
- Destination IP addresses and ports.
- Command-line characteristics.
- Event frequency and rarity.

The ML Analysis dashboard displays:
- Total training alerts.
- Anomalous alerts.
- Normal alerts.
- Anomaly scores and interpretations.
- Feature signals associated with unusual activity.
- Comparison with available L2 investigation feedback.

**Important:** An anomaly indicates an unusual pattern, not necessarily a confirmed attack. Model scores are relative indicators and support, rather than replace, analyst investigation.

## Incident Response

The application supports structured incident response workflows, including:
- Response action requests.
- Action type and target information.
- Request and approval tracking where applicable.
- Execution status and result tracking.
- Association of response actions with security alerts and incidents.

The project includes tested manual IP-blocking and host-isolation workflows in the controlled lab environment.

## Project Status

**Project implementation completed.**

The main system components have been implemented and tested in the development lab, including:

- Wazuh SIEM and Windows endpoint integration.
- Sysmon event collection and alert monitoring.
- Flask-based SOC dashboard.
- L1, L2, and Supervisor workflows.
- Alert assignment, escalation, and investigation management.
- Incident management.
- Browser push notifications.
- Manual IP blocking and host-isolation workflows.
- Isolation Forest anomaly detection and ML analysis dashboard.

The project is an academic prototype. Further improvements and production hardening may be performed before deployment in a real organizational environment.

## Security Considerations

The SOC Automation Center was developed for academic and controlled laboratory use.

Before production deployment, additional security measures should be implemented and validated, including:
- HTTPS and secure session configuration.
- Secure password hashing and credential management.
- Strict access control and authorization testing.
- Secure integration credentials and secret storage.
- Database backup and recovery procedures.
- Monitoring, logging, and retention policies.
- Security testing and response-action authorization.

## Application Screenshots

### Security Operations Dashboard
![SOC Dashboard](screenshots/dashboard.png)

### Wazuh Alert Monitoring
![Alert Monitoring](screenshots/alerts.png)

### Incident Management
![Incident Management](screenshots/incidents.png)

### Machine Learning Alert Analysis
![ML Analysis](screenshots/ml-analysis.png)

## Author

**Hussein Bawab**

Computer Science | Cybersecurity 

GitHub: [hussein-bawab](https://github.com/hussein-bawab)
