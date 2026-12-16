# Methodology

1. Deploy Wazuh components on Ubuntu Server 24.04.5 LTS.
2. Enrol the Windows 11 endpoint and verify agent service/manager status.
3. Generate a controlled Windows Application warning event (provider `WazuhLab`, Event ID `102`) and validate rule `100100`.
4. Collect Windows process-creation telemetry (Security Event ID `4688`) and validate rule `100200`.
5. Use Kali Linux for controlled network reachability and SSH authentication tests.
6. Review Wazuh alerts and document observed results, limitations, and evidence.

All tests were conducted in a controlled lab. The findings describe observed telemetry and do not imply malicious activity.
