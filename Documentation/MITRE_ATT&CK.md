# MITRE ATT&CK Context

These are contextual mappings for observed lab activity, not claims that adversary behavior occurred.

- **T1021.004 – SSH:** SSH was used as a remote-services protocol in a controlled connection test. The lab does not demonstrate lateral movement.
- **T1059.001 – PowerShell:** A PowerShell process-creation event was observed. The reviewed event did not contain a populated command-line field, so no script behavior is asserted.
- **T1110 – Brute Force:** A failed SSH authentication event was observed. The test did not demonstrate repeated guessing, a detection threshold, or a brute-force incident.
