# SOC Architecture

The controlled VirtualBox lab used an Ubuntu Server 24.04.5 LTS VM as the Wazuh server (Manager, Indexer, Dashboard), a Windows 11 endpoint with the Wazuh agent, and Kali Linux as a controlled test host. Windows telemetry flowed through the agent to Wazuh for rule evaluation and dashboard investigation. Kali was used for reachability and SSH authentication tests against Ubuntu.

The Ubuntu VM used NAT and host-only networking during the lab. Private interface addresses and host-specific identifiers are intentionally omitted from this public copy.
