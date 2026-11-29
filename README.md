# thor2wazuh

Two integrations that bring THOR findings into Wazuh. Each folder holds one integration with its own guide.

| Integration | Source of the findings | Guide |
|---|---|---|
| THOR APT Scanner → Wazuh | THOR scans on the endpoints, sent by syslog, as report files on the Wazuh manager, or by the Wazuh agent of each endpoint | [thor-apt-scanner/](thor-apt-scanner/README.md) |
| THOR Cloud → Wazuh | THOR Cloud scans, polled from the THOR Cloud API by one collector host and sent by its Wazuh agent | [thor-cloud/](thor-cloud/README.md) |

License: [LICENSE](LICENSE).
