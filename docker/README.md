# Wazuh Docker single-node (v4.14.11)

This lab uses the official [wazuh-docker](https://github.com/wazuh/wazuh-docker/tree/v4.14.11/single-node) single-node stack, tag `v4.14.11` (GPLv2). Images: `wazuh/wazuh-manager:4.14.11`, `wazuh/wazuh-indexer:4.14.11`, `wazuh/wazuh-dashboard:4.14.11`.

Clone or copy that `single-node` compose project, then:

```bash
# Required on Linux so the indexer can map its memory
sudo sysctl -w vm.max_map_count=262144

# Write indexer TLS certificates (path is typically config/wazuh_indexer_ssl_certs/)
docker compose -f generate-indexer-certs.yml run --rm generator

docker compose up -d
```

Dashboard: `https://localhost`. Mount or copy [`../wazuh/local_rules.xml`](../wazuh/local_rules.xml) into the manager at `/var/ossec/etc/rules/local_rules.xml` and restart `wazuh-manager`. Merge the agent snippets from [`../wazuh/`](../wazuh/) into each endpoint `ossec.conf` as noted in those files.
