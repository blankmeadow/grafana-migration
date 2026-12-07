# Grafana dashboard migration and recovery

[完整中文文档](README.md)

Copy dashboards between Grafana instances through the classic HTTP API. The toolkit was tested with Grafana 8.1.7 (kube-prometheus) and Grafana 9.5.3 (VictoriaMetrics). It also provides dashboard backups and create-only recovery for the target instance. Run it from a machine that can reach both servers, with Bash and Python 3.8 or later.

- Migration previews folder and data source mappings, backs up dashboard definitions, and reports per-dashboard outcomes.
- The default mode is read-only. Apply creates dashboards and folders while protecting existing and provisioned dashboards.
- Target-side restore recreates missing custom dashboards from a snapshot. It leaves file-provisioned dashboards under Grafana's provisioning configuration.

## Quick start

```bash
cp config.example.env config.env
chmod 600 config.env
cp datasource-mapping.example.json datasource-mapping.json
cp folder-mapping.example.json folder-mapping.json
```

Set both URLs and authentication values in `config.env`, then run `./check.sh`. Use its output to edit the mapping files. The target must already have data sources configured. For VictoriaMetrics, a Prometheus-type data source keeps existing PromQL dashboard queries compatible.

```bash
./migrate.sh
./migrate.sh --apply
./verify.sh
```

Review the dry-run report before applying. After migration, run `./backup.sh` to snapshot the target. Preview recovery with `./restore.sh --from-backup backup/<snapshot-directory>`, then add `--apply` to restore missing dashboards.

The toolkit handles dashboard definitions. Keep Grafana configuration, alerting, plugins, and metrics or logs in their own backup workflows. Dashboard queries depend on the metrics, labels, and recording rules available in the target data source.

[MIT License](LICENSE)
