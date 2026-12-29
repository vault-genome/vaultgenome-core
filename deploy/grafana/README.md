# Grafana dashboards

Two dashboards over the metrics that the daemons serve at `/metrics` to Prometheus.

| File | For | What it shows |
|---|---|---|
| [`sagvd-overview.json`](sagvd-overview.json) | on call | the daemon's health: queue, sessions, jobs, handshakes, errors |
| [`tee-overview.json`](tee-overview.json) | security | attestation by the family of the chip: rate, errors, latency |

They are for Grafana 10.0 or later and Prometheus 2.40 or later, and for Vault Genome
0.16.0 or later. They expect a data source named `Prometheus`; for another one, change
the `datasource` field of each panel, or use Grafana's "Replace data source". What each
metric means is in [Observability](../../docs/operator/04_observability.md), and a test
holds every name and label asked for here to the daemons' code.

## Import them

In Grafana: **Dashboards → Import**, **Upload JSON file**, **Import**. By the API:

```bash
jq '{dashboard: ., overwrite: true}' deploy/grafana/sagvd-overview.json |
  curl -X POST \
    -H "Authorization: Bearer $GRAFANA_API_TOKEN" \
    -H "Content-Type: application/json" \
    -d @- "$GRAFANA_URL/api/dashboards/db"
```

By provisioning: put the files into a folder of their own and name it in a file under
`/etc/grafana/provisioning/dashboards/`:

```yaml
apiVersion: 1
providers:
  - name: 'vault-genome'
    folder: 'Vault Genome'
    type: file
    options:
      path: /etc/grafana/provisioning/dashboards/vault-genome
```

## The panels

`sagvd-overview.json`:

| Panel | Query |
|---|---|
| Daemon up | `up{job="sagvd"}` |
| Time since last success, empty until a job has succeeded | `time() - (sagvd_last_success_unix > 0)` |
| Queue depth | `sagvd_queue_depth` |
| Uptime | `time() - sagvd_start_unix` |
| Sessions opened | `rate(sagvd_sessions_opened_total[5m])` |
| Jobs completed by outcome | `sum by (outcome) (rate(sagvd_jobs_completed_total[5m]))` |
| Handshake failures by phase | `sum by (phase) (rate(sagvd_handshake_failures_total[5m]))` |
| Jobs submitted | `rate(sagvd_jobs_submitted_total[5m])` |

`tee-overview.json`:

| Panel | Query |
|---|---|
| Attestation rate by provider and role | `sum by (provider, role) (rate(vg_tee_attestation_total[5m]))` |
| Attestation errors by provider | `sum by (provider) (rate(vg_tee_attestation_total{result="error"}[5m]))` |
| Attestation latency, P99 and P50 | `histogram_quantile(0.99, sum by (provider, role, le) (rate(vg_tee_attestation_duration_seconds_bucket[5m])))`, and with `0.50` |
| What each daemon attests as | `vg_tee_capability_total`, by `provider` |

## Alerts to begin with

The dashboards raise no alarm by themselves. These expressions suit a deployment on real
hardware; fit the thresholds to what yours shows.

| Aim | Alert when |
|---|---|
| The daemon runs | `up{job="sagvd"} == 0` for 1m |
| While jobs wait, one succeeds every 10 minutes | `sagvd_queue_depth > 0 and time() - sagvd_last_success_unix > 600` for 10m |
| At most 500 jobs wait | `sagvd_queue_depth > 500` for 5m |
| At most 1% of attestations fail in 10 minutes | `sum by (provider) (rate(vg_tee_attestation_total{result="error"}[10m])) / sum by (provider) (rate(vg_tee_attestation_total[10m])) > 0.01` |
| Attestation P99 is at most 250 ms | `histogram_quantile(0.99, sum by (provider, le) (rate(vg_tee_attestation_duration_seconds_bucket[5m]))) > 0.25` |
