# Native resource proposal

Run on the actual experiment machine, from the repository root. The command probes the declared
scope and writes a resource proposal; it does not collect or certify experiment samples.

```bash
python3 -B experiments/support/runner/campaign_recommend.py \
  --strategy inner-first --scope e04-only \
  --output experiments/results/resources/e04-only
```

`resource-proposal.json`, the generated resource report and `resource-bundle.json` record the local
allocation and checksums. Pass the JSON plus native command to `branch_campaign.py --inspect-plan`,
then execute the generated `schedule-plan.json`. `--reuse-proposal` selects a previously generated
proposal for the same host; it does not waive admission or current resource checks.
See [scheduling and verification](../../../CURRENT-PROTOCOL.md).
