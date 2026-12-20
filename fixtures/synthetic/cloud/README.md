# Synthetic cloud listings

These three files are **synthetic**. They were written for this repository in the shape of three documented listing
formats and describe no real account, subscription, project or resource. Account identifiers are zeros or invented,
and every name starts with `fixture`.

| File | Shape | Deliberate defects |
|---|---|---|
| `aws_tagging.json` | Resource Groups Tagging API `get-resources` output | one entry that is not an ARN, one repeated ARN |
| `azure_resources.json` | a bare list of resources with `id`, `type`, `location`, `tags` | one `id` without a subscription |
| `gcp_assets.ndjson` | Cloud Asset Inventory assets, one per line | one `name` that is not a full resource name |

No file here was produced by a cloud command. Tag values marked "must not keep" exist to test that the reader drops them.
