# Stable ABI change policy

Changes to wire layouts, field meanings, call numbers, validation rules or digest inputs require ABI owner review. Update the affected producers and consumers, the [wire manifest](../releases/stable-v1/wire-manifest.txt), and reference vectors together. Cover both successful decoding and rejection of incompatible inputs.

For a candidate, regenerate the [release lock](../releases/stable-v1/README.md) after review of its inputs. Run the ABI tests and cross-component acceptance on the same source snapshot. Only an explicit release decision may change reviewed, frozen or acceptance status.
