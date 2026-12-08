# Stable V1 effect vectors

[effect-stable-v1.vectors](effect-stable-v1.vectors) supplies independent little-endian input bytes and expected outcomes for the VM and chain. The header identifies the ABI compatibility ID, effect version, record widths and case counts. Each data row contains the stage or abort kind, unique case name, expected outcome and hexadecimal input.

The cases cover stage and abort records, invalid lengths, invalid references and other malformed fields. Preserve the successful cases and the exact rejection outcomes when changing a codec.
