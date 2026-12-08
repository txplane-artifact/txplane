# Same-domain value parameters

Group calls support `u32`, `Vec<u32>`, plain struct values and SDK `String`. Dynamic arguments use
the declared group ABI v2 plan. Typed `ObjectRef<T>` / `ObjectMut<T>` argument declarations and
metadata are rejected; object capability operations are separate from this value-parameter fixture.

From the repository root:

```sh
make -C contract-examples/txplane_group_parameters verify-bpa
python3 -B scripts/regression/regression-group-parameters.py
```

The regression checks 35 vector, 20 struct and 31 String cases, including actual ABI/schema and
field order, argument boundaries/malformed encodings, nested calls, rollback and rejected object
parameters. A packer success alone does not establish these execution checks.
