# Synthetic fixture (not real data)

Everything in this directory is invented for testing. The identifiers
(9000001 and up), the names and the dates describe no real institution.
The files follow the layout the pack currently declares, including column
names that are still marked VERIFY in `sources/*.toml`; when real files
arrive the column names change only in the pack config, then these CSVs.

- `input/CSV_ATTRIBUTES_ACTIVE.csv`, `input/CSV_RELATIONSHIPS.csv`: the two sources.
- `expected_queries.tsv`: hand-written expected control chains, used by the tests.

Shape: three holding companies (9000001..3) and six banks. 9000001 controls
9000003 (multi-level: 9000003 controls 9000011 and 9000012); 9000001 controlled
9000013 until 2019 (ended); 9000002 controls 9000014, which controls 9000015,
and 9000002 also controls 9000015 directly from 2025-07-01 (starts later).
9000003 to 9000016 has the control indicator 0 and must never appear.
End dates are treated as exclusive (`[start, end)`); whether the real files
mean inclusive is a VERIFY item.
