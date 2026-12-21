# Script line grammar

A Script line is one pipe-delimited Function invocation. The server composes and validates lines. It never executes them.

## Supplied Input

`validate_line` accepts the raw line plus one unambiguous quoted Script value or INI assignment. It preserves the original input in `line` and identifies `effective_line`, `input_context.kind`, and `dispatch_kind`. Set `include_fields` to true to add catalog-linked parameter and criteria annotations, MACRO details, and split timeout/path fields in the same report. Supported context kinds are `script_line`, `quoted_script`, `ini_assignment`, `ini_fragment`, `commented_line`, and `unknown`.

Wrapper extraction is a convenience for explanation, not validation of the Test Scripts INI files. A recognized wrapper adds `wrapped_input` with a `validate_ini_bundle` hint and can be no stronger than `incomplete`. Multiple executable assignments, ambiguous prose, and malformed quotes remain `unknown` rather than being partially guessed. The line tools never read ambient files or resolve values from the INI files.

## Fields

Every line has seven fields, or eight with an error code:

`DEVICE|FUNCTION|PARAMETER|CRITERIA|TIMEOUT|PASS_PATH|FAIL_PATH[|ERROR_CODE]`

- `DEVICE` is the Script device. See `docs://script-devices`.
- `FUNCTION` is the Function name on that Script device.
- `PARAMETER` and `CRITERIA` follow the Function's Grammar profile (below).
- `TIMEOUT` is an explicit positive integer in milliseconds. `compose_line` never fills a default.
- `PASS_PATH` and `FAIL_PATH` are required and nonempty for every Function.
- `ERROR_CODE` is optional. If supplied, use `ErrCode:<value>`, `ErrCODE:<value>`, or `ERRCODE:<value>` with an exact key and a nonblank value. `compose_line` preserves the supplied spelling. Omit the field, not just its value, to emit a seven-field line.
- Any other width, including five and nine fields, is a `field_count` error in `validate_line`.
- A Function's convention selects only how `PARAMETER` and `CRITERIA` are encoded: convention 1 is Raw, convention 2 is Named.
- `|`, CR, and LF are forbidden inside every field. There is no escaping scheme.
- A line starting with the semicolon character or `//` is a comment. `validate_line` reports it as `commented_line`.

## Grammar profiles

Each Function has a Grammar profile that fixes how its parameter and criteria fields are encoded. The server implements two encodings:

- **Named**: `KEY=value` assignments joined with `&`, such as `ANT=1,2&POWER=5dB`. Dictionary names can differ from emitted keys (`QSPR_ROOT` is emitted as `Root`). Duplicate keys are rejected.
- **Raw**: the whole field is one payload, such as an SSH command. `&` and `=` are preserved as literal text.

Functions without an audited Named or Raw profile have no machine-checked encoding.

Write `NULL` in the criteria field when there are no criteria. Criteria are named comparisons (`Remainder=0&Power=5dB`) or a raw expectation when the profile allows one. Unknown criteria keys are preserved with warnings.

Only audited profiles can be composed. `compose_line` reports specific blockers, including `unsupported_grammar` when the encoding is not established. It never guesses an encoding. To check a line in a flow, use `validate_ini_bundle` with the Test Scripts INI files.

## SINGLE and MULTIPLE values

A parameter definition is `SINGLE` or `MULTIPLE`. In `compose_line` arguments, pass a string for `SINGLE` and an array of strings for `MULTIPLE`. `MULTIPLE` values are comma-joined inside one field (`ANT=1,2,4,8`). Cardinality never changes the separator between definitions. Defaults are never applied automatically. The link's `required` flag is authoritative.

`int` and `double` values must use canonical decimal spelling: an optional `-`, digits with no leading zero, and for `double` an optional `.` followed by digits. `+5`, `007`, `5.`, `.5` and exponent forms such as `5e0` fail with `type_violation`.

## References

| Form | Meaning | Line-tool treatment |
| --- | --- | --- |
| `*V:Section-Key#` | One value from the Test Scripts INI files | Preserved with Warning `bundle_reference_unchecked` |
| `*V:Section#` | A whole INI section merged into named fields | Named profiles only. See below. |
| `*E:...#`, `*I:...#`, `*T:...#` | Engine runtime references | Preserved with Warning `runtime_reference_unchecked` |

- A whole `*V:Section#` token in the parameter or criteria field is a section reference. `compose_line` takes these as `param_sections` and `criteria_sections` and emits them first, joined with `&`. Required fields they may supply become optional with Warning `required_from_section`.
- A value that is exactly one reference skips its pattern check. An embedded reference (`TX_TARGET_POWER=*V:Limits-Power#dBm`) is masked before the pattern is matched.
- Each `*X:` opener needs its own `#`. Unknown prefixes, empty payloads, and missing terminators are `invalid_reference`.
- A standalone line has no INI context, so references are never resolved. `validate_ini_bundle` resolves `*V:` references against supplied files.

## Validation status

`validate_line` reports `valid`, `invalid`, or `incomplete` with field-level diagnostics. Any violation makes a line `invalid`. Otherwise, unchecked items (runtime references, unsupported patterns, unresolved sections) make it `incomplete`. A `valid` result confirms the static checks only. It does not establish that the line will pass on the DUT.

Diagnostics retain `field`, `code`, `message`, and `severity`. Where evidence is exact, they also carry `expected`, `actual`, `suggested_tool`, and `suggested_action`. A suggested tool names the next read-only MCP operation. It is not a claim that the missing context has been resolved.

A dynamic `MACRO|<target>` invocation uses `dispatch_kind=macro_invocation`. The line tools validate fixed fields and generic named-argument syntax, preserve those arguments without catalog links, and return `macro_definition_unavailable`. Supply `MAIN_FLOW.ini`, `MACRO_LIST.ini`, and referenced files to `validate_ini_bundle` for target expansion.
