# Test Scripts INI dialects

Test Scripts INI files together define a test station's flow. The tools take the files as text. Nothing is executed or written to disk. Every request names its `dialect` explicitly.

## Files

- The main flow file (`MAIN_FLOW.ini`) is required. It holds the `[TEST FLOW:<name>]` sections and the sections they call.
- `MACRO_LIST.ini` is needed to check `MACRO` targets. Without it, macro rows are unchecked.
- Composition needs all six files: `MAIN_FLOW.ini`, `MACRO_LIST.ini`, `FACTORY_SETTING.ini`, `PARAMETER_LIST.ini`, `RD_SETTING.ini`, and `TEST_SPEC.ini`.
- File names are unique case-insensitively and use only ASCII letters, digits, `_`, `-`, or `.`.
- `selected_flow` names the flow to analyse, such as `[TEST FLOW:Normal]`.

Each executable row is `LABEL = "DEVICE|FUNCTION|PARAMETER|CRITERIA|TIMEOUT|PASS|FAIL[|ERROR_CODE]"`. The quoted value is a Script line; brackets mark the optional suffix and are not written. See `docs://script-grammar`.

Call `validate_ini_bundle` with `files`, `selected_flow`, and `dialect`. Use `autofix_ini_bundle` to preview supported corrections without changing the original files. A standalone `validate_line` result cannot verify the selected flow or resolve its references.

## `standard`

The project-neutral strict dialect, and the only one `compose_ini_bundle` supports.

- Seven core fields plus an optional eighth error code. Fields beyond the eighth are an error.
- Timeout is decimal digits (zero allowed) or `NULL`. This is looser than `compose_line`, which needs a positive integer.
- Pass and fail targets are a label in the same section or an uppercase control token: `NEXT`, `QUIT`, `FAIL`, `PASS`, or `END`. Mixed-case tokens are an error.
- If present, the eighth field must be `ErrCode:<value>`, `ErrCODE:<value>`, or `ERRCODE:<value>`, with an exact key and a nonblank value. Its meaning stays opaque. Omit the trailing pipe when no error code is supplied.
- Dispatch suffixes `#QUICK` and `#PROXY` are known. Others are preserved and unchecked.
- Embedded double quotes inside the outer quotes are literal payload bytes. A missing closing quote is invalid.

## `checker_legacy`

Matches the older script checker for historical Test Scripts INI files.

- Embedded double quotes are reported as `MALFORMED_QUOTE`.
- Extra fields and mixed-case control tokens are reported as unchecked (incomplete), not as errors, because legacy runtime behaviour is unproven.
- It never repairs or normalizes text.

## Validation layers

Findings are grouped into `structure`, `control_flow`, `references`, and `catalog` layers, each `valid`, `invalid`, or `incomplete`.

- `*V:` references resolve against the supplied files, including indirect references, up to a depth of 16. Deeper chains and cycles report `REFERENCE_LIMIT`.
- When the supplied files contain numbered `[Setting:n]` sections, `*V:Setting#` and `*V:Setting-Key#` stay unresolved and report `DUT_SLOT_REQUIRED` (`incomplete`). The tool does not guess a slot. Without numbered sections, a literal `[Setting]` section is looked up as before. An explicit reference such as `*V:Setting:2-Key#` names its section directly.
- Values written at runtime report `RUNTIME_VALUE_UNCHECKED`. Supply `runtime_bindings` for known values.
- INI tool results do not mask supplied or resolved values. Treat the results as potentially containing credentials.
- Set `include_source_excerpt: true` on the validation input to include `source_excerpt` in located validation diagnostics. The excerpt is the original line from the text being validated, without its line ending. Whitespace and sensitive values are preserved. Diagnostics without a source line omit this field.
- Resolved execution rows carry `parent_execution_id`, `call_kind`, `macro_name`, and `field_traces`. A trace names the field, original and resolved text, reference tokens, source (`literal`, `bundle_reference`, `indirect_reference`, `macro_parameter`, `macro_criterion`, or `runtime`), and whether resolution completed.
- `call_kind` is `root`, `macro`, or `deferred`. A MACRO child row points back to the parent's execution ID. This provenance does not assert that the external engine ran it.

## Function-owned payloads

Test Scripts INI validation supports these corpus-observed shapes without changing the line tools or authoring templates:

- `TEST PROGRAM|CMD_PING` uses opaque PARAM and named CRITERIA. Command punctuation stays literal.
- `IPLAS|WRITE_DATA` checks a named project payload against its catalog links with `NULL` criteria and timeout, or matches the literal `Type|Offline` pair with a positive decimal timeout. Other combinations report `CATALOG_VARIANT_UNCHECKED`.
- `DLLOSP#PROXY|VERIFICATION_TX_POWER` checks named PARAM and CRITERIA. PARAM may include sections that expand to assignments. The PROXY profile does not apply to `DLLOSP` or other modes.

These profiles still require the Function to exist in the catalog. Typed field checks use its linked definitions. Resolved whole-section substitutions outside the slots audited by these profiles report `CATALOG_SECTION_EXPANSION_UNCHECKED`. Scalar references use the normal resolver. The observed forms are not runtime verification.

## Plans and drafts

`compare_plan_to_bundle` checks structured test-plan requirements against existing Test Scripts INI files for an explicit `flow_variant` (`normal` or `sampling`). `compose_ini_bundle` returns a read-only draft and diff for the station named in `plan.station`, with reviewed base files, settings, and templates bound to that station. Missing limits, settings, or unsupported encodings appear as blockers. Export needs separate user approval.
