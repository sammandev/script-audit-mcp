# Script devices

## Script device versus Device scope

| Term | What it is | Where it appears |
| --- | --- | --- |
| **Script device** | The first field of a Script line, such as `SSH` or `DLLQSPR#QUICK`. It is the engine dispatch target. | `device` argument, or `device_name` for `list_functions` and `get_function` |
| **Device scope** | The Device name on a definition, link, or Example. Blank means Global (shared) knowledge. | Returned definition scope and `global`/`scoped` resolution labels |
| **Interface** | The channel or family a Function executes through, such as `SSH`, `QSPR`, or `WIFI_TEST`. | Function identity `(source, interface, name)` |

## Forming a Script device

- **BUILT-IN** Functions use the Interface as the Script device: `SSH`.
- **DLL** Functions prefix the Interface with `DLL`: Interface `WIFI_TEST` gives `DLLWIFI_TEST`.
- A DLL Script device may carry an execution-mode suffix after `#`. The audited suffixes are uppercase `#QUICK` and `#PROXY`, such as `DLLQSPR#QUICK`. The suffix selects a mode. The Function is still resolved on the base Interface. Other suffixes are preserved and reported as unchecked.
- `list_devices` returns every reachable Script device with its source, Interface, accepted mode suffixes, and Function counts.

## Interface aliases

`list_functions`, `get_function`, `list_examples`, and the corresponding `catalog://` resources also accept a bare Interface name when it maps to exactly one Script device. `WIFI_TEST` resolves to `DLLWIFI_TEST`. Use `script_device` from `list_devices`, or `script_interface` from the directory or Function detail, as the Script token. `get_function` returns `matched_by: "interface"` for an alias.

Line tools (`compose_line` and `validate_line`) dispatch on the literal Script device and never alias. An unknown Script device returns `unknown_device` with close `candidates`.

`MACRO` is a built-in Script device with a special dispatch contract. `MACRO|RUN|<macro-name>|...` is the cataloged `RUN` Function. Production station rows commonly use `MACRO|<dynamic-target>|...`. The second field is then a macro section name, not a catalog Function. Dynamic targets are reported as `macro_invocation` and require `validate_ini_bundle` plus `MACRO_LIST.ini`. A same-named Function on `DLLWIFI_TEST` or another Script device never supplies the MACRO implementation.

## Finding a Function

1. Call `list_functions` with `device_name`, for example `{"device_name":"SSH"}`. Omit `limit` to list all Functions on that device. The directory contains the canonical device name, device description when available, and Function names and descriptions. `catalog://devices/{device}/functions` returns the same unbounded result.
2. Call `get_function` with `device_name` and `function_name`, for example `{"device_name":"SSH","function_name":"WAITSTR"}`. `catalog://functions/{device}/{name}` returns the same details, including parameters, criteria, and Examples.
3. Use the canonical base device name in the line. Preserve any requested DLL mode suffix, such as `#QUICK`. Call `compose_line` to build the line or `validate_line` to check existing text. Report blockers from those operations rather than inferring that the catalog listing guarantees composition or DUT success.

## Device scope resolution

- The resolved Interface determines the Device scope. It is not a separate tool argument.
- Links with the matching scope override Global links with the same name.
- On web migration-0015 catalogs, a link belonging to the selected Function's own Interface resolves to the exact row owned by that Function. On older catalogs, definitions resolve at the exact scope first, then Global. Unrelated scopes are never merged.
