use std::collections::BTreeMap;

use script_audit_mcp::model::{
    ComposeRequest, CriteriaInput, Definition, Example, Function, Link, Snapshot, ValidationStatus,
    Value,
};
use script_audit_mcp::{Engine, Result};

fn fixture_snapshot() -> Snapshot {
    Snapshot {
        functions: vec![
            Function {
                source: "BUILT-IN".into(),
                interface: "SSH".into(),
                name: "OPEN".into(),
                convention: Some(1),
                category: "communication".into(),
                ..Function::default()
            },
            Function {
                source: "DLL".into(),
                interface: "WIFI_TEST".into(),
                name: "TX_MULTI_VERIFICATION".into(),
                convention: Some(2),
                category: "instrument_control".into(),
                ..Function::default()
            },
        ],
        parameter_definitions: vec![
            Definition {
                name: "ANT".into(),
                device_name: "WIFI_TEST".into(),
                kind: "int".into(),
                cardinality: "MULTIPLE".into(),
                value_pattern: "<ant1>,<ant2>...".into(),
                allowed_values: "{15,2}".into(),
                default_value: Some("15".into()),
                ..Definition::default()
            },
            Definition {
                name: "SESSION_PAYLOAD".into(),
                device_name: "SSH".into(),
                kind: "string".into(),
                cardinality: "SINGLE".into(),
                value_pattern: "<session>@<payload>".into(),
                ..Definition::default()
            },
        ],
        parameter_links: vec![
            Link {
                name: "ANT".into(),
                function_source: "DLL".into(),
                function_name: "TX_MULTI_VERIFICATION".into(),
                device_name: "WIFI_TEST".into(),
                position: Some(1),
                required: true,
            },
            Link {
                name: "SESSION_PAYLOAD".into(),
                function_source: "BUILT-IN".into(),
                function_name: "OPEN".into(),
                device_name: "SSH".into(),
                position: Some(1),
                required: true,
            },
        ],
        criteria_definitions: vec![
            Definition {
                name: "POWER".into(),
                kind: "double".into(),
                cardinality: "SINGLE".into(),
                unit: "dB".into(),
                value_pattern: "<power>dB".into(),
                allowed_values: "[0..10]".into(),
                ..Definition::default()
            },
            Definition {
                name: "EXPECTED_RESPONSE".into(),
                device_name: "SSH".into(),
                kind: "string".into(),
                cardinality: "SINGLE".into(),
                value_pattern: "<prompt>".into(),
                ..Definition::default()
            },
        ],
        criteria_links: vec![
            Link {
                name: "POWER".into(),
                function_source: "DLL".into(),
                function_name: "TX_MULTI_VERIFICATION".into(),
                device_name: "WIFI_TEST".into(),
                position: Some(1),
                required: false,
            },
            Link {
                name: "EXPECTED_RESPONSE".into(),
                function_source: "BUILT-IN".into(),
                function_name: "OPEN".into(),
                device_name: "SSH".into(),
                position: Some(1),
                required: false,
            },
        ],
        examples: vec![Example {
            function_source: "DLL".into(),
            device_name: "WIFI_TEST".into(),
            function_name: "TX_MULTI_VERIFICATION".into(),
            script: "DLLWIFI_TEST|TX_MULTI_VERIFICATION|ANT=15,2|NULL|20000|NEXT|FAIL".into(),
            meaning: "Fixture: verify antennas".into(),
        }],
        ..Snapshot::default()
    }
}

fn fixture() -> Engine {
    Engine::new(fixture_snapshot())
}

#[test]
fn list_functions_filters_script_device_and_exposes_convention() -> Result<()> {
    let functions = fixture().list_functions(Some("SSH"))?;
    assert_eq!(functions.len(), 1);
    assert_eq!(functions[0].name, "OPEN");
    assert_eq!(functions[0].convention, Some(1));
    assert_eq!(functions[0].category, "communication");
    Ok(())
}

fn error_candidates<Output: std::fmt::Debug>(result: Result<Output>) -> (String, Vec<String>) {
    match result {
        Err(error) => (error.code().to_string(), error.candidates().to_vec()),
        Ok(output) => panic!("expected an error, got {output:?}"),
    }
}

#[test]
fn unknown_script_devices_suggest_close_script_devices() -> Result<()> {
    let engine = fixture();
    let unknown = |candidates: &[&str]| {
        (
            "unknown_device".to_string(),
            candidates
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
        )
    };
    assert_eq!(
        error_candidates(engine.list_functions(Some("WIFI_TEST"))),
        unknown(&["DLLWIFI_TEST"])
    );
    assert_eq!(
        error_candidates(engine.list_functions(Some("WIFI"))),
        unknown(&["DLLWIFI_TEST"])
    );
    assert_eq!(
        error_candidates(engine.list_functions(Some("DLLSSH"))),
        unknown(&["SSH"])
    );
    assert_eq!(
        error_candidates(engine.list_functions(Some("NOTHING_LIKE_IT"))),
        unknown(&[])
    );
    assert_eq!(
        error_candidates(engine.list_functions(Some(""))),
        ("invalid_input".to_string(), Vec::new())
    );
    assert_eq!(
        error_candidates(engine.list_functions(Some("SSH#QUICK"))),
        ("invalid_input".to_string(), Vec::new())
    );
    let unknown_device_function = engine
        .get_function("WIFI_TEST", "TX_MULTI_VERIFICATION", None)
        .map(|_| ());
    assert_eq!(
        error_candidates(unknown_device_function),
        (
            "unknown_function".to_string(),
            vec!["DLLWIFI_TEST".to_string()]
        )
    );
    let missing_function = engine.get_function("SSH", "MISSING", None).map(|_| ());
    assert!(
        missing_function
            .as_ref()
            .is_err_and(|error| error.to_string() == "unknown function: SSH/MISSING")
    );
    assert_eq!(
        error_candidates(missing_function),
        ("unknown_function".to_string(), Vec::new())
    );
    assert_eq!(engine.list_functions(Some("ssh"))?.len(), 1);
    Ok(())
}

#[test]
fn lowercase_dll_prefix_resolves_the_dll_source() -> Result<()> {
    use script_audit_mcp::devices::{DeviceMatch, MatchedBy};
    let engine = fixture();
    let schema = engine.get_function("dllwifi_test", "tx_multi_verification", None)?;
    assert_eq!(schema.function.source, "DLL");
    assert_eq!(schema.function.name, "TX_MULTI_VERIFICATION");
    assert_eq!(
        engine
            .list_functions(Some("dllwifi_test"))?
            .iter()
            .map(|function| function.name.as_str())
            .collect::<Vec<_>>(),
        vec!["TX_MULTI_VERIFICATION"]
    );
    assert_eq!(
        engine.resolve_device("dllwifi_test")?,
        DeviceMatch {
            script_device: "DLLWIFI_TEST".into(),
            matched_by: MatchedBy::ScriptDevice
        }
    );
    assert_eq!(
        error_candidates(engine.get_function("dll", "OPEN", None)),
        ("invalid_input".to_string(), Vec::new())
    );
    Ok(())
}

#[test]
fn interface_names_alias_only_their_single_script_device() -> Result<()> {
    use script_audit_mcp::devices::{DeviceMatch, MatchedBy};
    let engine = fixture();
    assert_eq!(
        engine.resolve_device("DLLWIFI_TEST#QUICK")?,
        DeviceMatch {
            script_device: "DLLWIFI_TEST#QUICK".into(),
            matched_by: MatchedBy::ScriptDevice
        }
    );
    assert_eq!(
        engine.resolve_device("wifi_test")?,
        DeviceMatch {
            script_device: "DLLWIFI_TEST".into(),
            matched_by: MatchedBy::Interface
        }
    );
    assert_eq!(
        error_candidates(engine.resolve_device("WIFI")),
        (
            "unknown_device".to_string(),
            vec!["DLLWIFI_TEST".to_string()]
        )
    );
    let mut snapshot = fixture_snapshot();
    snapshot.functions.push(Function {
        source: "BUILT-IN".into(),
        interface: "WIFI_TEST".into(),
        name: "PING".into(),
        convention: Some(1),
        ..Function::default()
    });
    assert_eq!(
        Engine::new(snapshot)
            .resolve_device("WIFI_TEST")?
            .matched_by,
        MatchedBy::ScriptDevice
    );
    Ok(())
}

#[test]
fn list_devices_reports_each_reachable_script_device_once() -> Result<()> {
    let mut snapshot = fixture_snapshot();
    snapshot.functions.extend([
        Function {
            source: "BUILT-IN".into(),
            interface: "ssh".into(),
            name: "CLOSE".into(),
            convention: Some(1),
            ..Function::default()
        },
        Function {
            source: "DLL".into(),
            interface: "WIFI_TEST#INVALID".into(),
            name: "UNREACHABLE".into(),
            convention: Some(2),
            ..Function::default()
        },
    ]);
    let engine = Engine::new(snapshot);
    let devices = engine.list_devices()?;
    assert_eq!(engine.catalog_info()?.counts.script_devices, devices.len());
    let rows: Vec<_> = devices
        .iter()
        .map(|row| {
            (
                row.script_device.as_str(),
                row.source.as_str(),
                row.interface.as_str(),
                row.mode_suffixes.clone(),
                row.function_count,
                row.composable_count,
            )
        })
        .collect();
    assert_eq!(
        rows,
        [
            ("SSH", "BUILT-IN", "SSH", vec![], 2, 1),
            (
                "DLLWIFI_TEST",
                "DLL",
                "WIFI_TEST",
                vec!["QUICK".to_string(), "PROXY".to_string()],
                1,
                1
            ),
        ]
    );
    for row in &devices {
        let functions = engine.list_functions(Some(&row.script_device))?;
        assert_eq!(functions.len(), row.function_count);
        assert_eq!(
            functions
                .iter()
                .filter(|function| function.composition_supported)
                .count(),
            row.composable_count
        );
    }
    Ok(())
}

#[test]
fn function_readiness_mirrors_the_web_readiness_verdicts() -> Result<()> {
    use script_audit_mcp::discovery::Readiness;
    use script_audit_mcp::model::{AuditedGrammar, ScriptKeyAudit};

    let mut snapshot = fixture_snapshot();
    let named = |name: &str, scope: &str, keys: Vec<ScriptKeyAudit>| Function {
        source: "DLL".into(),
        interface: "WIFI_TEST".into(),
        name: name.into(),
        convention: Some(2),
        audited_grammar: Some(AuditedGrammar {
            encoding: "named".into(),
            scope: scope.into(),
            script_keys: keys,
        }),
        ..Function::default()
    };
    let key = |name: &str, scope: &str| ScriptKeyAudit {
        criterion: false,
        name: name.into(),
        scope: scope.into(),
    };
    snapshot.functions.extend([
        named("BUNDLE_ONLY", "bundle", vec![key("ANT", "bundle")]),
        named("UNAUDITED", "line", vec![]),
        Function {
            source: "DLL".into(),
            interface: "WIFI_TEST".into(),
            name: "NO_PROFILE".into(),
            convention: Some(2),
            ..Function::default()
        },
    ]);
    for function in ["BUNDLE_ONLY", "UNAUDITED"] {
        snapshot.parameter_links.push(Link {
            name: "ANT".into(),
            function_source: "DLL".into(),
            function_name: function.into(),
            device_name: "WIFI_TEST".into(),
            position: Some(1),
            required: true,
        });
    }
    let engine = Engine::new(snapshot);

    let ready = engine.function_readiness("DLLWIFI_TEST", "TX_MULTI_VERIFICATION", None)?;
    assert_eq!(ready.status, Readiness::Ready);
    assert!(ready.line.ready && ready.bundle.ready);
    assert_eq!(ready.script_device, "DLLWIFI_TEST");
    assert_eq!(ready.parameters[0].name, "ANT");
    assert!(ready.parameters[0].has_definition);
    assert!(
        engine
            .list_functions(Some("DLLWIFI_TEST"))?
            .iter()
            .any(|function| function.name == "TX_MULTI_VERIFICATION"
                && function.composition_supported),
        "line readiness agrees with composition support"
    );

    let bundle = engine.function_readiness("DLLWIFI_TEST", "BUNDLE_ONLY", None)?;
    assert_eq!(bundle.status, Readiness::BundleReady);
    assert!(!bundle.line.ready && bundle.bundle.ready);
    assert_eq!(
        bundle.parameters[0].script_key_scope.as_deref(),
        Some("bundle")
    );
    let grammar = bundle.grammar.as_ref();
    assert_eq!(
        grammar.map(|grammar| grammar.encoding.as_str()),
        Some("named")
    );
    assert_eq!(
        grammar.map(|grammar| grammar.scope.as_str()),
        Some("bundle")
    );

    let unaudited = engine.function_readiness("DLLWIFI_TEST", "UNAUDITED", None)?;
    assert_eq!(unaudited.status, Readiness::NotReady);
    assert_eq!(
        serde_json::to_value(&unaudited.unaudited_keys)
            .map_err(|error| script_audit_mcp::Error::Knowledge(error.to_string()))?,
        serde_json::json!([{"kind": "parameter", "name": "ANT"}])
    );

    let missing = engine.function_readiness("DLLWIFI_TEST", "NO_PROFILE", None)?;
    assert_eq!(missing.status, Readiness::NotReady);
    assert!(missing.grammar.is_none());
    assert!(
        missing
            .line
            .issues
            .iter()
            .any(|issue| issue.code == "unsupported_grammar")
    );

    let mut duplicated = fixture_snapshot();
    duplicated
        .parameter_links
        .push(duplicated.parameter_links[0].clone());
    let duplicated = Engine::new(duplicated).function_readiness(
        "DLLWIFI_TEST",
        "TX_MULTI_VERIFICATION",
        None,
    )?;
    assert_eq!(duplicated.status, Readiness::NotReady);
    assert_eq!(duplicated.line.issues[0].code, "resolution_error");
    Ok(())
}

#[test]
fn get_device_summarizes_readiness_and_resolving_field_scopes() -> Result<()> {
    let mut snapshot = fixture_snapshot();
    snapshot.functions.push(Function {
        source: "DLL".into(),
        interface: "WIFI_TEST".into(),
        name: "RX".into(),
        convention: Some(2),
        ..Function::default()
    });
    snapshot.parameter_links.extend([
        Link {
            name: "ANT".into(),
            function_source: "DLL".into(),
            function_name: "RX".into(),
            device_name: "WIFI_TEST".into(),
            position: Some(1),
            required: true,
        },
        Link {
            name: "UNDEFINED".into(),
            function_source: "DLL".into(),
            function_name: "RX".into(),
            device_name: "WIFI_TEST".into(),
            position: Some(2),
            required: false,
        },
    ]);
    let engine = Engine::new(snapshot);
    let device = serde_json::to_value(engine.get_device("DLLWIFI_TEST")?)
        .map_err(|error| script_audit_mcp::Error::Knowledge(error.to_string()))?;
    assert_eq!(
        device,
        serde_json::json!({
            "script_device": "DLLWIFI_TEST",
            "source": "DLL",
            "interface": "WIFI_TEST",
            "mode_suffixes": ["QUICK", "PROXY"],
            "function_count": 2,
            "composable_count": 1,
            "readiness": {"ready": 1, "bundle_ready": 0, "not_ready": 1},
            "fields": [
                {"kind": "parameter", "name": "ANT", "resolutions": ["scoped"]},
                {"kind": "parameter", "name": "UNDEFINED", "resolutions": ["missing"]},
                {"kind": "criterion", "name": "POWER", "resolutions": ["global"]}
            ]
        })
    );
    assert_eq!(
        engine
            .get_device("WIFI")
            .map_err(|error| error.code())
            .err(),
        Some("unknown_device")
    );
    Ok(())
}

#[test]
fn function_rows_filter_page_and_project_deterministically() -> Result<()> {
    use script_audit_mcp::discovery::FunctionQuery;

    let mut snapshot = fixture_snapshot();
    snapshot.functions.extend([
        Function {
            source: "BUILT-IN".into(),
            interface: "SSH".into(),
            name: "CLOSE".into(),
            convention: Some(1),
            category: "Communication".into(),
            execution_phase: "teardown".into(),
            ..Function::default()
        },
        Function {
            source: "BUILT-IN".into(),
            interface: "SSH".into(),
            name: "SEND".into(),
            convention: Some(1),
            category: "communication".into(),
            execution_phase: "test".into(),
            ..Function::default()
        },
    ]);
    let engine = Engine::new(snapshot);
    let page = |query: FunctionQuery| engine.list_function_rows(&query);
    let names = |page: &script_audit_mcp::discovery::FunctionPage| {
        page.functions
            .iter()
            .map(|row| row["name"].as_str().unwrap_or_default().to_string())
            .collect::<Vec<_>>()
    };

    let all = page(FunctionQuery::default())?;
    assert_eq!(
        names(&all),
        ["CLOSE", "OPEN", "SEND", "TX_MULTI_VERIFICATION"]
    );
    assert_eq!(all.next_cursor, None);
    let open = &all.functions[1];
    assert_eq!(open["script_device"], "SSH");
    assert_eq!(open["readiness"], "ready");
    assert_eq!(open["category"], "communication");
    assert_eq!(all.functions[0]["readiness"], "not_ready");

    let communication = page(FunctionQuery {
        category: Some("COMMUNICATION".into()),
        execution_phase: Some("test".into()),
        ..FunctionQuery::default()
    })?;
    assert_eq!(names(&communication), ["SEND"]);
    let composable = page(FunctionQuery {
        device: Some("SSH".into()),
        composable_only: Some(true),
        ..FunctionQuery::default()
    })?;
    assert_eq!(names(&composable), ["OPEN"]);
    // composable_only scores before the page: CLOSE sorts first but is unsupported.
    let composable_page = page(FunctionQuery {
        composable_only: Some(true),
        limit: Some(1),
        ..FunctionQuery::default()
    })?;
    assert_eq!(names(&composable_page), ["OPEN"]);
    assert_eq!(composable_page.next_cursor.as_deref(), Some("fn1.1"));
    // Filters combine before the page: the only "instrument_control" row sorts last.
    let filtered_page = page(FunctionQuery {
        category: Some("instrument_control".into()),
        limit: Some(1),
        ..FunctionQuery::default()
    })?;
    assert_eq!(names(&filtered_page), ["TX_MULTI_VERIFICATION"]);
    assert_eq!(filtered_page.next_cursor, None);

    let mut cursor = None;
    let mut paged = Vec::new();
    loop {
        let next = page(FunctionQuery {
            limit: Some(3),
            cursor: cursor.take(),
            ..FunctionQuery::default()
        })?;
        assert!(next.functions.len() <= 3);
        paged.extend(names(&next));
        match next.next_cursor {
            Some(next) => cursor = Some(next),
            None => break,
        }
    }
    assert_eq!(paged, names(&all));
    let exact = page(FunctionQuery {
        limit: Some(4),
        ..FunctionQuery::default()
    })?;
    assert_eq!(
        exact.next_cursor, None,
        "an exactly full page has no next cursor"
    );

    let projected = page(FunctionQuery {
        limit: Some(1),
        fields: Some(vec!["name".into(), "readiness".into()]),
        ..FunctionQuery::default()
    })?;
    assert_eq!(
        serde_json::Value::Object(projected.functions[0].clone()),
        serde_json::json!({"name": "CLOSE", "readiness": "not_ready"})
    );

    for (query, field) in [
        (
            FunctionQuery {
                fields: Some(vec!["bogus".into()]),
                ..FunctionQuery::default()
            },
            "fields",
        ),
        (
            FunctionQuery {
                limit: Some(0),
                ..FunctionQuery::default()
            },
            "limit",
        ),
        (
            FunctionQuery {
                limit: Some(501),
                ..FunctionQuery::default()
            },
            "limit",
        ),
        (
            FunctionQuery {
                cursor: Some("garbage".into()),
                ..FunctionQuery::default()
            },
            "cursor",
        ),
    ] {
        match page(query) {
            Err(script_audit_mcp::Error::InvalidInput { field: got, .. }) => assert_eq!(got, field),
            other => panic!("{field}: expected invalid input, got {other:?}"),
        }
    }
    Ok(())
}

#[test]
fn function_fields_match_get_function_for_one_or_every_device_function() -> Result<()> {
    let mut snapshot = fixture_snapshot();
    snapshot.functions.push(Function {
        source: "DLL".into(),
        interface: "WIFI_TEST".into(),
        name: "RX".into(),
        convention: Some(2),
        ..Function::default()
    });
    snapshot.criteria_links.push(Link {
        name: "POWER".into(),
        function_source: "DLL".into(),
        function_name: "RX".into(),
        device_name: "WIFI_TEST".into(),
        position: Some(1),
        required: true,
    });
    let engine = Engine::new(snapshot);
    let every = engine.list_function_fields("DLLWIFI_TEST", None, None)?;
    assert_eq!(
        every
            .functions
            .iter()
            .map(|fields| fields.name.as_str())
            .collect::<Vec<_>>(),
        ["RX", "TX_MULTI_VERIFICATION"]
    );
    for fields in &every.functions {
        let schema = engine.get_function("DLLWIFI_TEST", &fields.name, None)?;
        let expected = serde_json::json!({
            "device_scope": schema.device_scope,
            "parameters": schema.parameters,
            "criteria": schema.criteria,
        });
        let actual = serde_json::json!({
            "device_scope": fields.device_scope,
            "parameters": fields.parameters,
            "criteria": fields.criteria,
        });
        assert_eq!(actual, expected, "{}", fields.name);
    }
    let one = engine.list_function_fields("DLLWIFI_TEST", Some("rx"), None)?;
    assert_eq!(one.functions.len(), 1);
    assert_eq!(one.functions[0].criteria[0].name, "POWER");
    assert!(one.functions[0].criteria[0].definition.is_some());
    assert_eq!(
        engine
            .list_function_fields("DLLWIFI_TEST", Some("MISSING"), None)
            .map_err(|error| error.code())
            .err(),
        Some("unknown_function")
    );
    Ok(())
}

#[test]
fn definition_lookups_label_scopes_and_find_each_linking_function_once() -> Result<()> {
    use script_audit_mcp::discovery::FieldKind;

    let mut snapshot = fixture_snapshot();
    snapshot.parameter_definitions.push(Definition {
        name: "ANT".into(),
        kind: "int".into(),
        description: "Global antenna".into(),
        ..Definition::default()
    });
    snapshot.functions.push(Function {
        source: "DLL".into(),
        interface: "BT_TEST".into(),
        name: "TX_MULTI_VERIFICATION".into(),
        convention: Some(2),
        ..Function::default()
    });
    snapshot.parameter_links.push(Link {
        name: "ANT".into(),
        function_source: "DLL".into(),
        function_name: "TX_MULTI_VERIFICATION".into(),
        device_name: String::new(),
        position: Some(3),
        required: false,
    });
    let engine = Engine::new(snapshot);
    let json = |value: serde_json::Result<serde_json::Value>| {
        value.map_err(|error| script_audit_mcp::Error::Knowledge(error.to_string()))
    };

    let every = json(serde_json::to_value(engine.get_definition(
        FieldKind::Parameter,
        "ant",
        None,
    )?))?;
    assert_eq!(every["kind"], "parameter");
    assert_eq!(
        every["definitions"].as_array().map(|rows| rows
            .iter()
            .map(|row| (row["resolution"].clone(), row["device_name"].clone()))
            .collect::<Vec<_>>()),
        Some(vec![
            (serde_json::json!("global"), serde_json::json!("")),
            (serde_json::json!("scoped"), serde_json::json!("WIFI_TEST")),
        ])
    );
    let scoped = engine.get_definition(FieldKind::Parameter, "ANT", Some("bt_test"))?;
    assert_eq!(scoped.definitions.len(), 1, "other scopes are excluded");
    assert!(
        engine
            .get_definition(FieldKind::Criterion, "NOPE", None)?
            .definitions
            .is_empty()
    );

    let users = json(serde_json::to_value(engine.find_functions_using(
        FieldKind::Parameter,
        "ANT",
        None,
    )?))?;
    assert_eq!(
        users["functions"],
        serde_json::json!([
            {"script_device": "DLLBT_TEST", "source": "DLL", "interface": "BT_TEST",
             "name": "TX_MULTI_VERIFICATION", "link_scope": "", "position": 3, "required": false},
            {"script_device": "DLLWIFI_TEST", "source": "DLL", "interface": "WIFI_TEST",
             "name": "TX_MULTI_VERIFICATION", "link_scope": "WIFI_TEST", "position": 1, "required": true}
        ])
    );
    let power = engine.find_functions_using(FieldKind::Criterion, "power", None)?;
    assert_eq!(power.functions.len(), 1);
    assert!(
        engine
            .find_functions_using(FieldKind::Criterion, "NOPE", None)?
            .functions
            .is_empty()
    );
    Ok(())
}

#[test]
fn search_catalog_ranks_name_matches_above_descriptions() -> Result<()> {
    use script_audit_mcp::discovery::{SearchKind, SearchQuery};

    let mut snapshot = fixture_snapshot();
    snapshot.functions[0].description = "Open an SSH session to the antenna controller".into();
    snapshot.functions.push(Function {
        source: "DLL".into(),
        interface: "WIFI_TEST".into(),
        name: "ANT_SWITCH".into(),
        convention: Some(2),
        ..Function::default()
    });
    let engine = Engine::new(snapshot);
    let search = |query: &str, kinds: Option<Vec<SearchKind>>, limit: Option<u32>| {
        engine.search_catalog(&SearchQuery {
            query: query.into(),
            kinds,
            limit,
        })
    };
    let hits = search("ANT", None, None)?;
    let identities: Vec<_> = hits
        .hits
        .iter()
        .map(|hit| {
            (
                serde_json::to_value(hit.kind).unwrap_or_default(),
                hit.name.as_str(),
                hit.matched_in.as_str(),
            )
        })
        .collect();
    assert_eq!(
        identities,
        [
            (serde_json::json!("parameter"), "ANT", "name"),
            (serde_json::json!("function"), "ANT_SWITCH", "name"),
            (serde_json::json!("function"), "OPEN", "description"),
        ]
    );
    assert_eq!(hits.hits[1].script_device.as_deref(), Some("DLLWIFI_TEST"));
    assert_eq!(hits.hits[0].device_scope.as_deref(), Some("WIFI_TEST"));
    assert!(hits.hits[2].snippet.to_lowercase().contains("antenna"));

    let functions = search("ant", Some(vec![SearchKind::Function]), Some(1))?;
    assert_eq!(functions.hits.len(), 1);
    assert_eq!(functions.hits[0].name, "ANT_SWITCH");
    let criteria = search("power", Some(vec![SearchKind::Criterion]), None)?;
    assert_eq!(criteria.hits.len(), 1);
    assert_eq!(criteria.hits[0].device_scope.as_deref(), Some(""));

    for (query, limit, field) in [
        ("  ", None, "query"),
        ("ant", Some(0), "limit"),
        ("ant", Some(101), "limit"),
    ] {
        match search(query, None, limit) {
            Err(script_audit_mcp::Error::InvalidInput { field: got, .. }) => assert_eq!(got, field),
            other => panic!("{field}: expected invalid input, got {other:?}"),
        }
    }
    Ok(())
}

#[test]
fn catalog_info_counts_rows_and_hashes_every_catalog_change() -> Result<()> {
    use script_audit_mcp::model::{AuditedGrammar, OwnedDefinition, ScriptKeyAudit};

    let info = fixture().catalog_info()?;
    assert_eq!(info.contract, "legacy");
    assert_eq!(info.revision_source, "content_hash");
    let hex = info
        .revision
        .strip_prefix("sha256:")
        .unwrap_or_else(|| panic!("revision {}", info.revision));
    assert_eq!(hex.len(), 64);
    assert!(hex.bytes().all(|byte| byte.is_ascii_hexdigit()));
    let counts = &info.counts;
    assert_eq!(
        (
            counts.functions,
            counts.script_devices,
            counts.parameter_definitions,
            counts.criteria_definitions,
            counts.parameter_links,
            counts.criteria_links,
            counts.examples,
            counts.audited_grammars,
            counts.script_key_audits,
        ),
        (2, 2, 2, 2, 2, 2, 1, 0, 0)
    );
    assert_eq!(fixture().catalog_info()?.revision, info.revision);

    let mut changed = fixture_snapshot();
    changed.examples[0].meaning.push('!');
    assert_ne!(Engine::new(changed).catalog_info()?.revision, info.revision);

    let mut audited = fixture_snapshot();
    audited.functions[1].audited_grammar = Some(AuditedGrammar {
        encoding: "named".into(),
        scope: "line".into(),
        script_keys: vec![ScriptKeyAudit {
            criterion: false,
            name: "ANT".into(),
            scope: "line".into(),
        }],
    });
    let audited_info = Engine::new(audited.clone()).catalog_info()?;
    assert_eq!(audited_info.contract, "mcp_v1");
    assert_eq!(audited_info.counts.audited_grammars, 1);
    assert_eq!(audited_info.counts.script_key_audits, 1);
    assert_ne!(audited_info.revision, info.revision);
    if let Some(grammar) = audited.functions[1].audited_grammar.as_mut() {
        grammar.script_keys[0].scope = "bundle".into();
    }
    assert_ne!(
        Engine::new(audited).catalog_info()?.revision,
        audited_info.revision
    );

    let mut owned = fixture_snapshot();
    owned.owned_parameter_definitions.push(OwnedDefinition {
        function_source: "DLL".into(),
        function_interface: "WIFI_TEST".into(),
        function_name: "TX_MULTI_VERIFICATION".into(),
        definition: owned.parameter_definitions[0].clone(),
    });
    let owned_info = Engine::new(owned.clone()).catalog_info()?;
    assert_ne!(owned_info.revision, info.revision);
    owned.owned_parameter_definitions[0]
        .definition
        .value_pattern
        .push('!');
    assert_ne!(
        Engine::new(owned).catalog_info()?.revision,
        owned_info.revision
    );
    Ok(())
}

#[test]
fn parse_line_splits_fields_and_annotates_definitions() -> Result<()> {
    use script_audit_mcp::discovery::{FieldResolution, PayloadEncoding};

    let engine = fixture();
    let named = engine.parse_line(
        "DLLWIFI_TEST|TX_MULTI_VERIFICATION|ANT=15,2&FOO=1&*V:Common#|POWER=5|20000|NEXT|FAIL|ErrCODE:E1",
        None,
    )?;
    assert_eq!(named.device.as_deref(), Some("DLLWIFI_TEST"));
    assert_eq!(named.function.as_deref(), Some("TX_MULTI_VERIFICATION"));
    assert_eq!(named.source.as_deref(), Some("DLL"));
    assert_eq!(named.interface.as_deref(), Some("WIFI_TEST"));
    assert_eq!(named.convention, Some(2));
    assert_eq!(named.timeout.as_deref(), Some("20000"));
    assert_eq!(named.pass_path.as_deref(), Some("NEXT"));
    assert_eq!(named.fail_path.as_deref(), Some("FAIL"));
    assert_eq!(named.error_code.as_deref(), Some("ErrCODE:E1"));
    let parameters = &named.parameters;
    assert_eq!(parameters.encoding, PayloadEncoding::Named);
    assert_eq!(parameters.section_references, ["*V:Common#"]);
    let summary: Vec<_> = parameters
        .fields
        .iter()
        .map(|field| {
            (
                field.name.as_str(),
                field.value.as_str(),
                field.linked,
                field.resolution,
                field
                    .definition
                    .as_ref()
                    .map(|definition| definition.kind.as_str()),
            )
        })
        .collect();
    assert_eq!(
        summary,
        [
            ("ANT", "15,2", true, FieldResolution::Scoped, Some("int")),
            ("FOO", "1", false, FieldResolution::Missing, None),
        ]
    );
    let criteria = &named.criteria;
    assert_eq!(criteria.encoding, PayloadEncoding::Named);
    assert_eq!(criteria.fields.len(), 1);
    assert_eq!(criteria.fields[0].name, "POWER");
    assert_eq!(criteria.fields[0].value, "5");
    assert_eq!(criteria.fields[0].resolution, FieldResolution::Global);

    let raw = engine.parse_line("SSH|OPEN|DUT@echo|NULL|1|NEXT|FAIL", None)?;
    assert_eq!(raw.parameters.encoding, PayloadEncoding::Raw);
    assert_eq!(raw.parameters.fields.len(), 1);
    assert_eq!(raw.parameters.fields[0].name, "SESSION_PAYLOAD");
    assert_eq!(raw.parameters.fields[0].value, "DUT@echo");
    assert_eq!(raw.parameters.fields[0].resolution, FieldResolution::Scoped);
    assert_eq!(raw.criteria.encoding, PayloadEncoding::Null);
    assert!(raw.criteria.fields.is_empty());
    assert_eq!(raw.pass_path.as_deref(), Some("NEXT"));
    assert_eq!(raw.fail_path.as_deref(), Some("FAIL"));

    let unknown = engine.parse_line("SSH|NOPE|A=1|NULL|1|NEXT|FAIL", None)?;
    assert_eq!(unknown.function.as_deref(), Some("NOPE"));
    assert_eq!(unknown.interface, None);
    assert_eq!(unknown.parameters.encoding, PayloadEncoding::Unknown);
    assert_eq!(unknown.parameters.raw, "A=1");
    assert!(unknown.parameters.fields.is_empty());
    assert!(
        unknown
            .diagnostics
            .iter()
            .any(|issue| issue.code == "unknown_function"),
        "{:?}",
        unknown.diagnostics
    );
    Ok(())
}

const WRAPPED_TX_FRAGMENT: &str = "[TX_6G_11AG_BW20_OFDM6#ErrCode:TX_VERIFY]\n; // ----- 11AG OFDM6 CH33 -----\n6115_11AG_BW20_OFDM6 = \"MACRO|TX_MULTI_VERIFICATION|BAND=6G&STANDARD=11AG&FREQ=6115&BW=20&DATA_RATE=OFDM6&TX_TARGET_POWER=*V:6G_TX_TARGET-11AG_BW20_OFDM6_POWER#|Criteria=6G_TX_11AG_OFDM6_SPEC|500000|QUIT|FAIL\"";

#[test]
fn parse_line_explains_ini_wrapped_effective_script() -> Result<()> {
    use script_audit_mcp::InputKind;

    let parsed = fixture().parse_line(WRAPPED_TX_FRAGMENT, None)?;

    assert_eq!(parsed.line, WRAPPED_TX_FRAGMENT);
    assert!(
        parsed
            .effective_line
            .starts_with("MACRO|TX_MULTI_VERIFICATION|")
    );
    assert_eq!(parsed.input_context.kind, InputKind::IniFragment);
    assert_eq!(
        parsed.input_context.section_header.as_deref(),
        Some("[TX_6G_11AG_BW20_OFDM6#ErrCode:TX_VERIFY]")
    );
    assert_eq!(
        parsed.input_context.row_label.as_deref(),
        Some("6115_11AG_BW20_OFDM6")
    );
    assert_eq!(parsed.device.as_deref(), Some("MACRO"));
    assert_eq!(parsed.function.as_deref(), Some("TX_MULTI_VERIFICATION"));
    assert_eq!(parsed.timeout.as_deref(), Some("500000"));
    assert_eq!(parsed.pass_path.as_deref(), Some("QUIT"));
    assert_eq!(parsed.fail_path.as_deref(), Some("FAIL"));
    assert!(
        parsed
            .diagnostics
            .iter()
            .any(|issue| issue.code == "wrapped_input"),
        "{:?}",
        parsed.diagnostics
    );
    Ok(())
}

#[test]
fn validate_line_explains_ini_wrapped_effective_script() -> Result<()> {
    let report = fixture().validate_line(WRAPPED_TX_FRAGMENT, None)?;

    assert_eq!(report.status, ValidationStatus::Incomplete);
    assert!(
        report
            .effective_line
            .starts_with("MACRO|TX_MULTI_VERIFICATION|")
    );
    assert_eq!(report.segments[0], "MACRO");
    assert_eq!(report.segments[1], "TX_MULTI_VERIFICATION");
    assert!(
        report
            .diagnostics
            .iter()
            .any(|issue| issue.code == "wrapped_input")
    );
    Ok(())
}

#[test]
fn parse_line_raw_script_response_remains_compatible() -> Result<()> {
    use script_audit_mcp::InputKind;

    let line = "DLLWIFI_TEST|TX_MULTI_VERIFICATION|ANT=15,2|POWER=5dB|20000|NEXT|FAIL";
    let parsed = fixture().parse_line(line, None)?;

    assert_eq!(parsed.line, line);
    assert_eq!(parsed.effective_line, line);
    assert_eq!(parsed.input_context.kind, InputKind::ScriptLine);
    assert_eq!(parsed.device.as_deref(), Some("DLLWIFI_TEST"));
    assert_eq!(parsed.function.as_deref(), Some("TX_MULTI_VERIFICATION"));
    assert_eq!(parsed.timeout.as_deref(), Some("20000"));
    assert_eq!(parsed.pass_path.as_deref(), Some("NEXT"));
    assert_eq!(parsed.fail_path.as_deref(), Some("FAIL"));

    let malformed = fixture().validate_line("SSH|OPEN", None)?;
    assert_eq!(malformed.status, ValidationStatus::Invalid);
    assert!(
        malformed
            .diagnostics
            .iter()
            .any(|issue| issue.code == "field_count")
    );
    Ok(())
}

#[test]
fn parse_line_classifies_dynamic_macro_without_catalog_alias() -> Result<()> {
    use script_audit_mcp::discovery::PayloadEncoding;
    use script_audit_mcp::model::DispatchKind;

    let parsed = fixture().parse_line(
        "MACRO|TX_MULTI_VERIFICATION|BAND=6G&STANDARD=11AG|Criteria=6G_TX_11AG_OFDM6_SPEC|500000|QUIT|FAIL",
        None,
    )?;

    assert_eq!(parsed.dispatch_kind, DispatchKind::MacroInvocation);
    assert_eq!(parsed.parameters.encoding, PayloadEncoding::Named);
    assert_eq!(parsed.criteria.encoding, PayloadEncoding::Named);
    assert_eq!(parsed.parameters.fields[0].name, "BAND");
    assert_eq!(parsed.parameters.fields[0].value, "6G");
    assert_eq!(parsed.parameters.fields[1].name, "STANDARD");
    assert!(
        parsed
            .parameters
            .fields
            .iter()
            .all(|field| !field.linked && field.definition.is_none())
    );
    assert_eq!(parsed.criteria.fields[0].name, "Criteria");
    let Some(invocation) = parsed.macro_invocation.as_ref() else {
        return Err(script_audit_mcp::Error::Knowledge(
            "missing macro invocation".into(),
        ));
    };
    assert_eq!(invocation.target, "TX_MULTI_VERIFICATION");
    assert_eq!(invocation.parameters.fields.len(), 2);
    assert_eq!(invocation.criteria.fields.len(), 1);
    Ok(())
}

#[test]
fn validate_line_dynamic_macro_reports_definition_unavailable() -> Result<()> {
    let report = fixture().validate_line(
        "MACRO|TX_MULTI_VERIFICATION|BAND=6G|Criteria=SPEC|500000|QUIT|FAIL",
        None,
    )?;

    assert_eq!(report.status, ValidationStatus::Incomplete);
    assert!(
        report
            .diagnostics
            .iter()
            .any(|issue| issue.code == "macro_definition_unavailable")
    );
    assert!(
        !report
            .diagnostics
            .iter()
            .any(|issue| issue.code == "unknown_function")
    );
    Ok(())
}

#[test]
fn validate_line_dynamic_macro_allows_null_payloads() -> Result<()> {
    let report = fixture().validate_line(
        "MACRO|TX_MULTI_VERIFICATION|NULL|NULL|500000|QUIT|FAIL",
        None,
    )?;

    assert_eq!(report.status, ValidationStatus::Incomplete);
    assert!(!report.diagnostics.iter().any(|issue| matches!(
        issue.code.as_str(),
        "invalid_assignment" | "unexpected_value"
    )));
    Ok(())
}

#[test]
fn validate_line_dynamic_macro_rejects_definite_syntax_error() -> Result<()> {
    for (line, field, code) in [
        (
            "MACRO|TX_MULTI_VERIFICATION|BAND=6G&BAND=5G|NULL|500000|QUIT|FAIL",
            "params.BAND",
            "duplicate_key",
        ),
        (
            "MACRO|TX_MULTI_VERIFICATION|BAND=6G&band=5G|NULL|500000|QUIT|FAIL",
            "params.band",
            "duplicate_key",
        ),
        (
            "MACRO|TX_MULTI_VERIFICATION|TX_TARGET_POWER=*V:Broken|NULL|500000|QUIT|FAIL",
            "params.TX_TARGET_POWER",
            "invalid_reference",
        ),
    ] {
        let report = fixture().validate_line(line, None)?;
        assert_eq!(report.status, ValidationStatus::Invalid, "{line}");
        assert!(
            report
                .diagnostics
                .iter()
                .any(|issue| issue.field == field && issue.code == code),
            "{line}: {:?}",
            report.diagnostics
        );
    }
    Ok(())
}

#[test]
fn parse_line_does_not_alias_macro_target_to_dll_function() -> Result<()> {
    use script_audit_mcp::model::DispatchKind;

    let parsed = fixture().parse_line(
        "MACRO|TX_MULTI_VERIFICATION|BAND=6G|Criteria=SPEC|500000|QUIT|FAIL",
        None,
    )?;

    assert_eq!(parsed.dispatch_kind, DispatchKind::MacroInvocation);
    assert_eq!(parsed.source, None);
    assert_eq!(parsed.interface, None);
    assert_eq!(parsed.convention, None);
    Ok(())
}

#[test]
fn line_guidance_reports_context_and_unit_evidence() -> Result<()> {
    let wrapped = fixture().validate_line(WRAPPED_TX_FRAGMENT, None)?;
    let wrapper = wrapped
        .diagnostics
        .iter()
        .find(|issue| issue.code == "wrapped_input")
        .ok_or_else(|| script_audit_mcp::Error::Knowledge("missing wrapper diagnostic".into()))?;
    assert_eq!(
        wrapper.suggested_tool.as_deref(),
        Some("validate_ini_bundle")
    );
    assert!(
        wrapper
            .suggested_action
            .as_deref()
            .is_some_and(|action| action.contains("INI"))
    );

    let macro_issue = wrapped
        .diagnostics
        .iter()
        .find(|issue| issue.code == "macro_definition_unavailable")
        .ok_or_else(|| script_audit_mcp::Error::Knowledge("missing MACRO diagnostic".into()))?;
    assert!(
        macro_issue
            .suggested_action
            .as_deref()
            .is_some_and(|action| action.contains("MACRO_LIST.ini"))
    );

    let unit = fixture().validate_line(
        "DLLWIFI_TEST|TX_MULTI_VERIFICATION|ANT=15,2|POWER=5PPM|20000|NEXT|FAIL",
        None,
    )?;
    let mismatch = unit
        .diagnostics
        .iter()
        .find(|issue| issue.code == "pattern_violation" || issue.code == "type_violation")
        .ok_or_else(|| script_audit_mcp::Error::Knowledge("missing unit mismatch".into()))?;
    assert!(
        mismatch
            .expected
            .as_deref()
            .is_some_and(|expected| expected.contains("dB"))
    );
    assert_eq!(mismatch.actual.as_deref(), Some("5PPM"));
    Ok(())
}

#[test]
fn list_examples_filters_by_device_function_and_text_and_pages() -> Result<()> {
    use script_audit_mcp::discovery::ExampleQuery;

    let mut snapshot = fixture_snapshot();
    snapshot.examples.push(Example {
        function_source: "BUILT-IN".into(),
        device_name: "SSH".into(),
        function_name: "OPEN".into(),
        script: "SSH|OPEN|dut@echo|NULL|500|NEXT|FAIL".into(),
        meaning: "Open a DUT session".into(),
    });
    let engine = Engine::new(snapshot);
    let list = |device: Option<&str>, function: Option<&str>, query: Option<&str>| {
        engine.list_examples(&ExampleQuery {
            device: device.map(Into::into),
            function: function.map(Into::into),
            query: query.map(Into::into),
            ..ExampleQuery::default()
        })
    };
    let scripts = |page: script_audit_mcp::discovery::ExamplePage| {
        page.examples
            .into_iter()
            .map(|example| example.function_name)
            .collect::<Vec<_>>()
    };
    assert_eq!(
        scripts(list(None, None, None)?),
        ["OPEN", "TX_MULTI_VERIFICATION"]
    );
    assert_eq!(scripts(list(Some("SSH"), None, None)?), ["OPEN"]);
    assert_eq!(
        scripts(list(
            Some("DLLWIFI_TEST"),
            Some("tx_multi_verification"),
            None
        )?),
        ["TX_MULTI_VERIFICATION"]
    );
    assert_eq!(scripts(list(None, Some("open"), None)?), ["OPEN"]);
    assert_eq!(
        scripts(list(None, None, Some("ANTENNAS"))?),
        ["TX_MULTI_VERIFICATION"]
    );
    assert_eq!(scripts(list(None, None, Some("dut@echo"))?), ["OPEN"]);
    assert!(scripts(list(Some("SSH"), None, Some("antennas"))?).is_empty());
    assert_eq!(
        list(Some("WIFI"), None, None)
            .map_err(|error| error.code())
            .err(),
        Some("unknown_device")
    );
    assert_eq!(
        list(Some("SSH"), Some("MISSING"), None)
            .map_err(|error| error.code())
            .err(),
        Some("unknown_function")
    );

    let first = engine.list_examples(&ExampleQuery {
        limit: Some(1),
        ..ExampleQuery::default()
    })?;
    assert_eq!(first.examples.len(), 1);
    assert_eq!(first.total_matches, 2);
    assert!(serde_json::to_value(&first).is_ok_and(|value| value.get("next_cursor").is_none()));
    let second = engine.list_examples(&ExampleQuery {
        limit: Some(1),
        cursor: first.next_cursor.clone(),
        ..ExampleQuery::default()
    })?;
    assert_eq!(second.examples[0].function_name, "TX_MULTI_VERIFICATION");
    assert_eq!(second.next_cursor, None);

    let mut snapshot = fixture_snapshot();
    let template = snapshot.examples[0].clone();
    snapshot.examples = (0..60)
        .map(|index| Example {
            script: format!("{}-{index}", template.script),
            ..template.clone()
        })
        .collect();
    let all = Engine::new(snapshot).list_examples(&ExampleQuery::default())?;
    assert_eq!(all.total_matches, 60);
    assert_eq!(all.examples.len(), 60);
    assert!(serde_json::from_value::<ExampleQuery>(serde_json::json!({"cursor":"old"})).is_err());
    Ok(())
}

#[test]
fn list_functions_preserves_script_device_resolution_for_support() -> Result<()> {
    let mut snapshot = fixture_snapshot();
    snapshot.functions.extend([
        Function {
            interface: "ssh".into(),
            name: "open".into(),
            ..snapshot.functions[0].clone()
        },
        Function {
            interface: "WIFI_TEST#QUICK".into(),
            name: "tx_multi_verification".into(),
            ..snapshot.functions[1].clone()
        },
        Function {
            interface: "WIFI_TEST#INVALID".into(),
            ..snapshot.functions[1].clone()
        },
    ]);
    let engine = Engine::new(snapshot);
    let listed = engine
        .list_functions(None)?
        .into_iter()
        .map(|row| (row.interface, row.name, row.composition_supported))
        .collect::<Vec<_>>();
    assert_eq!(
        listed,
        [
            ("SSH".into(), "OPEN".into(), false),
            ("ssh".into(), "open".into(), false),
            ("WIFI_TEST".into(), "TX_MULTI_VERIFICATION".into(), true),
            (
                "WIFI_TEST#INVALID".into(),
                "TX_MULTI_VERIFICATION".into(),
                false
            ),
            (
                "WIFI_TEST#QUICK".into(),
                "tx_multi_verification".into(),
                true
            ),
        ]
    );
    let filtered = engine.list_functions(Some("DLLwifi_test#PROXY"))?;
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0].interface, "WIFI_TEST");
    assert!(filtered[0].composition_supported);
    Ok(())
}

#[test]
fn list_functions_keeps_scoped_syntax_and_key_audits_separate() -> Result<()> {
    use script_audit_mcp::model::{AuditedGrammar, ScriptKeyAudit};

    let mut snapshot = Snapshot::default();
    let repeated = "<first>,<second>,...";
    for (interface, cardinality, value_pattern, allowed_values, audited) in [
        ("A", "MULTIPLE", repeated, "[A-Z]", true),
        ("B", "SINGLE", repeated, "[A-Z]", true),
        ("C", "MULTIPLE", repeated, "letters", true),
        ("D", "MULTIPLE", repeated, "[A-Z]", false),
        ("E", "MULTIPLE", repeated, "[A-Z]", true),
        ("F", "MULTIPLE", "[<optional>]", "[A-Z]", true),
    ] {
        snapshot.functions.push(Function {
            source: "DLL".into(),
            interface: interface.into(),
            name: "OP".into(),
            convention: Some(2),
            audited_grammar: Some(AuditedGrammar {
                encoding: "named".into(),
                scope: "line".into(),
                script_keys: if audited {
                    vec![ScriptKeyAudit {
                        criterion: false,
                        name: "VALUE".into(),
                        scope: "line".into(),
                    }]
                } else {
                    vec![]
                },
            }),
            ..Function::default()
        });
        snapshot.parameter_links.push(Link {
            name: "VALUE".into(),
            function_source: "DLL".into(),
            function_name: "OP".into(),
            device_name: interface.into(),
            ..Link::default()
        });
        snapshot.parameter_definitions.push(Definition {
            name: "VALUE".into(),
            device_name: interface.into(),
            kind: "string".into(),
            cardinality: cardinality.into(),
            value_pattern: value_pattern.into(),
            allowed_values: allowed_values.into(),
            ..Definition::default()
        });
    }
    let engine = Engine::new(snapshot);
    let listed = engine.list_functions(None)?;
    assert_eq!(
        listed
            .iter()
            .map(|row| (row.interface.as_str(), row.composition_supported))
            .collect::<Vec<_>>(),
        [
            ("A", true),
            ("B", false),
            ("C", false),
            ("D", false),
            ("E", true),
            ("F", false)
        ]
    );
    for row in listed {
        let schema = engine.get_function(&format!("DLL{}", row.interface), &row.name, None)?;
        assert_eq!(
            row.composition_supported,
            schema.function.composition_supported
        );
    }
    Ok(())
}

#[test]
fn get_function_resolves_scoped_schema_and_preserves_examples() -> Result<()> {
    let schema = fixture().get_function("DLLWIFI_TEST#QUICK", "TX_MULTI_VERIFICATION", None)?;
    assert_eq!(schema.device_scope, "WIFI_TEST");
    assert_eq!(schema.parameters.len(), 1);
    assert!(schema.parameters[0].required);
    let definition = schema.parameters[0].definition.as_ref().ok_or_else(|| {
        script_audit_mcp::Error::Knowledge("fixture definition is missing".into())
    })?;
    assert_eq!(definition.value_pattern, "<ant1>,<ant2>...");
    assert_eq!(definition.default_value.as_deref(), Some("15"));
    assert_eq!(definition.cardinality, "MULTIPLE");
    assert_eq!(
        schema.examples[0].script,
        "DLLWIFI_TEST|TX_MULTI_VERIFICATION|ANT=15,2|NULL|20000|NEXT|FAIL"
    );
    Ok(())
}

#[test]
fn examples_follow_case_insensitive_function_resolution() -> Result<()> {
    let mut snapshot = fixture_snapshot();
    let canonical = snapshot.examples[0].clone();
    let lowercase = Example {
        script: canonical
            .script
            .replace("|TX_MULTI_VERIFICATION|", "|tx_multi_verification|"),
        ..canonical.clone()
    };
    snapshot.examples.extend([
        lowercase.clone(),
        Example {
            script: canonical
                .script
                .replace("|TX_MULTI_VERIFICATION|", "|OTHER|"),
            ..canonical.clone()
        },
    ]);
    let engine = Engine::new(snapshot.clone());

    assert_eq!(
        engine.validate_line(&lowercase.script, None)?.status,
        ValidationStatus::Valid
    );
    for name in ["TX_MULTI_VERIFICATION", "tx_multi_verification"] {
        let schema = engine.get_function("DLLWIFI_TEST", name, None)?;
        let expected = [&canonical.script, &lowercase.script];
        assert_eq!(
            schema
                .examples
                .iter()
                .map(|example| &example.script)
                .collect::<Vec<_>>(),
            expected
        );
    }

    snapshot.functions.push(Function {
        name: "tx_multi_verification".into(),
        ..snapshot.functions[1].clone()
    });
    let engine = Engine::new(snapshot);
    for name in ["TX_MULTI_VERIFICATION", "tx_multi_verification"] {
        assert!(matches!(
            engine.get_function("DLLWIFI_TEST", name, None),
            Err(script_audit_mcp::Error::AmbiguousFunction(_))
        ));
    }
    Ok(())
}

#[test]
fn examples_match_stored_function_key_case_insensitively() -> Result<()> {
    let mut snapshot = fixture_snapshot();
    let canonical = snapshot.examples[0].clone();
    snapshot.examples.extend([
        Example {
            function_name: "tx_multi_verification".into(),
            ..canonical.clone()
        },
        Example {
            function_source: "dll".into(),
            ..canonical.clone()
        },
    ]);
    let engine = Engine::new(snapshot);
    for name in ["TX_MULTI_VERIFICATION", "tx_multi_verification"] {
        let schema = engine.get_function("DLLWIFI_TEST", name, None)?;
        assert_eq!(schema.examples.len(), 3);
    }
    Ok(())
}

#[test]
fn empty_device_scope_is_invalid_input() -> Result<()> {
    let engine = fixture();
    let line = "DLLWIFI_TEST|TX_MULTI_VERIFICATION|ANT=15,2|NULL|20000|NEXT|FAIL";
    for scope in [None, Some("WIFI_TEST")] {
        assert_eq!(
            engine.validate_line(line, scope)?.status,
            ValidationStatus::Valid
        );
    }
    for scope in ["", " \t"] {
        let schema = engine.get_function("DLLWIFI_TEST", "TX_MULTI_VERIFICATION", Some(scope));
        assert!(
            matches!(&schema, Err(error) if error.code() == "invalid_input"
                && error.to_string().contains("invalid device_scope")),
            "scope {scope:?} should fail with invalid_input, got {schema:?}"
        );
        use script_audit_mcp::discovery::FieldKind;
        let definitions = engine.get_definition(FieldKind::Parameter, "ANT", Some(scope));
        assert!(
            matches!(&definitions, Err(error) if error.code() == "invalid_input"
                && error.to_string().contains("invalid device_scope")),
            "get_definition scope {scope:?} should fail with invalid_input, got {definitions:?}"
        );
        let users = engine.find_functions_using(FieldKind::Parameter, "ANT", Some(scope));
        assert!(
            matches!(&users, Err(error) if error.code() == "invalid_input"
                && error.to_string().contains("invalid device_scope")),
            "find_functions_using scope {scope:?} should fail with invalid_input, got {users:?}"
        );
        let readiness =
            engine.function_readiness("DLLWIFI_TEST", "TX_MULTI_VERIFICATION", Some(scope));
        assert!(
            matches!(&readiness, Err(error) if error.code() == "invalid_input"
                && error.to_string().contains("invalid device_scope")),
            "function_readiness scope {scope:?} should fail with invalid_input, got {readiness:?}"
        );
        let report = engine.validate_line(line, Some(scope))?;
        assert_eq!(report.status, ValidationStatus::Invalid);
        assert!(
            report
                .diagnostics
                .iter()
                .any(|issue| issue.code == "invalid_input"
                    && issue.message.contains("invalid device_scope"))
        );
        let issue = report
            .diagnostics
            .iter()
            .find(|issue| issue.code == "invalid_input")
            .ok_or_else(|| script_audit_mcp::Error::Knowledge("missing invalid_input".into()))?;
        assert_eq!(issue.field, "device_scope");
    }
    Ok(())
}

#[test]
fn get_function_returns_known_criteria_patterns_and_examples() -> Result<()> {
    let schema = fixture().get_function("DLLWIFI_TEST", "TX_MULTI_VERIFICATION", None)?;
    assert_eq!(schema.criteria.len(), 1);
    assert_eq!(schema.criteria[0].name, "POWER");
    let definition = schema.criteria[0]
        .definition
        .as_ref()
        .ok_or_else(|| script_audit_mcp::Error::Knowledge("fixture criterion is missing".into()))?;
    assert_eq!(definition.value_pattern, "<power>dB");
    assert_eq!(schema.examples.len(), 1);
    Ok(())
}

#[test]
fn get_function_reports_ambiguous_parameter_definitions() -> Result<()> {
    let mut snapshot = fixture_snapshot();
    snapshot.parameter_definitions.push(Definition {
        device_name: "wifi_test".into(),
        ..snapshot.parameter_definitions[0].clone()
    });
    let engine = Engine::new(snapshot);
    let device = "DLLWIFI_TEST";
    let name = "TX_MULTI_VERIFICATION";

    assert!(matches!(
        engine.get_function(device, name, None),
        Err(script_audit_mcp::Error::Knowledge(message)) if message == "ambiguous definition for ANT"
    ));
    Ok(())
}

#[test]
fn get_function_preserves_criteria_and_scope_errors() {
    let mut snapshot = fixture_snapshot();
    for scope in ["WIFI_TEST", "wifi_test"] {
        snapshot.criteria_definitions.push(Definition {
            device_name: scope.into(),
            ..snapshot.criteria_definitions[0].clone()
        });
    }
    let engine = Engine::new(snapshot);
    let device = "DLLWIFI_TEST";
    let name = "TX_MULTI_VERIFICATION";

    assert!(matches!(
        engine.get_function(device, name, None),
        Err(script_audit_mcp::Error::Knowledge(message)) if message == "ambiguous definition for POWER"
    ));
    assert!(matches!(
        engine.get_function(device, name, Some("WIFI_TEST ")),
        Err(script_audit_mcp::Error::InvalidInput { field, .. }) if field == "device_scope"
    ));
}

fn wifi_request() -> ComposeRequest {
    ComposeRequest {
        device: "DLLWIFI_TEST".into(),
        function: "TX_MULTI_VERIFICATION".into(),
        device_scope: None,
        params: BTreeMap::from([("ANT".into(), Value::Multiple(vec!["15".into(), "2".into()]))]),
        criteria: CriteriaInput::Named(BTreeMap::from([(
            "POWER".into(),
            Value::Single("5dB".into()),
        )])),
        param_sections: vec![],
        criteria_sections: vec![],
        timeout: 20000,
        pass_path: Some("NEXT".into()),
        fail_path: Some("FAIL".into()),
        error_code: None,
    }
}

#[test]
fn validate_line_rejects_an_invalid_error_code_without_losing_the_field() -> Result<()> {
    let engine = fixture();
    for prefix in [
        "DLLWIFI_TEST|TX_MULTI_VERIFICATION|ANT=15,2|POWER=5dB|20000|NEXT|FAIL",
        "MACRO|TX_MULTI_VERIFICATION|NULL|NULL|20000|NEXT|FAIL",
    ] {
        for error_code in ["", "ERRCODE:  ", "errcode:E1", "ErrorCode:E1", "E1"] {
            let line = format!("{prefix}|{error_code}");
            let report = engine.validate_line(&line, None)?;
            assert_eq!(report.status, ValidationStatus::Invalid, "{line:?}");
            assert_eq!(report.segments.len(), 8);
            assert_eq!(report.segments[7], error_code);
            assert!(
                report.diagnostics.iter().any(|issue| {
                    issue.field == "error_code" && issue.code == "error_code_format"
                })
            );
        }
    }
    Ok(())
}

#[test]
fn validate_line_reports_trailing_line_break_without_invalid_timeout() -> Result<()> {
    let engine = fixture();
    for row in [
        "SSH|OPEN|dut@x|NULL|500|NEXT|FAIL",
        "DLLWIFI_TEST|TX_MULTI_VERIFICATION|ANT=15,2|NULL|20000|NEXT|FAIL",
    ] {
        for suffix in ["\r", "\r\n", "\n"] {
            let line = format!("{row}{suffix}");
            let report = engine.validate_line(&line, None)?;
            assert_eq!(report.status, ValidationStatus::Invalid);
            assert_eq!(report.segments.join("|"), line);
            assert_eq!(
                report.diagnostics.len(),
                1,
                "{line:?}: {:?}",
                report.diagnostics
            );
            let issue = &report.diagnostics[0];
            assert_eq!(issue.field, "line");
            assert_eq!(issue.code, "reserved_character");
            assert_eq!(issue.message, "a line must not contain line breaks");
        }
    }
    Ok(())
}

#[test]
fn validate_line_rejects_five_and_nine_fields_for_every_convention() -> Result<()> {
    for line in [
        "SSH|OPEN|DUT@ls|root#|1000",
        "SSH|OPEN|DUT@ls|root#|1000|NEXT|FAIL|ERRCODE:E1|note",
        "DLLWIFI_TEST|TX_MULTI_VERIFICATION|ANT=15|NULL|100",
        "DLLWIFI_TEST|TX_MULTI_VERIFICATION|ANT=15,2|NULL|20000|NEXT|FAIL|E001|description",
    ] {
        let report = fixture().validate_line(line, None)?;
        assert_eq!(report.status, ValidationStatus::Invalid, "{line}");
        assert_eq!(report.segments.join("|"), line);
        assert_eq!(
            report.diagnostics.len(),
            1,
            "{line}: {:?}",
            report.diagnostics
        );
        let issue = &report.diagnostics[0];
        assert_eq!(issue.field, "line");
        assert_eq!(issue.code, "field_count");
        assert_eq!(
            issue.message,
            "expected 7 or 8 pipe-delimited fields: device|function|params|criteria|timeout|pass|fail[|error_code]"
        );
    }
    Ok(())
}

#[test]
fn validate_line_accepts_seven_and_eight_fields_without_warning() -> Result<()> {
    for line in [
        "SSH|OPEN|DUT@ls|root#|1000|NEXT|FAIL",
        "SSH|OPEN|DUT@ls|root#|1000|NEXT|FAIL|ERRCODE:E1",
        "SSH|OPEN|DUT@ls|root#|1000|NEXT|FAIL|ErrCode:E1",
        "DLLWIFI_TEST|TX_MULTI_VERIFICATION|ANT=15,2|NULL|20000|NEXT|FAIL",
        "DLLWIFI_TEST|TX_MULTI_VERIFICATION|ANT=15,2|NULL|20000|NEXT|FAIL|ERRCODE:E1",
        "DLLWIFI_TEST|TX_MULTI_VERIFICATION|ANT=15,2|NULL|20000|NEXT|FAIL|ErrCODE:E1",
    ] {
        let report = fixture().validate_line(line, None)?;
        assert_eq!(
            report.status,
            ValidationStatus::Valid,
            "{line}: {:?}",
            report.diagnostics
        );
        assert_eq!(report.segments.join("|"), line);
        assert!(
            report.diagnostics.is_empty(),
            "{line}: {:?}",
            report.diagnostics
        );
    }
    Ok(())
}

#[test]
fn compose_requires_flow_targets_for_convention_1() {
    let mut request = ssh_request("DUT@echo a=b&next", "root#");
    request.pass_path = None;
    request.fail_path = None;
    let Err(script_audit_mcp::Error::Validation(issues)) = fixture().compose_line(request) else {
        panic!("a convention-1 line without flow targets must not compose");
    };
    let actual: Vec<_> = issues
        .iter()
        .map(|issue| (issue.field.as_str(), issue.code.as_str()))
        .collect();
    assert_eq!(
        actual,
        [("pass_path", "required"), ("fail_path", "required")]
    );
}

#[test]
fn compose_writes_seven_fields_or_eight_with_an_error_code() -> Result<()> {
    let engine = fixture();
    for (base, prefix) in [
        (
            ssh_request("DUT@echo a=b&next", "root#"),
            "SSH|OPEN|DUT@echo a=b&next|root#|5000|NEXT|FAIL",
        ),
        (
            wifi_request(),
            "DLLWIFI_TEST|TX_MULTI_VERIFICATION|ANT=15,2|POWER=5dB|20000|NEXT|FAIL",
        ),
    ] {
        for (error_code, expected) in [
            (None, prefix.to_string()),
            (Some("ERRCODE:E1"), format!("{prefix}|ERRCODE:E1")),
            (Some("ErrCode:E1"), format!("{prefix}|ErrCode:E1")),
            (Some("ErrCODE:E1"), format!("{prefix}|ErrCODE:E1")),
        ] {
            let mut request = base.clone();
            request.error_code = error_code.map(str::to_string);
            let result = engine.compose_line(request)?;
            assert_eq!(result.line, expected);
            assert!(result.warnings.is_empty(), "{:?}", result.warnings);
            let report = engine.validate_line(&result.line, None)?;
            assert_eq!(report.status, ValidationStatus::Valid, "{expected}");
            assert!(report.diagnostics.is_empty(), "{:?}", report.diagnostics);
        }
        for error_code in ["", "  ", "ERRCODE:  ", "errcode:E1", "ErrorCode:E1", "E1"] {
            let mut request = base.clone();
            request.error_code = Some(error_code.into());
            let Err(script_audit_mcp::Error::Validation(issues)) = engine.compose_line(request)
            else {
                panic!("composition must reject invalid error code {error_code:?}");
            };
            assert!(
                issues.iter().any(|issue| {
                    issue.field == "error_code" && issue.code == "error_code_format"
                })
            );
        }
    }
    Ok(())
}

#[test]
fn validate_line_reports_blank_convention_2_flow_targets_by_field() -> Result<()> {
    let engine = fixture();
    for (flow, expected) in [
        ("|NEXT|", vec!["fail_path"]),
        ("||FAIL", vec!["pass_path"]),
        ("||", vec!["pass_path", "fail_path"]),
    ] {
        let line = format!("DLLWIFI_TEST|TX_MULTI_VERIFICATION|ANT=15|NULL|100{flow}");
        let report = engine.validate_line(&line, None)?;
        assert_eq!(report.status, ValidationStatus::Invalid, "{line}");
        let actual: Vec<_> = report
            .diagnostics
            .iter()
            .map(|issue| (issue.field.as_str(), issue.code.as_str()))
            .collect();
        let expected: Vec<_> = expected
            .into_iter()
            .map(|field| (field, "required"))
            .collect();
        assert_eq!(actual, expected, "{line}");
    }
    Ok(())
}

#[test]
fn validate_line_reports_timeout_overflow() -> Result<()> {
    let engine = fixture();
    for (function, timeout, expected_message) in [
        ("OPEN", "18446744073709551616", Some("too large")),
        ("UNKNOWN", "18446744073709551616", Some("too large")),
        ("OPEN", "0", Some("must be positive")),
        ("OPEN", "+1", Some("must be positive")),
        ("OPEN", "-1", Some("must be positive")),
        ("OPEN", "abc", Some("must be positive")),
        ("OPEN", "1.5", Some("must be positive")),
        ("OPEN", "0\r\n", Some("must be positive")),
        ("OPEN", "50\n0", Some("must be positive")),
        ("OPEN", "18446744073709551615", None),
    ] {
        let line = format!("SSH|{function}|DUT@echo|NULL|{timeout}|NEXT|FAIL");
        let report = engine.validate_line(&line, None)?;
        assert_eq!(report.segments[4], timeout);
        if let Some(expected_message) = expected_message {
            assert_eq!(report.status, ValidationStatus::Invalid);
            let issues: Vec<_> = report
                .diagnostics
                .iter()
                .filter(|issue| issue.field == "timeout")
                .collect();
            assert_eq!(issues.len(), 1, "{line}: {:?}", report.diagnostics);
            assert_eq!(issues[0].code, "invalid_timeout");
            assert!(
                issues[0].message.contains(expected_message),
                "{line}: expected message containing {expected_message:?}, got {:?}",
                issues[0].message
            );
        } else {
            assert_eq!(report.status, ValidationStatus::Valid);
            assert!(report.diagnostics.is_empty());
        }
    }
    Ok(())
}

#[test]
fn validate_line_reports_commented_lines_instead_of_unknown_functions() -> Result<()> {
    for line in [
        ";DLLWIFI_TEST|TX_MULTI_VERIFICATION|ANT=15,2|POWER=5dB|20000|NEXT|FAIL|",
        "  // DLLWIFI_TEST|TX_MULTI_VERIFICATION|ANT=15,2|POWER=5dB|20000|NEXT|FAIL|",
        ";//DLLWIFI_TEST|TX_MULTI_VERIFICATION",
    ] {
        let report = fixture().validate_line(line, None)?;
        assert_eq!(report.status, ValidationStatus::Invalid, "{line}");
        let codes: Vec<_> = report
            .diagnostics
            .iter()
            .map(|issue| issue.code.as_str())
            .collect();
        assert_eq!(codes, ["commented_line"], "{line}");
    }
    Ok(())
}

#[test]
fn catalog_reports_audited_composition_support() -> Result<()> {
    let functions = fixture().list_functions(Some("DLLWIFI_TEST"))?;
    assert!(functions[0].composition_supported);
    Ok(())
}

#[test]
fn compose_raw_payload_preserves_shell_characters_and_emits_seven_fields() -> Result<()> {
    let result = fixture().compose_line(ssh_request("DUT@echo a=b&next", "root#"))?;
    assert_eq!(
        result.line,
        "SSH|OPEN|DUT@echo a=b&next|root#|5000|NEXT|FAIL"
    );
    assert_eq!(
        fixture().validate_line(&result.line, None)?.status,
        ValidationStatus::Valid
    );
    Ok(())
}

#[test]
fn compose_rejects_invalid_values_and_does_not_fill_defaults() {
    let mut requests = Vec::new();
    let mut missing = wifi_request();
    missing.params.clear();
    requests.push(missing);
    let mut wrong_count = wifi_request();
    wrong_count
        .params
        .insert("ANT".into(), Value::Single("15,2".into()));
    requests.push(wrong_count);
    let mut outside_set = wifi_request();
    outside_set
        .params
        .insert("ANT".into(), Value::Multiple(vec!["999".into()]));
    requests.push(outside_set);
    let mut injection = wifi_request();
    injection
        .params
        .insert("ANT".into(), Value::Multiple(vec!["15&EXTRA=1".into()]));
    requests.push(injection);
    let mut wrong_pattern = wifi_request();
    wrong_pattern.criteria = CriteriaInput::Named(BTreeMap::from([(
        "POWER".into(),
        Value::Single("5".into()),
    )]));
    requests.push(wrong_pattern);
    let mut zero_timeout = wifi_request();
    zero_timeout.timeout = 0;
    requests.push(zero_timeout);
    let mut unknown_parameter = wifi_request();
    unknown_parameter
        .params
        .insert("UNKNOWN".into(), Value::Single("x".into()));
    requests.push(unknown_parameter);
    let mut pipe_in_flow = wifi_request();
    pipe_in_flow.pass_path = Some("NEXT|EXTRA".into());
    requests.push(pipe_in_flow);
    for request in requests {
        assert!(matches!(
            fixture().compose_line(request),
            Err(script_audit_mcp::Error::Validation(_))
        ));
    }
}

#[test]
fn unknown_criteria_are_preserved_with_warnings() -> Result<()> {
    let mut request = wifi_request();
    request.criteria = CriteriaInput::Named(BTreeMap::from([(
        "Remainder".into(),
        Value::Single("0".into()),
    )]));
    let result = fixture().compose_line(request)?;
    assert!(result.line.contains("|Remainder=0|"));
    assert_eq!(result.warnings[0].code, "unknown_criteria_key");
    let report = fixture().validate_line(&result.line, None)?;
    assert_eq!(report.status, ValidationStatus::Valid);
    assert!(
        report
            .diagnostics
            .iter()
            .any(|issue| issue.code == "unknown_criteria_key")
    );
    Ok(())
}

#[test]
fn validate_line_rejects_malformed_references_in_unknown_criteria() -> Result<()> {
    let report = fixture().validate_line(
        "DLLWIFI_TEST|TX_MULTI_VERIFICATION|ANT=15,2|EXTRA=*V:Unclosed|10|NEXT|FAIL",
        None,
    )?;
    assert_eq!(report.status, ValidationStatus::Invalid);
    assert!(report.diagnostics.iter().any(|issue| {
        issue.field == "criteria.EXTRA"
            && issue.code == "invalid_reference"
            && issue.severity == script_audit_mcp::model::Severity::Error
    }));
    Ok(())
}

#[test]
fn compose_line_rejects_malformed_references_in_unknown_criteria() {
    let mut request = wifi_request();
    request.criteria = CriteriaInput::Named(BTreeMap::from([(
        "EXTRA".into(),
        Value::Single("*V:Unclosed".into()),
    )]));
    let result = fixture().compose_line(request);
    assert!(
        matches!(&result, Err(script_audit_mcp::Error::Validation(issues))
        if issues.iter().any(|issue| {
            issue.field == "criteria.EXTRA"
                && issue.code == "invalid_reference"
                && issue.severity == script_audit_mcp::model::Severity::Error
        })),
        "must not emit a line with an unclosed reference: {result:?}"
    );
}

#[test]
fn valid_references_in_unknown_criteria_are_warning_only() -> Result<()> {
    let engine = fixture();
    for value in ["*V:Closed#", "*E:Runtime"] {
        let mut request = wifi_request();
        request.criteria = CriteriaInput::Named(BTreeMap::from([(
            "EXTRA".into(),
            Value::Single(value.into()),
        )]));
        let result = engine.compose_line(request)?;
        assert!(result.line.contains(&format!("|EXTRA={value}|")));
        assert!(result.warnings.iter().any(|issue| {
            issue.field == "criteria.EXTRA" && issue.code == "unknown_criteria_key"
        }));
        assert_eq!(
            engine.validate_line(&result.line, None)?.status,
            ValidationStatus::Valid
        );
    }
    Ok(())
}

#[test]
fn compose_line_preserves_runtime_operands_in_unknown_criteria_lists() -> Result<()> {
    let mut request = wifi_request();
    request.criteria = CriteriaInput::Named(BTreeMap::from([(
        "EXTRA".into(),
        Value::Multiple(vec!["1".into(), "*I:Limit".into()]),
    )]));
    let result = fixture().compose_line(request)?;
    assert!(result.line.contains("|EXTRA=1,*I:Limit|"));
    assert!(
        result
            .warnings
            .iter()
            .any(|issue| issue.code == "unknown_criteria_key")
    );
    assert_eq!(
        fixture().validate_line(&result.line, None)?.status,
        ValidationStatus::Valid
    );
    Ok(())
}

#[test]
fn validate_line_preserves_references_in_unknown_criteria_lists() -> Result<()> {
    let engine = fixture();
    for value in ["1,*I:Limit", "*V:Outer-*V:Left,Right##,*I:Limit"] {
        let line =
            format!("DLLWIFI_TEST|TX_MULTI_VERIFICATION|ANT=15,2|EXTRA={value}|10|NEXT|FAIL");
        let report = engine.validate_line(&line, None)?;
        assert_eq!(
            report.status,
            ValidationStatus::Valid,
            "{value}: {:?}",
            report.diagnostics
        );
        assert!(report.diagnostics.iter().any(|issue| {
            issue.field == "criteria.EXTRA" && issue.code == "runtime_reference_unchecked"
        }));
    }
    Ok(())
}

#[test]
fn compose_line_rejects_references_spanning_unknown_criteria_array_items() {
    for tail in ["B#", "B"] {
        let mut request = wifi_request();
        request.criteria = CriteriaInput::Named(BTreeMap::from([(
            "EXTRA".into(),
            Value::Multiple(vec!["*V:A".into(), tail.into()]),
        )]));
        let result = fixture().compose_line(request);
        assert!(
            matches!(&result, Err(script_audit_mcp::Error::Validation(issues))
                if issues.iter().filter(|issue| {
                    issue.field == "criteria.EXTRA" && issue.code == "invalid_reference"
                }).count() == 1),
            "expected one invalid_reference for an unclosed array item: {result:?}"
        );
    }
}

#[test]
fn validate_line_accepts_comma_inside_unknown_criterion_reference() -> Result<()> {
    let report = fixture().validate_line(
        "DLLWIFI_TEST|TX_MULTI_VERIFICATION|ANT=15,2|EXTRA=*V:A,B#|10|NEXT|FAIL",
        None,
    )?;
    assert_eq!(report.status, ValidationStatus::Valid);
    assert!(
        report
            .diagnostics
            .iter()
            .any(|issue| issue.code == "bundle_reference_unchecked")
    );
    Ok(())
}

#[test]
fn validation_rejects_duplicate_keys_unknown_functions_and_wrong_width() -> Result<()> {
    for line in [
        "DLLWIFI_TEST|TX_MULTI_VERIFICATION|ANT=15&ANT=2|NULL|20000|NEXT|FAIL",
        "DLLWIFI_TEST|UNKNOWN|ANT=15|NULL|20000|NEXT|FAIL",
        "DLLWIFI_TEST|TX_MULTI_VERIFICATION|ANT=15|NULL|20000",
        "DLLWIFI_TEST|TX_MULTI_VERIFICATION|ANT=15,,2|NULL|20000|NEXT|FAIL",
    ] {
        assert_eq!(
            fixture().validate_line(line, None)?.status,
            ValidationStatus::Invalid
        );
    }
    Ok(())
}

#[test]
fn unsupported_patterns_and_orphans_are_incomplete_not_valid() -> Result<()> {
    for orphan in [false, true] {
        let mut snapshot = fixture_snapshot();
        if orphan {
            snapshot
                .parameter_definitions
                .retain(|definition| definition.name != "ANT");
        } else {
            snapshot.parameter_definitions[0].value_pattern = "[<ant>]".into();
        }
        let engine = Engine::new(snapshot);
        assert!(
            !engine
                .get_function("DLLWIFI_TEST", "TX_MULTI_VERIFICATION", None)?
                .function
                .composition_supported
        );
        assert!(matches!(
            engine.compose_line(wifi_request()),
            Err(script_audit_mcp::Error::Validation(_))
        ));
        assert_eq!(
            engine
                .validate_line(
                    "DLLWIFI_TEST|TX_MULTI_VERIFICATION|ANT=15,2|NULL|20000|NEXT|FAIL",
                    None
                )?
                .status,
            ValidationStatus::Incomplete
        );
        assert_eq!(
            engine
                .validate_line(
                    "DLLWIFI_TEST|TX_MULTI_VERIFICATION|ANT=15,2|POWER=bad|0|NEXT|FAIL",
                    None
                )?
                .status,
            ValidationStatus::Invalid
        );
    }
    Ok(())
}

#[test]
fn line_grammar_diagnostics_follow_fixed_field_errors() -> Result<()> {
    let mut snapshot = fixture_snapshot();
    snapshot.functions[1].name = "UNAUDITED".into();
    let engine = Engine::new(snapshot);
    let mut request = wifi_request();
    request.function = "UNAUDITED".into();
    request.timeout = 0;
    let Err(script_audit_mcp::Error::Validation(issues)) = engine.compose_line(request) else {
        panic!("expected line validation errors");
    };
    let codes = |issues: &[script_audit_mcp::model::Diagnostic]| {
        issues
            .iter()
            .map(|issue| issue.code.clone())
            .collect::<Vec<_>>()
    };
    assert_eq!(codes(&issues), ["invalid_timeout", "unsupported_grammar"]);
    let report = engine.validate_line("DLLWIFI_TEST|UNAUDITED||NULL|0|NEXT|FAIL", None)?;
    assert_eq!(report.status, ValidationStatus::Invalid);
    assert_eq!(codes(&report.diagnostics), codes(&issues));
    Ok(())
}

#[test]
fn engine_references_are_preserved_without_runtime_resolution() -> Result<()> {
    let mut request = wifi_request();
    request
        .params
        .insert("ANT".into(), Value::Multiple(vec!["*I:ANT_PATH".into()]));
    let result = fixture().compose_line(request)?;
    assert!(result.line.contains("ANT=*I:ANT_PATH"));
    assert!(
        result
            .warnings
            .iter()
            .any(|issue| issue.code == "runtime_reference_unchecked")
    );
    let mut invalid = wifi_request();
    invalid
        .params
        .insert("ANT".into(), Value::Multiple(vec!["*I:".into()]));
    assert!(fixture().compose_line(invalid).is_err());
    Ok(())
}

fn ssh_request(payload: &str, prompt: &str) -> ComposeRequest {
    ComposeRequest {
        device: "SSH".into(),
        function: "OPEN".into(),
        device_scope: None,
        params: BTreeMap::from([("SESSION_PAYLOAD".into(), Value::Single(payload.into()))]),
        criteria: CriteriaInput::Raw(prompt.into()),
        param_sections: vec![],
        criteria_sections: vec![],
        timeout: 5000,
        pass_path: Some("NEXT".into()),
        fail_path: Some("FAIL".into()),
        error_code: None,
    }
}

#[test]
fn compose_line_rejects_null_for_required_raw_criterion() -> Result<()> {
    let mut snapshot = fixture_snapshot();
    for link in &mut snapshot.criteria_links {
        if link.device_name == "SSH" {
            link.required = true;
        }
    }
    let engine = Engine::new(snapshot);
    let mut request = ssh_request("DUT@echo", "NULL");
    request.timeout = 1;
    let report = engine.validate_line("SSH|OPEN|DUT@echo|NULL|1|NEXT|FAIL", None)?;
    assert_eq!(report.status, ValidationStatus::Invalid);
    assert!(
        report
            .diagnostics
            .iter()
            .any(|issue| issue.field == "criteria.EXPECTED_RESPONSE" && issue.code == "required")
    );

    let result = engine.compose_line(request);
    assert!(
        matches!(&result, Err(script_audit_mcp::Error::Validation(issues)) if issues.iter().any(|issue| issue.field == "criteria.EXPECTED_RESPONSE" && issue.code == "required")),
        "expected a required criterion error from compose_line: {result:?}"
    );

    let map = |value: &str| {
        CriteriaInput::Named(BTreeMap::from([(
            "EXPECTED_RESPONSE".into(),
            Value::Single(value.into()),
        )]))
    };
    let mut request = ssh_request("DUT@echo", "NULL");
    request.timeout = 1;
    request.criteria = map("NULL");
    let result = engine.compose_line(request.clone());
    assert!(
        matches!(&result, Err(script_audit_mcp::Error::Validation(issues)) if issues.iter().any(|issue| issue.field == "criteria.EXPECTED_RESPONSE" && issue.code == "required")),
        "expected a required criterion error from compose_line for a map: {result:?}"
    );

    let mut snapshot = fixture_snapshot();
    for definition in &mut snapshot.criteria_definitions {
        if definition.name == "EXPECTED_RESPONSE" {
            definition.allowed_values = "{READY}".into();
        }
    }
    let optional = Engine::new(snapshot);
    let result = optional.compose_line(request.clone())?;
    assert_eq!(result.line, "SSH|OPEN|DUT@echo|NULL|1|NEXT|FAIL");
    assert!(result.warnings.is_empty());
    assert_eq!(
        optional.validate_line(&result.line, None)?.status,
        ValidationStatus::Valid
    );

    request.criteria = map("READY");
    let result = engine.compose_line(request)?;
    assert_eq!(result.line, "SSH|OPEN|DUT@echo|READY|1|NEXT|FAIL");
    assert!(result.warnings.is_empty());
    assert_eq!(
        engine.validate_line(&result.line, None)?.status,
        ValidationStatus::Valid
    );
    Ok(())
}

#[test]
fn compose_line_rejects_explicit_empty_raw_criteria_without_a_linked_criterion() -> Result<()> {
    let mut snapshot = fixture_snapshot();
    snapshot
        .criteria_links
        .retain(|link| link.device_name != "SSH");
    let engine = Engine::new(snapshot);

    let result = engine.compose_line(ssh_request("DUT@echo", ""));
    assert!(
        matches!(&result, Err(script_audit_mcp::Error::Validation(issues)) if issues.iter().any(|issue| issue.field == "criteria" && issue.code == "invalid_value")),
        "expected an empty criteria error from compose_line: {result:?}"
    );

    for criteria in [CriteriaInput::default(), CriteriaInput::Raw("NULL".into())] {
        let mut request = ssh_request("DUT@echo", "");
        request.criteria = criteria;
        assert_eq!(
            engine.compose_line(request)?.line,
            "SSH|OPEN|DUT@echo|NULL|5000|NEXT|FAIL"
        );
    }
    for line in [
        "SSH|OPEN|DUT@echo|NULL|5000|NEXT|FAIL",
        "SSH|OPEN|DUT@echo||5000|NEXT|FAIL",
    ] {
        assert_eq!(
            engine.validate_line(line, None)?.status,
            ValidationStatus::Valid
        );
    }
    Ok(())
}

#[test]
fn compose_line_preserves_null_for_a_named_criterion() -> Result<()> {
    let mut snapshot = fixture_snapshot();
    for definition in &mut snapshot.criteria_definitions {
        if definition.name == "POWER" {
            definition.kind = "string".into();
            definition.unit.clear();
            definition.value_pattern = "<value>".into();
            definition.allowed_values.clear();
        }
    }
    let engine = Engine::new(snapshot);
    let mut request = wifi_request();
    request.criteria = CriteriaInput::Named(BTreeMap::from([(
        "POWER".into(),
        Value::Single("NULL".into()),
    )]));
    let result = engine.compose_line(request)?;
    assert_eq!(
        result.line,
        "DLLWIFI_TEST|TX_MULTI_VERIFICATION|ANT=15,2|POWER=NULL|20000|NEXT|FAIL"
    );
    assert!(result.warnings.is_empty());
    assert_eq!(
        engine.validate_line(&result.line, None)?.status,
        ValidationStatus::Valid
    );
    Ok(())
}

#[test]
fn compose_line_rejects_a_raw_criteria_list_that_emits_only_null() -> Result<()> {
    let mut snapshot = fixture_snapshot();
    for link in &mut snapshot.criteria_links {
        if link.device_name == "SSH" {
            link.required = true;
        }
    }
    for definition in &mut snapshot.criteria_definitions {
        if definition.name == "EXPECTED_RESPONSE" {
            definition.cardinality = "MULTIPLE".into();
        }
    }
    let engine = Engine::new(snapshot);
    let mut request = ssh_request("DUT@echo", "NULL");
    request.criteria = CriteriaInput::Named(BTreeMap::from([(
        "EXPECTED_RESPONSE".into(),
        Value::Multiple(vec!["NULL".into()]),
    )]));
    let result = engine.compose_line(request.clone());
    assert!(
        matches!(&result, Err(script_audit_mcp::Error::Validation(issues)) if issues.iter().any(|issue| issue.field == "criteria.EXPECTED_RESPONSE" && issue.code == "required")),
        "expected a required criterion error from compose_line for a list: {result:?}"
    );

    for criteria in [vec!["READY"], vec!["READY", "SET"]] {
        request.criteria = CriteriaInput::Named(BTreeMap::from([(
            "EXPECTED_RESPONSE".into(),
            Value::Multiple(criteria.iter().map(|value| (*value).into()).collect()),
        )]));
        let line = engine.compose_line(request.clone())?.line;
        assert_eq!(
            line,
            format!("SSH|OPEN|DUT@echo|{}|5000|NEXT|FAIL", criteria.join(","))
        );
        let report = engine.validate_line(&line, None)?;
        assert_eq!(report.status, ValidationStatus::Valid, "{report:?}");
    }
    Ok(())
}

#[test]
fn bundle_references_are_preserved_in_line_tools() -> Result<()> {
    let mut request = wifi_request();
    request
        .params
        .insert("ANT".into(), Value::Multiple(vec!["*V:2G-ANT#".into()]));
    request.criteria = CriteriaInput::Named(BTreeMap::from([(
        "POWER".into(),
        Value::Single("*V:*V:Macro-Criteria_BAND#_LIMIT-POWER#".into()),
    )]));
    let result = fixture().compose_line(request)?;
    assert_eq!(
        result.line,
        "DLLWIFI_TEST|TX_MULTI_VERIFICATION|ANT=*V:2G-ANT#|POWER=*V:*V:Macro-Criteria_BAND#_LIMIT-POWER#|20000|NEXT|FAIL"
    );
    assert!(
        result
            .warnings
            .iter()
            .any(|issue| issue.code == "bundle_reference_unchecked")
    );
    assert_eq!(
        fixture().validate_line(&result.line, None)?.status,
        ValidationStatus::Valid
    );
    let line = fixture()
        .compose_line(ssh_request("DUT@ls *.txt", "*V:Setting-PROMPT#"))?
        .line;
    assert_eq!(
        line,
        "SSH|OPEN|DUT@ls *.txt|*V:Setting-PROMPT#|5000|NEXT|FAIL"
    );
    for (line, status) in [
        (
            "SSH|OPEN|DUT@ls *.txt|*V:Setting-PROMPT#|5000|NEXT|FAIL",
            ValidationStatus::Valid,
        ),
        (
            "SSH|OPEN|DUT@echo|*V:Setting-PROMPT|5000|NEXT|FAIL",
            ValidationStatus::Invalid,
        ),
        (
            "SSH|OPEN|DUT@echo|*X:Setting-PROMPT#|5000|NEXT|FAIL",
            ValidationStatus::Invalid,
        ),
        (
            "SSH|OPEN|DUT@echo|*V:*X:A#-B#|5000|NEXT|FAIL",
            ValidationStatus::Invalid,
        ),
        (
            "DLLWIFI_TEST|TX_MULTI_VERIFICATION|ANT=15,2|POWER=*V:#|20000|NEXT|FAIL",
            ValidationStatus::Invalid,
        ),
    ] {
        assert_eq!(
            fixture().validate_line(line, None)?.status,
            status,
            "{line}"
        );
    }
    Ok(())
}

#[test]
fn whole_section_references_compose_and_validate() -> Result<()> {
    let mut request = wifi_request();
    request.params.clear();
    request.param_sections = vec!["*V:2G_TX_SETTING#".into()];
    request.criteria_sections = vec!["*V:LIMITS#".into()];
    let result = fixture().compose_line(request)?;
    assert_eq!(
        result.line,
        "DLLWIFI_TEST|TX_MULTI_VERIFICATION|*V:2G_TX_SETTING#|*V:LIMITS#&POWER=5dB|20000|NEXT|FAIL"
    );
    for code in ["section_reference_unchecked", "required_from_section"] {
        assert!(
            result.warnings.iter().any(|issue| issue.code == code),
            "{code}"
        );
    }
    let report = fixture().validate_line(&result.line, None)?;
    assert_eq!(report.status, ValidationStatus::Incomplete);
    assert!(
        report
            .diagnostics
            .iter()
            .any(|issue| issue.code == "section_reference_unresolved")
    );
    let report = fixture().validate_line(
        "DLLWIFI_TEST|TX_MULTI_VERIFICATION|*V:Setting#&*V:*V:Macro-Param_BAND#_SET#&ANT=15,2|POWER=5dB|20000|NEXT|FAIL",
        None,
    )?;
    assert_eq!(
        report.status,
        ValidationStatus::Valid,
        "{:?}",
        report.diagnostics
    );
    assert!(
        report
            .diagnostics
            .iter()
            .any(|issue| issue.code == "section_reference_unchecked")
    );
    for bad in [
        "*V:2G-ANT#",
        "*E:Settings#",
        "ANT=15",
        "*V:A#&*V:B#",
        "*V:A",
        "*V:A|NULL|1|QUIT|FAIL\r\nEVIL=\"x#",
        "*V:A\n#",
        "*V:A=B#",
        "*V:A&B#",
    ] {
        let mut request = wifi_request();
        request.param_sections = vec![bad.into()];
        assert!(fixture().compose_line(request).is_err(), "{bad}");
    }
    let mut raw = ssh_request("DUT@echo", "root#");
    raw.param_sections = vec!["*V:Setting#".into()];
    assert!(fixture().compose_line(raw).is_err());
    Ok(())
}

#[test]
fn embedded_references_keep_literal_pattern_checks() -> Result<()> {
    for (line, status) in [
        (
            "SSH|OPEN|LOAD_SH@*V:Setting-SRCNIC_IP#:0|root#|5000|NEXT|FAIL",
            ValidationStatus::Valid,
        ),
        (
            "SSH|OPEN|*V:Setting-SESSION#@reboot|root#|5000|NEXT|FAIL",
            ValidationStatus::Valid,
        ),
        (
            "SSH|OPEN|LOAD_SH*V:Setting-SRCNIC_IP#|root#|5000|NEXT|FAIL",
            ValidationStatus::Incomplete,
        ),
        (
            "DLLWIFI_TEST|TX_MULTI_VERIFICATION|ANT=15,2|POWER=*V:Lim-P#dB|20000|NEXT|FAIL",
            ValidationStatus::Valid,
        ),
        (
            "DLLWIFI_TEST|TX_MULTI_VERIFICATION|ANT=15,2|POWER=*V:Lim-P#mV|20000|NEXT|FAIL",
            ValidationStatus::Incomplete,
        ),
        (
            "DLLWIFI_TEST|TX_MULTI_VERIFICATION|ANT=15,*V:Ant-Extra#|POWER=5dB|20000|NEXT|FAIL",
            ValidationStatus::Valid,
        ),
        (
            "DLLWIFI_TEST|TX_MULTI_VERIFICATION|ANT=999,*V:Ant-Extra#|POWER=5dB|20000|NEXT|FAIL",
            ValidationStatus::Invalid,
        ),
    ] {
        let report = fixture().validate_line(line, None)?;
        assert_eq!(report.status, status, "{line}: {:?}", report.diagnostics);
    }
    Ok(())
}

#[test]
fn explicit_scope_uses_matching_links_and_global_definition_fallback() -> Result<()> {
    let mut snapshot = fixture_snapshot();
    let mut global = snapshot.parameter_definitions[0].clone();
    global.device_name.clear();
    global.allowed_values = "{1}".into();
    global.required = true;
    snapshot.parameter_definitions.push(global);
    let mut link = snapshot.parameter_links[0].clone();
    link.device_name = "IOT".into();
    link.required = false;
    snapshot.parameter_links.push(link);
    let engine = Engine::new(snapshot);
    let schema = engine.get_function("DLLWIFI_TEST", "TX_MULTI_VERIFICATION", Some("iot"))?;
    assert_eq!(schema.parameters.len(), 1);
    assert!(!schema.parameters[0].required);
    assert_eq!(
        schema.parameters[0]
            .definition
            .as_ref()
            .map(|definition| definition.allowed_values.as_str()),
        Some("{1}")
    );
    assert!(schema.criteria.is_empty());
    Ok(())
}

#[cfg(feature = "mcp")]
struct MemoryCatalog;

#[cfg(feature = "mcp")]
impl script_audit_mcp::Catalog for MemoryCatalog {
    fn snapshot(&self) -> Result<Snapshot> {
        Ok(fixture_snapshot())
    }

    fn troubleshooting(&self) -> Result<script_audit_mcp::troubleshooting::Library> {
        Ok(troubleshooting_library())
    }
}

/// Minimal JSON Schema (2020-12) validator for the keywords schemars emits.
/// Unsupported assertion keywords are reported as errors so the check never passes vacuously.
/// Kept in-tree so the locked dependency graph stays buildable on the offline deploy host.
#[cfg(feature = "mcp")]
fn schema_errors(
    root: &serde_json::Value,
    schema: &serde_json::Value,
    value: &serde_json::Value,
    path: &str,
    errors: &mut Vec<String>,
) {
    use serde_json::Value;
    let schema = match schema {
        Value::Bool(true) => return,
        Value::Bool(false) => return errors.push(format!("{path}: false schema")),
        Value::Object(schema) => schema,
        other => return errors.push(format!("{path}: invalid schema {other}")),
    };
    let matches = |branch: &Value| {
        let mut nested = Vec::new();
        schema_errors(root, branch, value, path, &mut nested);
        nested.is_empty()
    };
    let number = |key: &str| schema.get(key).and_then(Value::as_f64);
    for (keyword, rule) in schema {
        match keyword.as_str() {
            "$schema" | "$id" | "$comment" | "title" | "description" | "default" | "examples"
            | "format" | "$defs" | "definitions" | "deprecated" | "readOnly" | "writeOnly" => {}
            "$ref" => {
                let target = rule
                    .as_str()
                    .and_then(|reference| reference.strip_prefix('#'))
                    .and_then(|pointer| root.pointer(pointer));
                match target {
                    Some(target) => schema_errors(root, target, value, path, errors),
                    None => errors.push(format!("{path}: unresolved $ref {rule}")),
                }
            }
            "type" => {
                let accepts = |name: &str| match name {
                    "null" => value.is_null(),
                    "boolean" => value.is_boolean(),
                    "object" => value.is_object(),
                    "array" => value.is_array(),
                    "string" => value.is_string(),
                    "number" => value.is_number(),
                    "integer" => {
                        value.is_i64()
                            || value.is_u64()
                            || value.as_f64().is_some_and(|n| n.fract() == 0.0)
                    }
                    _ => false,
                };
                let ok = match rule {
                    Value::String(name) => accepts(name),
                    Value::Array(names) => names.iter().filter_map(Value::as_str).any(accepts),
                    _ => false,
                };
                if !ok {
                    errors.push(format!("{path}: expected type {rule}, got {value}"));
                }
            }
            "enum" => {
                if !rule.as_array().is_some_and(|items| items.contains(value)) {
                    errors.push(format!("{path}: {value} not in enum {rule}"));
                }
            }
            "const" => {
                if rule != value {
                    errors.push(format!("{path}: {value} != const {rule}"));
                }
            }
            "properties" => {
                if let (Some(properties), Some(object)) = (rule.as_object(), value.as_object()) {
                    for (key, property) in properties {
                        if let Some(field) = object.get(key) {
                            schema_errors(root, property, field, &format!("{path}/{key}"), errors);
                        }
                    }
                }
            }
            "required" => {
                if let Some(object) = value.as_object() {
                    for key in rule
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(Value::as_str)
                    {
                        if !object.contains_key(key) {
                            errors.push(format!("{path}: missing required {key}"));
                        }
                    }
                }
            }
            "additionalProperties" => {
                if let Some(object) = value.as_object() {
                    let declared = schema.get("properties").and_then(Value::as_object);
                    for (key, field) in object {
                        if !declared.is_some_and(|declared| declared.contains_key(key)) {
                            schema_errors(root, rule, field, &format!("{path}/{key}"), errors);
                        }
                    }
                }
            }
            "items" => {
                if let Some(items) = value.as_array() {
                    for (index, item) in items.iter().enumerate() {
                        schema_errors(root, rule, item, &format!("{path}/{index}"), errors);
                    }
                }
            }
            "anyOf" | "oneOf" | "allOf" => {
                let branches = rule.as_array().map(Vec::as_slice).unwrap_or_default();
                let passed = branches.iter().filter(|branch| matches(branch)).count();
                let ok = match keyword.as_str() {
                    "anyOf" => passed >= 1,
                    "oneOf" => passed == 1,
                    _ => passed == branches.len(),
                };
                if !ok {
                    errors.push(format!("{path}: {keyword} matched {passed} branches"));
                }
            }
            "minimum" | "maximum" => {
                if let (Some(limit), Some(n)) = (number(keyword), value.as_f64()) {
                    let ok = if keyword == "minimum" {
                        n >= limit
                    } else {
                        n <= limit
                    };
                    if !ok {
                        errors.push(format!("{path}: {n} violates {keyword} {limit}"));
                    }
                }
            }
            "minItems" | "maxItems" => {
                if let (Some(limit), Some(items)) = (number(keyword), value.as_array()) {
                    let len = items.len() as f64;
                    let ok = if keyword == "minItems" {
                        len >= limit
                    } else {
                        len <= limit
                    };
                    if !ok {
                        errors.push(format!("{path}: {len} items violates {keyword} {limit}"));
                    }
                }
            }
            other => errors.push(format!("{path}: unsupported schema keyword {other}")),
        }
    }
}

#[cfg(feature = "mcp")]
#[test]
fn schema_validator_rejects_mismatches_and_unknown_keywords() {
    use serde_json::json;
    let schema = json!({
        "type": "object",
        "required": ["kind"],
        "properties": {
            "kind": {"$ref": "#/$defs/Kind"},
            "count": {"type": ["integer", "null"], "minimum": 0},
            "tags": {"type": "array", "items": {"type": "string"}}
        },
        "additionalProperties": false,
        "$defs": {"Kind": {"enum": ["parameter", "criterion"]}}
    });
    let check = |value: serde_json::Value| {
        let mut errors = Vec::new();
        schema_errors(&schema, &schema, &value, "", &mut errors);
        errors.len()
    };
    assert_eq!(
        check(json!({"kind": "parameter", "count": null, "tags": ["a"]})),
        0
    );
    assert_eq!(check(json!({"count": 1})), 1);
    assert_eq!(check(json!({"kind": "device"})), 1);
    assert_eq!(check(json!({"kind": "criterion", "count": -1})), 1);
    assert_eq!(check(json!({"kind": "criterion", "tags": [1]})), 1);
    assert_eq!(check(json!({"kind": "criterion", "extra": true})), 1);
    let unknown = json!({"patternProperties": {}});
    let mut errors = Vec::new();
    schema_errors(&unknown, &unknown, &json!({}), "", &mut errors);
    assert_eq!(errors.len(), 1);
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn mcp_tools_declare_titles_and_object_output_schemas_their_results_satisfy() -> Result<()> {
    use rmcp::handler::server::wrapper::Parameters;
    use script_audit_mcp::mcp::McpServer;
    use serde_json::json;

    fn args<T: serde::de::DeserializeOwned>(value: serde_json::Value) -> Result<Parameters<T>> {
        serde_json::from_value(value)
            .map(Parameters)
            .map_err(|error| script_audit_mcp::Error::Knowledge(error.to_string()))
    }
    let failed = |error: rmcp::ErrorData| script_audit_mcp::Error::Knowledge(error.to_string());

    let tools = McpServer::tool_router().list_all();
    assert_eq!(tools.len(), 19);
    assert!(
        !tools
            .iter()
            .any(|tool| matches!(tool.name.as_ref(), "get_device" | "list_function_fields"))
    );
    let mut schemas = BTreeMap::new();
    for tool in &tools {
        assert!(
            tool.title.as_deref().is_some_and(|title| !title.is_empty()),
            "{} lacks a title",
            tool.name
        );
        let schema = serde_json::Value::Object(
            tool.output_schema
                .as_deref()
                .cloned()
                .unwrap_or_else(|| panic!("{} lacks an outputSchema", tool.name)),
        );
        assert_eq!(schema["type"], "object", "{}", tool.name);
        schemas.insert(tool.name.to_string(), schema);
    }

    let server = McpServer::new(std::sync::Arc::new(MemoryCatalog));
    let results = vec![
        ("catalog_info", server.catalog_info().await),
        ("list_devices", server.list_devices().await),
        ("get_function", server.get_function(args(json!({
            "device_name": "DLLWIFI_TEST", "function_name": "TX_MULTI_VERIFICATION"
        }))?).await),
        (
            "get_definition",
            server
                .get_definition(args(json!({"kind": "parameter", "name": "ANT"}))?)
                .await,
        ),
        (
            "find_functions_using",
            server
                .find_functions_using(args(json!({"kind": "criterion", "name": "POWER"}))?)
                .await,
        ),
        (
            "search_catalog",
            server.search_catalog(args(json!({"query": "open"}))?).await,
        ),
        (
            "list_examples",
            server
                .list_examples(args(json!({
                    "device": "WIFI_TEST", "function": "TX_MULTI_VERIFICATION"
                }))?)
                .await,
        ),
        (
            "list_functions",
            server.list_functions(args(json!({"device_name": "UNKNOWN"}))?).await,
        ),
        (
            "list_functions",
            server.list_functions(args(json!({"device_name": "SSH"}))?).await,
        ),
        (
            "compose_line",
            server.compose_line(Parameters(wifi_request())).await,
        ),
        (
            "validate_line",
            server
                .validate_line(args(json!({
                    "line": "SSH|OPEN|DUT@echo|NULL|1|NEXT|FAIL",
                    "include_fields": true
                }))?)
                .await,
        ),
        (
            "autofix_line",
            server
                .autofix_line(args(json!({"line": "WIFI_TEST|TX_MULTI_VERIFICATION|ANT=15,2|NULL|20000|NEXT|FAIL"}))?)
                .await,
        ),
        (
            "autofix_ini_bundle",
            server
                .autofix_ini_bundle(args(bundle_arguments("[TEST FLOW:Normal]\nRUN=\"RUN\"\n[RUN]\nSTEP=\"WIFI_TEST|TX_MULTI_VERIFICATION|ANT=15,2|NULL|20000|NEXT|FAIL\"\n"))?)
                .await,
        ),
    ];
    let mut saw_error = false;
    for (name, result) in results {
        let result = result.map_err(failed)?;
        saw_error |= result.is_error == Some(true);
        let content = result
            .structured_content
            .unwrap_or_else(|| panic!("{name} returned no structuredContent"));
        assert!(content.is_object(), "{name}: {content}");
        let mut errors = Vec::new();
        schema_errors(&schemas[name], &schemas[name], &content, "", &mut errors);
        assert!(errors.is_empty(), "{name}: {errors:?}\n{content}");
    }
    assert!(saw_error, "the error envelope must be covered");
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn mcp_simplified_inputs_keep_function_detail() -> Result<()> {
    use rmcp::handler::server::wrapper::Parameters;
    use script_audit_mcp::mcp::McpServer;
    use serde_json::json;

    for tool in McpServer::tool_router().list_all() {
        let schema = serde_json::to_string(&tool.input_schema).expect("serializable input schema");
        for removed in [
            "category",
            "cursor",
            "device_scope",
            "dut_slot",
            "sensitive_values",
        ] {
            assert!(
                !schema.contains(&format!("\"{removed}\"")),
                "{} still exposes {removed}",
                tool.name
            );
        }
    }

    let server = McpServer::new(std::sync::Arc::new(MemoryCatalog));
    let request = serde_json::from_value(json!({
        "device_name": "DLLWIFI_TEST", "function_name": "TX_MULTI_VERIFICATION"
    }))
    .map_err(|error| script_audit_mcp::Error::Knowledge(error.to_string()))?;
    let result = server
        .get_function(Parameters(request))
        .await
        .map_err(|error| script_audit_mcp::Error::Knowledge(error.to_string()))?;
    assert_ne!(result.is_error, Some(true), "{result:?}");
    let detail = result.structured_content.unwrap_or_default();
    assert_eq!(detail["function"]["name"], "TX_MULTI_VERIFICATION");
    assert_eq!(detail["function"]["script_interface"], "DLLWIFI_TEST");
    assert_eq!(detail["matched_by"], "script_device");
    assert!(detail.get("device_scope").is_none());
    assert!(detail.get("script_device").is_none());
    assert!(detail["function"].get("composition_supported").is_none());
    assert!(detail["parameters"][0].get("device_name").is_none());
    assert!(detail["parameters"][0]["definition"].get("name").is_none());
    assert!(detail["parameters"].is_array());
    assert!(detail["criteria"].is_array());
    assert!(detail["examples"].is_array());
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn mcp_catalog_tool_returns_structured_data() -> Result<()> {
    use rmcp::handler::server::wrapper::Parameters;
    use script_audit_mcp::mcp::{ListFunctionsRequest, McpServer};
    let server = McpServer::new(std::sync::Arc::new(MemoryCatalog));
    let result = server
        .list_functions(Parameters(ListFunctionsRequest {
            device_name: "SSH".into(),
            limit: None,
        }))
        .await
        .map_err(|error| script_audit_mcp::Error::Knowledge(error.to_string()))?;
    assert_eq!(
        result
            .structured_content
            .as_ref()
            .and_then(|value| value.get("functions"))
            .and_then(serde_json::Value::as_array)
            .map(Vec::len),
        Some(1)
    );
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn mcp_validate_line_optionally_includes_annotated_fields() -> Result<()> {
    use rmcp::handler::server::wrapper::Parameters;
    use script_audit_mcp::mcp::{McpServer, ValidateLineRequest};
    use serde_json::json;

    let server = McpServer::new(std::sync::Arc::new(MemoryCatalog));
    let request = serde_json::from_value::<ValidateLineRequest>(json!({
        "line": "SSH|OPEN|DUT@echo|NULL|1|NEXT|FAIL",
        "include_fields": true
    }))
    .map_err(|error| script_audit_mcp::Error::Knowledge(error.to_string()))?;
    let result = server
        .validate_line(Parameters(request))
        .await
        .map_err(|error| script_audit_mcp::Error::Knowledge(error.to_string()))?;
    let content = result
        .structured_content
        .ok_or_else(|| script_audit_mcp::Error::Knowledge("missing validation output".into()))?;

    assert_eq!(content["status"], "valid");
    assert_eq!(content["segments"][0], "SSH");
    assert_eq!(content["device"], "SSH");
    assert_eq!(content["function"], "OPEN");
    assert_eq!(
        content["parameters"]["fields"][0]["name"],
        "SESSION_PAYLOAD"
    );
    assert_eq!(content["criteria"]["encoding"], "null");
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn mcp_tools_preserve_schemas_lines_and_typed_errors() -> Result<()> {
    use rmcp::handler::server::wrapper::Parameters;
    use script_audit_mcp::mcp::{GetFunctionRequest, McpServer, ValidateLineRequest};
    let server = McpServer::new(std::sync::Arc::new(MemoryCatalog));
    let schema = server
        .get_function(Parameters(GetFunctionRequest {
            device: "DLLWIFI_TEST".into(),
            name: "TX_MULTI_VERIFICATION".into(),
            device_scope: None,
        }))
        .await
        .map_err(|error| script_audit_mcp::Error::Knowledge(error.to_string()))?;
    assert!(
        schema
            .structured_content
            .as_ref()
            .is_some_and(|value| value["parameters"][0]["definition"]["cardinality"] == "MULTIPLE")
    );
    assert!(
        schema
            .structured_content
            .as_ref()
            .is_some_and(|value| value["criteria"][0]["name"] == "POWER")
    );
    let composed = server
        .compose_line(Parameters(wifi_request()))
        .await
        .map_err(|error| script_audit_mcp::Error::Knowledge(error.to_string()))?;
    let line = composed
        .structured_content
        .as_ref()
        .and_then(|value| value["line"].as_str())
        .ok_or_else(|| script_audit_mcp::Error::Knowledge("MCP result is missing a line".into()))?;
    let checked = server
        .validate_line(Parameters(ValidateLineRequest {
            line: line.into(),
            device_scope: None,
            include_fields: false,
        }))
        .await
        .map_err(|error| script_audit_mcp::Error::Knowledge(error.to_string()))?;
    assert!(
        checked
            .structured_content
            .as_ref()
            .is_some_and(|value| value["status"] == "valid")
    );
    let mut invalid = wifi_request();
    invalid.params.clear();
    let error = server
        .compose_line(Parameters(invalid))
        .await
        .map_err(|error| script_audit_mcp::Error::Knowledge(error.to_string()))?;
    assert_eq!(error.is_error, Some(true));
    assert!(
        error
            .structured_content
            .as_ref()
            .is_some_and(|value| value["error"]["code"] == "validation_failed")
    );
    Ok(())
}

#[test]
fn compose_rejects_criteria_keys_that_cannot_round_trip() {
    let mut request = wifi_request();
    request.criteria = CriteriaInput::Named(BTreeMap::from([(
        " Remainder ".into(),
        Value::Single("0".into()),
    )]));
    assert!(fixture().compose_line(request).is_err());
}

/// A JSON-RPC client over an in-memory duplex to an initialized `McpServer` on the fixture.
#[cfg(feature = "mcp")]
struct McpSession {
    input: tokio::io::BufReader<tokio::io::ReadHalf<tokio::io::DuplexStream>>,
    output: tokio::io::WriteHalf<tokio::io::DuplexStream>,
    task: tokio::task::JoinHandle<Result<()>>,
    next_id: u64,
    initialized: serde_json::Value,
}

#[cfg(feature = "mcp")]
impl McpSession {
    async fn start() -> Result<Self> {
        use rmcp::ServiceExt;
        let knowledge = |error: String| script_audit_mcp::Error::Knowledge(error);
        let (client_stream, server_stream) = tokio::io::duplex(64 * 1024);
        let server = script_audit_mcp::mcp::McpServer::new(std::sync::Arc::new(MemoryCatalog));
        let task = tokio::spawn(async move {
            let service = server
                .serve(tokio::io::split(server_stream))
                .await
                .map_err(|error| knowledge(error.to_string()))?;
            service
                .waiting()
                .await
                .map_err(|error| knowledge(error.to_string()))?;
            Ok(())
        });
        let (input, output) = tokio::io::split(client_stream);
        let mut session = Self {
            input: tokio::io::BufReader::new(input),
            output,
            task,
            next_id: 0,
            initialized: serde_json::Value::Null,
        };
        session.initialized = session
            .request(
                "initialize",
                serde_json::json!({"protocolVersion":"2025-06-18","capabilities":{},
                    "clientInfo":{"name":"fixture-client","version":"1"}}),
            )
            .await?;
        session
            .send(serde_json::json!({"jsonrpc":"2.0","method":"notifications/initialized"}))
            .await?;
        Ok(session)
    }

    async fn send(&mut self, value: serde_json::Value) -> Result<()> {
        use tokio::io::AsyncWriteExt;
        let mut payload = serde_json::to_vec(&value)
            .map_err(|error| script_audit_mcp::Error::Knowledge(error.to_string()))?;
        payload.push(b'\n');
        self.output.write_all(&payload).await?;
        self.output.flush().await?;
        Ok(())
    }

    /// Sends a request and returns the whole JSON-RPC response (`result` or `error`).
    async fn request(
        &mut self,
        method: &str,
        params: serde_json::Value,
    ) -> Result<serde_json::Value> {
        use tokio::io::AsyncBufReadExt;
        self.next_id += 1;
        let id = self.next_id;
        self.send(serde_json::json!({"jsonrpc":"2.0","id":id,"method":method,"params":params}))
            .await?;
        let mut payload = String::new();
        if self.input.read_line(&mut payload).await? == 0 {
            return Err(script_audit_mcp::Error::Knowledge(
                "MCP peer closed before a response".into(),
            ));
        }
        let response: serde_json::Value = serde_json::from_str(&payload)
            .map_err(|error| script_audit_mcp::Error::Knowledge(error.to_string()))?;
        assert_eq!(response["id"], id, "{response}");
        Ok(response)
    }

    async fn call_tool(
        &mut self,
        name: &str,
        arguments: serde_json::Value,
    ) -> Result<serde_json::Value> {
        let response = self
            .request(
                "tools/call",
                serde_json::json!({"name":name,"arguments":arguments}),
            )
            .await?;
        assert_ne!(response["result"]["isError"], true, "{name}: {response}");
        Ok(response["result"]["structuredContent"].clone())
    }

    async fn finish(self) -> Result<()> {
        drop(self.output);
        drop(self.input);
        self.task
            .await
            .map_err(|error| script_audit_mcp::Error::Knowledge(error.to_string()))?
    }
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn mcp_autofix_bundle_previews_only_script_rows() -> Result<()> {
    use serde_json::json;

    let mut session = McpSession::start().await?;
    let source = concat!(
        "; WIFI_TEST| unchanged\r\n",
        "[TEST FLOW:Normal]\r\nRUN=\"RUN\"\r\n[RUN]\r\n",
        "STEP=\"WIFI_TEST|TX_MULTI_VERIFICATION|ANT=15,2|NULL|20000|NEXT|FAIL\"\r\n"
    );
    let result = session
        .call_tool(
            "autofix_ini_bundle",
            json!({
                "files": [{"name": "MAIN_FLOW.ini", "text": source}],
                "selected_flow": "[TEST FLOW:Normal]", "dialect": "standard"
            }),
        )
        .await?;
    assert_eq!(result["original_files"][0]["text"], source);
    assert_eq!(
        result["corrected_files"][0]["text"],
        source.replace("STEP=\"WIFI_TEST|", "STEP=\"DLLWIFI_TEST|")
    );
    assert_eq!(result["changes"].as_array().map(Vec::len), Some(1));
    assert_eq!(result["changes"][0]["line"], 5);
    assert!(result["validation"]["status"].is_string());

    let main = "[TEST FLOW:Normal]\nRUN=\"RUN\"\n[RUN]\nSTEP=\"WIFI_TEST|TX_MULTI_VERIFICATION|ANT=15,2|NULL|20000|NEXT|FAIL\"";
    let macros = "[MACRO_X]\r\nSTEP = \"WIFI_TEST#PROXY|TX_MULTI_VERIFICATION|ANT=15,2|NULL|20000|NEXT|FAIL\"\r\n";
    let result = session
        .call_tool(
            "autofix_ini_bundle",
            json!({
                "files": [
                    {"name": "MAIN_FLOW.ini", "text": main},
                    {"name": "MACRO_LIST.ini", "text": macros},
                    {"name": "PARAMETER_LIST.ini", "text": "PASSWORD=WIFI_TEST|unchanged\n"}
                ],
                "selected_flow": "[TEST FLOW:Normal]", "dialect": "standard"
            }),
        )
        .await?;
    assert_eq!(result["changes"].as_array().map(Vec::len), Some(2));
    assert_eq!(
        result["corrected_files"][0]["text"],
        main.replacen("WIFI_TEST|", "DLLWIFI_TEST|", 1)
    );
    assert_eq!(
        result["corrected_files"][1]["text"],
        macros.replacen("WIFI_TEST#", "DLLWIFI_TEST#", 1)
    );
    assert_eq!(
        result["corrected_files"][2]["text"],
        "PASSWORD=WIFI_TEST|unchanged\n"
    );
    session.finish().await
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn mcp_autofix_bundle_repairs_quotes_fields_and_paths() -> Result<()> {
    use serde_json::json;

    let mut session = McpSession::start().await?;
    let main = concat!(
        "[TEST FLOW:Normal]\nRUN=\"RUN\"\n[RUN]\n",
        "OPEN=\"DLLWIFI_TEST|TX_MULTI_VERIFICATION|NULL|NULL|100|NEXT|FAIL\n",
        "RAW=DLLWIFI_TEST|TX_MULTI_VERIFICATION|NULL|NULL|100|NEXT|FAIL\n",
        "TYPO=\"DLLWIFI_TEST|TX_MULTI_VERIFICATIO|NULL|NULL|100|step_two|next\"\n",
        "STEP_TWO=\"SSH|OPEN|NULL|NULL|50|NEXT|FAIL\"\n",
        "WEIRD#Retry2 = \"DLLWIFI_TEST|TX_MULTI_VERIFICATION|NULL|NULL|100|NEXT|FAIL\"\n"
    );
    let result = session
        .call_tool(
            "autofix_ini_bundle",
            json!({
                "files": [{"name": "MAIN_FLOW.ini", "text": main}],
                "selected_flow": "[TEST FLOW:Normal]", "dialect": "standard"
            }),
        )
        .await?;
    assert_eq!(result["changes"].as_array().map(Vec::len), Some(4));
    let expected = concat!(
        "[TEST FLOW:Normal]\nRUN=\"RUN\"\n[RUN]\n",
        "OPEN=\"DLLWIFI_TEST|TX_MULTI_VERIFICATION|NULL|NULL|100|NEXT|FAIL\"\n",
        "RAW=\"DLLWIFI_TEST|TX_MULTI_VERIFICATION|NULL|NULL|100|NEXT|FAIL\"\n",
        "TYPO=\"DLLWIFI_TEST|TX_MULTI_VERIFICATION|NULL|NULL|100|STEP_TWO|NEXT\"\n",
        "STEP_TWO=\"SSH|OPEN|NULL|NULL|50|NEXT|FAIL\"\n",
        "WEIRD#Retry:2 = \"DLLWIFI_TEST|TX_MULTI_VERIFICATION|NULL|NULL|100|NEXT|FAIL\"\n"
    );
    assert_eq!(result["corrected_files"][0]["text"], json!(expected));
    assert!(result["validation"]["status"].is_string());
    session.finish().await
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn mcp_autofix_line_previews_unambiguous_dll_device() -> Result<()> {
    use serde_json::json;

    let mut session = McpSession::start().await?;
    let line = "WIFI_TEST|TX_MULTI_VERIFICATION|ANT=15,2|NULL|20000|NEXT|FAIL";
    let result = session
        .call_tool("autofix_line", json!({"line": line}))
        .await?;
    assert_eq!(result["original"], line);
    assert_eq!(result["corrected"], format!("DLL{line}"));
    assert_eq!(result["changed"], true);
    assert_eq!(result["validation"]["status"], "valid");

    let quick = line.replacen("WIFI_TEST|", "WIFI_TEST#QUICK|", 1);
    let result = session
        .call_tool("autofix_line", json!({"line": quick}))
        .await?;
    assert_eq!(result["corrected"], format!("DLL{quick}"));
    assert_eq!(result["validation"]["status"], "valid");

    for unchanged in [
        format!("DLL{line}"),
        line.replacen("WIFI_TEST|", "WIFI_TEST#UNKNOWN|", 1),
        line.replacen("TX_MULTI_VERIFICATION", "NO_SUCH_FUNCTION", 1),
        format!(";{line}"),
    ] {
        let result = session
            .call_tool("autofix_line", json!({"line": unchanged}))
            .await?;
        assert_eq!(result["corrected"], unchanged);
        assert_eq!(result["changed"], false);
    }

    for wrong_width in [
        "WIFI_TEST|TX_MULTI_VERIFICATION|ANT=15,2|NULL|20000".to_string(),
        format!("{line}|ERRCODE:E001|description"),
    ] {
        let result = session
            .call_tool("autofix_line", json!({"line": wrong_width}))
            .await?;
        assert_eq!(result["corrected"], wrong_width);
        assert_eq!(result["changed"], false);
        assert_eq!(result["validation"]["status"], "invalid");
        assert_eq!(
            result["validation"]["diagnostics"][0]["code"],
            "field_count"
        );
    }

    let builtin = "SSH|OPEN|console@payload|NULL|1000|NEXT|FAIL";
    let result = session
        .call_tool("autofix_line", json!({"line": builtin}))
        .await?;
    assert_eq!(result["corrected"], builtin);
    assert_eq!(result["changed"], false);
    session.finish().await
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn mcp_modern_cacheable_results_include_private_zero_ttl() -> Result<()> {
    use serde_json::json;

    let mut session = McpSession::start().await?;
    let metadata = json!({
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientCapabilities": {},
    });
    let discovery = session
        .request("server/discover", json!({"_meta": metadata}))
        .await?;
    assert!(
        discovery["result"]["supportedVersions"]
            .as_array()
            .is_some_and(|versions| versions.contains(&json!("2026-07-28"))),
        "{discovery}"
    );
    let tools = session
        .request("tools/list", json!({"_meta": metadata}))
        .await?;
    assert_eq!(tools["result"]["ttlMs"], 0);
    assert_eq!(tools["result"]["cacheScope"], "public");
    for (method, mut params) in [
        ("prompts/list", json!({})),
        ("resources/list", json!({})),
        ("resources/templates/list", json!({})),
        ("resources/read", json!({"uri":"docs://script-grammar"})),
    ] {
        params["_meta"] = metadata.clone();
        let response = session.request(method, params).await?;
        assert_eq!(
            response["result"]["resultType"], "complete",
            "{method}: {response}"
        );
        assert_eq!(response["result"]["ttlMs"], 0, "{method}: {response}");
        assert_eq!(
            response["result"]["cacheScope"], "private",
            "{method}: {response}"
        );
    }
    session.finish().await
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn mcp_initialize_includes_server_icon() -> Result<()> {
    use sha2::{Digest, Sha256};

    let session = McpSession::start().await?;
    let icon = &session.initialized["result"]["serverInfo"]["icons"][0];
    assert_eq!(icon["mimeType"], "image/png");
    let source = icon["src"].as_str().unwrap_or_default();
    assert!(source.starts_with("data:image/png;base64,"));
    assert_eq!(
        Sha256::digest(source.as_bytes())
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>(),
        "2cd7a82a70acd27b86f24f518b4abcc3a3740ddfaa12482205611b3be242ead9"
    );
    session.finish().await
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn mcp_catalog_resources_mirror_their_tools() -> Result<()> {
    use serde_json::json;

    let mut session = McpSession::start().await?;
    assert!(
        session.initialized["result"]["capabilities"]["resources"].is_object(),
        "{}",
        session.initialized
    );

    let templates = session
        .request("resources/templates/list", json!({}))
        .await?;
    let templates = templates["result"]["resourceTemplates"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert!(
        !templates
            .iter()
            .any(|template| template["uriTemplate"] == "catalog://devices/{device}")
    );
    for uri_template in [
        "catalog://devices/{device}/functions",
        "catalog://functions/{device}/{name}",
        "catalog://definitions/{kind}/{name}",
        "catalog://examples/{device}/{name}",
        "catalog://troubleshooting/guides/{id}",
    ] {
        assert!(
            templates
                .iter()
                .any(|template| template["uriTemplate"] == uri_template
                    && template["mimeType"] == "application/json"
                    && template["name"].is_string()),
            "missing {uri_template}: {templates:?}"
        );
    }
    let directory = templates
        .iter()
        .find(|template| template["uriTemplate"] == "catalog://devices/{device}/functions")
        .expect("device Function directory resource");
    let description = directory["description"].as_str().unwrap_or_default();
    assert!(description.contains("all Functions"), "{directory}");
    assert!(description.contains("canonical device name"), "{directory}");
    let listed = session.request("resources/list", json!({})).await?;
    let resources = listed["result"]["resources"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    for uri in ["catalog://devices", "catalog://info"] {
        assert!(
            resources.iter().any(
                |resource| resource["uri"] == uri && resource["mimeType"] == "application/json"
            ),
            "missing {uri}: {resources:?}"
        );
    }

    let cases = [
        ("catalog://devices", "list_devices", json!({})),
        ("catalog://info", "catalog_info", json!({})),
        (
            "catalog://troubleshooting/guides/1",
            "get_troubleshooting_guide",
            json!({"id":1}),
        ),
        (
            "catalog://devices/DLLWIFI_TEST/functions",
            "list_functions",
            json!({"device_name":"DLLWIFI_TEST"}),
        ),
        (
            "catalog://functions/%53SH/OPEN",
            "get_function",
            json!({"device_name":"SSH","function_name":"OPEN"}),
        ),
        (
            "catalog://definitions/parameter/ANT",
            "get_definition",
            json!({"kind":"parameter","name":"ANT"}),
        ),
        (
            "catalog://definitions/criterion/POWER",
            "get_definition",
            json!({"kind":"criterion","name":"POWER"}),
        ),
        (
            "catalog://examples/SSH/OPEN",
            "list_examples",
            json!({"device":"SSH","function":"OPEN"}),
        ),
    ];
    for (uri, tool, arguments) in cases {
        let read = session
            .request("resources/read", json!({"uri":uri}))
            .await?;
        let contents = read["result"]["contents"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        assert_eq!(contents.len(), 1, "{uri}: {read}");
        assert_eq!(contents[0]["uri"], uri, "{uri}: {read}");
        assert_eq!(contents[0]["mimeType"], "application/json", "{uri}: {read}");
        let body: serde_json::Value =
            serde_json::from_str(contents[0]["text"].as_str().unwrap_or_default())
                .map_err(|error| script_audit_mcp::Error::Knowledge(error.to_string()))?;
        assert_eq!(body, session.call_tool(tool, arguments).await?, "{uri}");
    }

    for uri in [
        "catalog://nothing",
        "catalog://devices/SSH",
        "catalog://devices/SSH/extra/segment",
        "catalog://functions/SSH/NO_SUCH_FUNCTION",
        "catalog://devices/NO_SUCH_DEVICE",
        "catalog://definitions/parameter/NO_SUCH_FIELD",
        "catalog://definitions/widget/POWER",
        "file:///etc/passwd",
    ] {
        let read = session
            .request("resources/read", json!({"uri":uri}))
            .await?;
        assert_eq!(read["error"]["code"], -32002, "{uri}: {read}");
        assert!(read["result"].is_null(), "{uri}: {read}");
    }
    session.finish().await
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn mcp_documentation_resources_serve_versioned_markdown() -> Result<()> {
    use serde_json::json;

    let mut session = McpSession::start().await?;
    let instructions = session.initialized["result"]["instructions"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    let listed = session.request("resources/list", json!({})).await?;
    let resources = listed["result"]["resources"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    for (uri, terms) in [
        (
            "docs://script-grammar",
            &[
                "convention 1",
                "convention 2",
                "*V:Section#",
                "effective_line",
                "dispatch_kind",
                "MACRO_LIST.ini",
                "SINGLE",
                "MULTIPLE",
                "NULL",
            ][..],
        ),
        (
            "docs://script-devices",
            &[
                "Script device",
                "Device scope",
                "DLL",
                "#QUICK",
                "#PROXY",
                "Interface",
                "`list_functions` with `device_name`",
                "`get_function` with `device_name` and `function_name`",
                "Omit `limit`",
                "Preserve any requested DLL mode suffix",
            ][..],
        ),
        (
            "docs://ini-bundle-dialects",
            &[
                "Test Scripts INI dialects",
                "standard",
                "checker_legacy",
                "main flow file (`MAIN_FLOW.ini`)",
                "`validate_ini_bundle` with `files`, `selected_flow`, and `dialect`",
                "ERRCODE:",
            ][..],
        ),
    ] {
        assert!(
            resources
                .iter()
                .any(|resource| resource["uri"] == uri && resource["mimeType"] == "text/markdown"),
            "missing {uri}: {resources:?}"
        );
        assert!(instructions.contains(uri), "instructions lack {uri}");
        let read = session
            .request("resources/read", json!({"uri":uri}))
            .await?;
        let contents = &read["result"]["contents"][0];
        assert_eq!(contents["uri"], uri, "{read}");
        assert_eq!(contents["mimeType"], "text/markdown", "{read}");
        let text = contents["text"].as_str().unwrap_or_default();
        assert!(text.starts_with("# "), "{uri} lacks a heading");
        for term in terms {
            assert!(text.contains(term), "{uri} lacks {term}");
        }
    }
    let missing = session
        .request("resources/read", json!({"uri":"docs://nothing"}))
        .await?;
    assert_eq!(missing["error"]["code"], -32002, "{missing}");
    session.finish().await
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn mcp_workflow_prompts_render_with_existing_tools_and_enforce_arguments() -> Result<()> {
    use serde_json::json;

    let mut session = McpSession::start().await?;
    assert!(
        session.initialized["result"]["capabilities"]["prompts"].is_object(),
        "{}",
        session.initialized
    );
    let tools = session.request("tools/list", json!({})).await?;
    let tools = tools["result"]["tools"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let mut known: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for tool in &tools {
        known.insert(tool["name"].as_str().unwrap_or_default().to_string());
        if let Some(properties) = tool["inputSchema"]["properties"].as_object() {
            known.extend(properties.keys().cloned());
        }
    }

    let listed = session.request("prompts/list", json!({})).await?;
    let prompts = listed["result"]["prompts"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let names: Vec<_> = prompts
        .iter()
        .filter_map(|prompt| prompt["name"].as_str())
        .collect();
    assert_eq!(
        names,
        [
            "compose-test-step",
            "explain-script-line",
            "review-ini-bundle",
            "plan-to-bundle",
            "troubleshoot-failing-line",
            "diagnose-dut-issue"
        ]
    );
    for prompt in &prompts {
        let name = prompt["name"].as_str().unwrap_or_default();
        assert!(
            prompt["title"].is_string() && prompt["description"].is_string(),
            "{prompt}"
        );
        let arguments = prompt["arguments"].as_array().cloned().unwrap_or_default();
        // diagnose-dut-issue needs any one of log, line, or symptom instead.
        let any_of = name == "diagnose-dut-issue";
        assert!(
            any_of
                || arguments
                    .iter()
                    .any(|argument| argument["required"] == true),
            "{name} has no required argument"
        );
        let mut supplied = serde_json::Map::new();
        if any_of {
            supplied.insert("log".into(), "ERRCODE:201 wait prompt timeout".into());
        }
        for argument in &arguments {
            assert!(argument["description"].is_string(), "{name}: {argument}");
            let value = match argument["name"].as_str().unwrap_or_default() {
                "dialect" => "standard",
                "flow_variant" => "sampling",
                "line" => "SSH|OPEN|ls|OK|1000|NEXT|FAIL",
                "device" => "SSH",
                other => other,
            };
            if argument["required"] == true {
                supplied.insert(
                    argument["name"].as_str().unwrap_or_default().into(),
                    value.into(),
                );
            }
        }

        let rendered = session
            .request("prompts/get", json!({"name":name,"arguments":supplied}))
            .await?;
        let messages = rendered["result"]["messages"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        assert!(!messages.is_empty(), "{name}: {rendered}");
        let text: String = messages
            .iter()
            .filter_map(|message| message["content"]["text"].as_str())
            .collect();
        let workflow_terms: &[&str] = match name {
            "compose-test-step" => {
                let description = prompt["description"].as_str().unwrap_or_default();
                assert!(!description.contains("ready Function"), "{prompt}");
                &[
                    "`list_functions` with `device_name`",
                    "Omit `limit`",
                    "`get_function` with `device_name` and `function_name`",
                    "Preserve any requested DLL mode suffix",
                    "If a line was composed",
                ]
            }
            "explain-script-line" => &[
                "input_context.kind",
                "dispatch_kind",
                "validate_ini_bundle",
                "MACRO_LIST.ini",
                "`get_function` with `device_name` and `function_name`",
            ],
            "review-ini-bundle" => &[
                "main flow file (MAIN_FLOW.ini)",
                "`get_function` with `device_name` and `function_name`",
            ],
            "troubleshoot-failing-line" => {
                &["`get_function` with `device_name` and `function_name`"]
            }
            _ => &[],
        };
        for term in workflow_terms {
            assert!(text.contains(term), "{name} lacks {term}: {text}");
        }
        for value in supplied.values() {
            assert!(
                text.contains(value.as_str().unwrap_or_default()),
                "{name} drops {value}"
            );
        }
        let mut referenced_tool = false;
        for token in text.split('`').skip(1).step_by(2) {
            let identifier = !token.is_empty()
                && token.contains('_')
                && token
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte == b'_');
            if identifier {
                assert!(known.contains(token), "{name} names unknown `{token}`");
                referenced_tool |= tools.iter().any(|tool| tool["name"] == token);
            }
        }
        assert!(referenced_tool, "{name} names no tool");

        for (index, argument) in arguments.iter().enumerate() {
            if argument["required"] != true {
                continue;
            }
            let mut missing = supplied.clone();
            missing.remove(argument["name"].as_str().unwrap_or_default());
            let rejected = session
                .request("prompts/get", json!({"name":name,"arguments":missing}))
                .await?;
            assert_eq!(
                rejected["error"]["code"], -32602,
                "{name} #{index}: {rejected}"
            );
        }
        let mut unknown = supplied.clone();
        unknown.insert("not_an_argument".into(), "x".into());
        let rejected = session
            .request("prompts/get", json!({"name":name,"arguments":unknown}))
            .await?;
        assert_eq!(rejected["error"]["code"], -32602, "{name}: {rejected}");
    }
    for arguments in [
        json!({"name":"review-ini-bundle","arguments":{"selected_flow":"[TEST FLOW:Normal]","dialect":"guessed"}}),
        json!({"name":"plan-to-bundle","arguments":{"selected_flow":"[TEST FLOW:Normal]","flow_variant":"automatic"}}),
        json!({"name":"no-such-prompt","arguments":{}}),
    ] {
        let rejected = session.request("prompts/get", arguments.clone()).await?;
        assert_eq!(rejected["error"]["code"], -32602, "{arguments}: {rejected}");
    }
    session.finish().await
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn mcp_protocol_advertises_and_dispatches_tools() -> Result<()> {
    use rmcp::ServiceExt;
    use serde_json::{Value as JsonValue, json};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream, ReadHalf, WriteHalf};

    async fn send(writer: &mut WriteHalf<DuplexStream>, value: JsonValue) -> Result<()> {
        let mut payload = serde_json::to_vec(&value)
            .map_err(|error| script_audit_mcp::Error::Knowledge(error.to_string()))?;
        payload.push(b'\n');
        writer.write_all(&payload).await?;
        writer.flush().await?;
        Ok(())
    }

    async fn receive(reader: &mut BufReader<ReadHalf<DuplexStream>>) -> Result<JsonValue> {
        let mut payload = String::new();
        if reader.read_line(&mut payload).await? == 0 {
            return Err(script_audit_mcp::Error::Knowledge(
                "MCP peer closed before a response".into(),
            ));
        }
        serde_json::from_str(&payload)
            .map_err(|error| script_audit_mcp::Error::Knowledge(error.to_string()))
    }

    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        let (client_stream, server_stream) = tokio::io::duplex(16 * 1024);
        let server = script_audit_mcp::mcp::McpServer::new(std::sync::Arc::new(MemoryCatalog));
        let task = tokio::spawn(async move {
            let service = server.serve(tokio::io::split(server_stream)).await
                .map_err(|error| script_audit_mcp::Error::Knowledge(error.to_string()))?;
            service.waiting().await.map_err(|error| script_audit_mcp::Error::Knowledge(error.to_string()))?;
            Ok::<(), script_audit_mcp::Error>(())
        });
        let (input, mut output) = tokio::io::split(client_stream);
        let mut input = BufReader::new(input);
        send(&mut output, json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{
            "protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"fixture-client","version":"1"}
        }})).await?;
        let initialized = receive(&mut input).await?;
        assert_eq!(initialized["id"], 1);
        assert_eq!(initialized["result"]["serverInfo"]["name"], "Script Audit");
        assert!(initialized["result"]["capabilities"]["tools"].is_object());
        let instructions = initialized["result"]["instructions"].as_str().unwrap_or_default();
        for term in ["Script device", "Device scope", "DLL", "list_devices", "get_function", "validate_line"] {
            assert!(instructions.contains(term), "instructions lack {term}: {instructions}");
        }
        send(&mut output, json!({"jsonrpc":"2.0","method":"notifications/initialized"})).await?;
        send(&mut output, json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}})).await?;
        let listed = receive(&mut input).await?;
        let tools = listed["result"]["tools"].as_array()
            .ok_or_else(|| script_audit_mcp::Error::Knowledge("missing tool discovery result".into()))?;
        assert!(tools.iter().all(|tool| tool["name"] != "get_function_readiness"),
            "readiness must not be a separate public tool");
        assert!(!instructions.contains("get_function_readiness"));
        assert!(instructions.contains("Test Scripts INI"));
        for name in ["validate_ini_bundle", "autofix_ini_bundle", "compare_plan_to_bundle", "compose_ini_bundle"] {
            let tool = tools.iter().find(|tool| tool["name"] == name)
                .unwrap_or_else(|| panic!("missing retained tool {name}"));
            assert!(tool["title"].as_str().is_some_and(|title| title.contains("Test Scripts INI")),
                "unexpected title for {name}: {}", tool["title"]);
        }
        assert_eq!(tools.len(), 19);
        for name in ["catalog_info", "list_devices", "get_definition", "find_functions_using", "search_catalog", "list_examples", "list_functions", "get_function", "compose_line", "validate_line", "validate_ini_bundle", "autofix_line", "autofix_ini_bundle", "compare_plan_to_bundle", "compose_ini_bundle", "search_troubleshooting", "match_troubleshooting_log", "get_troubleshooting_guide", "list_troubleshooting_facets"] {
            assert!(tools.iter().any(|tool| tool["name"] == name && tool["annotations"]["readOnlyHint"] == true));
        }
        for removed in ["parse_line", "suggest_criteria"] {
            assert!(tools.iter().all(|tool| tool["name"] != removed));
        }
        // deploy/update.sh fails release verification when the smoke script's tool set drifts.
        let smoke = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/deploy/mcp_smoke.py"))?;
        let smoke_tools: std::collections::BTreeSet<&str> = smoke
            .split_once("EXPECTED_TOOLS = {")
            .and_then(|(_, rest)| rest.split_once('}'))
            .map(|(body, _)| body.split('"').skip(1).step_by(2).collect())
            .unwrap_or_default();
        let served_tools: std::collections::BTreeSet<&str> = tools.iter()
            .filter_map(|tool| tool["name"].as_str()).collect();
        assert_eq!(smoke_tools, served_tools, "deploy/mcp_smoke.py EXPECTED_TOOLS must match tools/list");
        assert!(tools.iter().any(|tool| tool["name"] == "compose_ini_bundle"
            && tool["inputSchema"]["properties"]["procedure_templates"].is_object()));
        assert!(tools.iter().any(|tool| tool["name"] == "compose_ini_bundle"
            && tool["inputSchema"]["properties"]["draft_approval"].is_object()));
        for case in ["missing_variant", "missing_selected_flow", "automatic_variant", "oversized_policy", "too_many_policy_sources"] {
            let mut arguments = compose_bundle_arguments();
            match case {
                "missing_variant" => { arguments["comparison"].as_object_mut().map(|fields| fields.remove("flow_variant")); }
                "missing_selected_flow" => { arguments["comparison"]["bundle"].as_object_mut().map(|fields| fields.remove("selected_flow")); }
                "automatic_variant" => arguments["comparison"]["flow_variant"] = json!("automatic"),
                _ => {
                    arguments["comparison"]["plan"]["sampling_policy"] = json!({"rate":{"value":5,"unit":"%"},
                        "schedule":if case == "oversized_policy" { "x".repeat(4097) } else { "synthetic shift".into() },
                        "provenance":if case == "too_many_policy_sources" { vec![json!({"source_id":"plan","revision":"3.8","excerpt":"synthetic"}); 33] } else { vec![] }});
                }
            }
            send(&mut output, json!({"jsonrpc":"2.0","id":35,"method":"tools/call","params":{
                "name":"compose_ini_bundle","arguments":arguments
            }})).await?;
            let rejected = receive(&mut input).await?;
            assert!(rejected["error"].is_null(), "{case}: {rejected}");
            assert_eq!(rejected["result"]["isError"], true, "{case}: {rejected}");
        }
        let mut composition = compose_bundle_arguments();
        composition["procedure_templates"] = json!([procedure_pack("TX-OFDM6", "DLLWIFI_TEST", "RX_VERIFY_PER")]);
        send(&mut output, json!({"jsonrpc":"2.0","id":29,"method":"tools/call","params":{
            "name":"compose_ini_bundle","arguments":composition
        }})).await?;
        let preview = receive(&mut input).await?;
        assert_ne!(preview["result"]["isError"], true, "{preview}");
        let preview = &preview["result"]["structuredContent"];
        assert_eq!(preview["ready_for_review"], false);
        assert_eq!(preview["draft_files"], composition["comparison"]["bundle"]["files"]);
        assert_eq!(preview["diffs"], json!([]));
        assert!(preview["blockers"].as_array().is_some_and(|items| !items.is_empty()));
        assert_eq!(preview["draft_approval"]["status"], "not_supplied");
        composition["draft_approval"] = json!({"subject_identity":preview["draft_identity"],
            "approver":"fixture reviewer", "evidence":"fixture only", "kind":"operator_review"});
        send(&mut output, json!({"jsonrpc":"2.0","id":36,"method":"tools/call","params":{
            "name":"compose_ini_bundle","arguments":composition
        }})).await?;
        let claimed = receive(&mut input).await?;
        assert_eq!(claimed["result"]["structuredContent"]["draft_approval"]["status"], "blocked");
        assert_eq!(claimed["result"]["structuredContent"]["export"], "not_performed");
        for (field, value) in [("approved", json!(true)), ("output_path", json!("./working.ini")), ("draft_approval", json!(true))] {
            let mut malformed = composition.clone();
            malformed[field] = value;
            send(&mut output, json!({"jsonrpc":"2.0","id":37,"method":"tools/call","params":{
                "name":"compose_ini_bundle","arguments":malformed
            }})).await?;
            let rejected = receive(&mut input).await?;
            assert!(rejected["error"].is_null(), "{rejected}");
            assert_eq!(rejected["result"]["isError"], true, "{rejected}");
        }
        send(&mut output, json!({"jsonrpc":"2.0","id":26,"method":"tools/call","params":{
            "name":"compare_plan_to_bundle","arguments":tx_plan_arguments()
        }})).await?;
        let compared = receive(&mut input).await?;
        assert_ne!(compared["result"]["isError"], true, "{compared}");
        assert_eq!(compared["result"]["structuredContent"]["coverage"][0]["status"], "unknown");
        assert_eq!(compared["result"]["structuredContent"]["ready_for_review"], false);
        for arguments in [rx_plan_arguments(), calibration_plan_arguments(), bluetooth_rx_arguments()] {
            send(&mut output, json!({"jsonrpc":"2.0","id":28,"method":"tools/call","params":{
                "name":"compare_plan_to_bundle","arguments":arguments
            }})).await?;
            let response = receive(&mut input).await?;
            assert_ne!(response["result"]["isError"], true, "{response}");
            assert!(response["result"]["structuredContent"]["coverage"].is_array(), "{response}");
            assert_eq!(response["result"]["structuredContent"]["ready_for_review"], false);
        }
        for arguments in [json!({"bundle":bundle_arguments(""),"plan":{},"flow_variant":"normal"}), json!({"execute":true})] {
            send(&mut output, json!({"jsonrpc":"2.0","id":27,"method":"tools/call","params":{
                "name":"compare_plan_to_bundle","arguments":arguments
            }})).await?;
            let rejected = receive(&mut input).await?;
            assert!(rejected["error"].is_null(), "{rejected}");
            assert_eq!(rejected["result"]["isError"], true, "{rejected}");
        }
        for (index, (name, arguments)) in [
            ("list_functions", json!({"device_name":"SSH"})),
            ("get_function", json!({"device_name":"DLLWIFI_TEST","function_name":"TX_MULTI_VERIFICATION"})),
            ("compose_line", serde_json::to_value(wifi_request()).map_err(|error| script_audit_mcp::Error::Knowledge(error.to_string()))?),
            ("validate_line", json!({"line":"DLLWIFI_TEST|TX_MULTI_VERIFICATION|ANT=15,2|NULL|20000|NEXT|FAIL","include_fields":true})),
        ].into_iter().enumerate() {
            let request_id = index + 3;
            send(&mut output, json!({"jsonrpc":"2.0","id":request_id,"method":"tools/call","params":{"name":name,"arguments":arguments}})).await?;
            let response = receive(&mut input).await?;
            assert_eq!(response["id"], request_id);
            assert!(response["error"].is_null(), "{response}");
            assert_ne!(response["result"]["isError"], true, "{response}");
            assert!(response["result"]["structuredContent"].is_object(), "{response}");
        }
        let source = concat!(
            "; sanitized regression\n[TEST FLOW:Normal]\nRUN = \"RUN\"\n[RUN]\n",
            "A = \"DLLQSPR#QUICK|FUNC|ANT=1|POWER=5dB|NULL|SET_IPLAS_INFO|FAIL\n",
            "B = \"DLLQSPR|FUNC|NULL|NULL|100|NEXT|FAIL\n",
            "C = \"DLLQSPR|FUNC|NULL|NULL|100|QUIT|FAIL|Error:opaque\"\n",
        );
        send(&mut output, json!({"jsonrpc":"2.0","id":20,"method":"tools/call","params":{
            "name":"validate_ini_bundle","arguments":{
                "files":[{"name":"MAIN_FLOW.ini","text":source}],
                "selected_flow":"[TEST FLOW:Normal]","dialect":"standard",
                "runtime_bindings":[]
            }
        }})).await?;
        let response = receive(&mut input).await?;
        assert!(response["error"].is_null(), "{response}");
        assert_ne!(response["result"]["isError"], true, "{response}");
        let report = &response["result"]["structuredContent"];
        assert_eq!(report["status"], "invalid", "{report}");
        assert_eq!(report["layers"]["structure"], "invalid");
        assert_eq!(report["layers"]["control_flow"], "invalid");
        assert_eq!(report["layers"]["references"], "valid");
        assert_eq!(report["layers"]["catalog"], "invalid");
        let findings = report["diagnostics"].as_array().ok_or_else(||
            script_audit_mcp::Error::Knowledge("missing bundle diagnostics".into()))?;
        assert_eq!(findings.iter().filter(|issue| issue["code"] == "UNTERMINATED_QUOTE").count(), 2);
        assert!(findings.iter().any(|issue| issue["code"] == "BRANCH_TARGET_MISSING"
            && issue["file"] == "MAIN_FLOW.ini" && issue["line"] == 5
            && issue["section"] == "RUN" && issue["row"] == "A"
            && issue["field"] == "pass_path" && issue["evidence"] == "SET_IPLAS_INFO"));
        assert_eq!(report["source_files"][0]["text"], source);
        assert_eq!(report["script_sections"][0]["rows"][0]["parameters"], "ANT=1");
        assert_eq!(report["script_sections"][0]["rows"][0]["criteria"], "POWER=5dB");
        assert_eq!(report["script_sections"][0]["rows"][2]["error_code"], "Error:opaque");
        assert_eq!(report["hardware_verification"], "unchecked");
        assert_eq!(report["packaging"], "unchecked");
        send(&mut output, json!({"jsonrpc":"2.0","id":24,"method":"tools/call","params":{
            "name":"validate_ini_bundle","arguments":{
                "files":[
                    {"name":"MAIN_FLOW.ini","text":"[TEST FLOW:Normal]\nRUN=\"RUN\"\n[RUN]\nA=\"MACRO|READ|CHANNEL=6115|NULL|1|NEXT|FAIL\"\n"},
                    {"name":"MACRO_LIST.ini","text":"[READ]\nSTEP=\"DLL|F|*V:Macro-Param_CHANNEL#|NULL|1|QUIT|FAIL\"\n"}
                ],"selected_flow":"[TEST FLOW:Normal]","dialect":"standard"
            }
        }})).await?;
        let response = receive(&mut input).await?;
        assert_ne!(response["result"]["isError"], true, "{response}");
        let report = &response["result"]["structuredContent"];
        assert_eq!(report["layers"]["control_flow"], "valid", "{report}");
        assert_eq!(report["layers"]["references"], "valid", "{report}");
        assert_eq!(report["execution"][1]["parameters"], "6115");
        assert_eq!(report["execution"][1]["call_site"], "row:0");
        send(&mut output, json!({"jsonrpc":"2.0","id":25,"method":"tools/call","params":{
            "name":"validate_ini_bundle","arguments":{
                "files":[{"name":"MAIN_FLOW.ini","text":"[TEST FLOW:Normal]\nRUN=\"RUN\"\n[RUN]\nA=\"DLLWIFI_TEST#QUICK|TX_MULTI_VERIFICATION|ANT=15,2|POWER=5dB|NULL|QUIT|FAIL|ERRCODE:opaque\"\n"}],
                "selected_flow":"[TEST FLOW:Normal]","dialect":"standard"
            }
        }})).await?;
        let response = receive(&mut input).await?;
        assert_ne!(response["result"]["isError"], true, "{response}");
        let report = &response["result"]["structuredContent"];
        assert_eq!(report["status"], "valid", "{report}");
        assert_eq!(report["layers"]["catalog"], "valid", "{report}");
        assert_eq!(report["execution"][0]["device"], "DLLWIFI_TEST#QUICK");
        assert_eq!(report["runtime_verification"], "unchecked");
        send(&mut output, json!({"jsonrpc":"2.0","id":21,"method":"tools/call","params":{
            "name":"validate_ini_bundle","arguments":{
                "files":[],"selected_flow":"[TEST FLOW:Normal]","dialect":"standard"
            }
        }})).await?;
        let rejected = receive(&mut input).await?;
        assert!(rejected["error"].is_null(), "{rejected}");
        assert_eq!(rejected["result"]["isError"], true);
        assert_eq!(rejected["result"]["structuredContent"]["error"]["code"], "invalid_input");
        for arguments in [
            json!({"files":[],"selected_flow":"[TEST FLOW:Normal]"}),
            json!({"files":[],"selected_flow":"[TEST FLOW:Normal]","dialect":"guessed"}),
            json!({"files":[],"selected_flow":"[TEST FLOW:Normal]","dialect":"standard","execute":true}),
        ] {
            send(&mut output, json!({"jsonrpc":"2.0","id":22,"method":"tools/call","params":{
                "name":"validate_ini_bundle","arguments":arguments
            }})).await?;
            let malformed = receive(&mut input).await?;
            assert!(malformed["error"].is_null(), "{malformed}");
            assert_eq!(malformed["result"]["isError"], true, "{malformed}");
        }
        send(&mut output, json!({"jsonrpc":"2.0","id":23,"method":"method/does-not-exist","params":{}})).await?;
        let malformed = receive(&mut input).await?;
        assert_eq!(malformed["error"]["code"], -32601, "{malformed}");
        assert!(malformed["result"].is_null());
        drop(output);
        drop(input);
        task.await.map_err(|error| script_audit_mcp::Error::Knowledge(error.to_string()))??;
        struct DraftCatalog;
        impl script_audit_mcp::Catalog for DraftCatalog {
            fn snapshot(&self) -> Result<Snapshot> { Ok(tx_plan_snapshot()) }
        }
        let (client_stream, server_stream) = tokio::io::duplex(16 * 1024);
        let server = script_audit_mcp::mcp::McpServer::new(std::sync::Arc::new(DraftCatalog));
        let task = tokio::spawn(async move {
            let service = server.serve(tokio::io::split(server_stream)).await
                .map_err(|error| script_audit_mcp::Error::Knowledge(error.to_string()))?;
            service.waiting().await.map_err(|error| script_audit_mcp::Error::Knowledge(error.to_string()))?;
            Ok::<(), script_audit_mcp::Error>(())
        });
        let (input, mut output) = tokio::io::split(client_stream);
        let mut input = BufReader::new(input);
        send(&mut output, json!({"jsonrpc":"2.0","id":30,"method":"initialize","params":{
            "protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"draft-fixture","version":"1"}
        }})).await?;
        receive(&mut input).await?;
        send(&mut output, json!({"jsonrpc":"2.0","method":"notifications/initialized"})).await?;
        let arguments = reviewed_composition_arguments().await?;
        send(&mut output, json!({"jsonrpc":"2.0","id":31,"method":"tools/call","params":{
            "name":"compose_ini_bundle","arguments":arguments
        }})).await?;
        let response = receive(&mut input).await?;
        assert_ne!(response["result"]["isError"], true, "{response}");
        let draft = &response["result"]["structuredContent"];
        assert!(draft["draft_files"][0]["text"].as_str().is_some_and(|text| text.contains("TX_DRAFT_0=\"TX_DRAFT_0\"\r\n")));
        assert!(draft["draft_files"][5]["text"].as_str().is_some_and(|text| text.contains("TARGET=15.5dBm\nPOWER=-1~2dB\nEVM=<-35dB\n")));
        assert_eq!(draft["draft_files"][2], arguments["comparison"]["bundle"]["files"][2]);
        assert_eq!(draft["comparison"]["mandatory"]["matched"], 1);
        assert_eq!(draft["diffs"].as_array().map(Vec::len), Some(2));
        assert_eq!(draft["ready_for_review"], false);
        for malformed in [json!({"execute":true}), json!({"comparison":{},"flow_anchor":""})] {
            send(&mut output, json!({"jsonrpc":"2.0","id":32,"method":"tools/call","params":{
                "name":"compose_ini_bundle","arguments":malformed
            }})).await?;
            let response = receive(&mut input).await?;
            assert_eq!(response["result"]["isError"], true);
            assert!(response["error"].is_null());
        }
        let mut oversized = arguments.clone();
        oversized["flow_anchor"] = "x".repeat(513).into();
        send(&mut output, json!({"jsonrpc":"2.0","id":33,"method":"tools/call","params":{
            "name":"compose_ini_bundle","arguments":oversized
        }})).await?;
        let rejected = receive(&mut input).await?;
        assert_eq!(rejected["result"]["isError"], true);
        assert_eq!(rejected["result"]["structuredContent"]["error"]["code"], "invalid_input");
        send(&mut output, json!({"jsonrpc":"2.0","id":34,"method":"tools/call","params":{
            "name":"compose_ini_bundle","arguments":arguments
        }})).await?;
        let repeated = receive(&mut input).await?;
        assert_eq!(repeated["result"]["structuredContent"], *draft);
        drop(output);
        drop(input);
        task.await.map_err(|error| script_audit_mcp::Error::Knowledge(error.to_string()))??;
        Ok(())
    }).await.map_err(|error| script_audit_mcp::Error::Knowledge(error.to_string()))?
}

#[test]
fn review_regression_empty_optional_values_are_rejected() {
    for raw in ["", " ", "\n"] {
        let mut request = wifi_request();
        request.criteria = CriteriaInput::Named(BTreeMap::from([(
            "POWER".into(),
            Value::Single(raw.into()),
        )]));
        assert!(fixture().compose_line(request).is_err());
    }
}

#[cfg(feature = "mcp")]
fn bundle_arguments(text: &str) -> serde_json::Value {
    serde_json::json!({
        "files": [{"name": "MAIN_FLOW.ini", "text": text}],
        "selected_flow": "[TEST FLOW:Normal]", "dialect": "standard"
    })
}

#[cfg(feature = "mcp")]
fn tx_plan_arguments() -> serde_json::Value {
    serde_json::json!({
        "bundle": bundle_arguments(concat!(
            "[TEST FLOW:Normal]\nRUN=\"RUN\"\n[RUN]\n",
            "OFDM6=\"DLLWIFI_TEST|TX_MULTI_VERIFICATION|BAND=6G&ANT=1,2,4,8&STANDARD=11AG&FREQ=6115&BW=20&DATA_RATE=OFDM6&TX_TARGET_POWER=15.5dBm&FRAME_COUNT=500|POWER=-1~2dB&EVM=<-35dB|1|QUIT|FAIL\"\n"
        )),
        "flow_variant": "normal",
        "plan": {
            "controlling_source": "plan", "station": "HH5K Wireless Test_2",
            "sources": [{"id":"plan","revision":"3.8","kind":"test_plan","approved":true}],
            "requirements": [{
                "id":"TX-OFDM6", "applicability":"mandatory",
                "provenance":[{"source_id":"plan","revision":"3.8","location":"page 33, Table 17","excerpt":"OFDM6 target 15.5 dBm; EVM strictly below -35 dB"}],
                "test": {
                    "technology":"wifi", "purpose":"tx", "band":"6G", "standard":"11AG",
                    "frequency":{"value":6115,"unit":"MHz"}, "bandwidth":{"value":20,"unit":"MHz"},
                    "rate":"OFDM6", "chains":{"kind":"per_chain","value":[1,2,4,8]},
                    "power_target":{"value":15.5,"unit":"dBm"},
                    "power_tolerance":{"lower":-1,"upper":2,"unit":"dB"},
                    "evm":{"operator":"lt","threshold":{"value":-35,"unit":"dB"}}, "packet_count":500
                }
            }]
        }
    })
}

#[cfg(feature = "mcp")]
fn compose_bundle_arguments() -> serde_json::Value {
    let mut comparison = tx_plan_arguments();
    comparison["bundle"]["files"] = serde_json::json!([
        {"name":"MAIN_FLOW.ini","text":"; synthetic base\n[TEST FLOW:Normal]\n; INSERT TX HERE\nRUN=\"RUN\"\n[RUN]\nKEEP=\"DLLWIFI_TEST|TX_MULTI_VERIFICATION|ANT=1|NULL|1|QUIT|FAIL\"\n; historical checksum: original-unverified\n"},
        {"name":"MACRO_LIST.ini","text":"; unchanged macros\n"},
        {"name":"FACTORY_SETTING.ini","text":"[STATION]\nEquipment=synthetic\n"},
        {"name":"PARAMETER_LIST.ini","text":"; repeated comments\n; repeated comments\n"},
        {"name":"RD_SETTING.ini","text":"; untouched routing\n"},
        {"name":"TEST_SPEC.ini","text":"; original definitions\n"}
    ]);
    serde_json::json!({
        "comparison":comparison,
        "review":null,
        "template_pack":null,
        "flow_anchor":"; INSERT TX HERE\n"
    })
}

#[cfg(feature = "mcp")]
async fn compose_report(arguments: serde_json::Value) -> Result<serde_json::Value> {
    compose_report_with_snapshot(arguments, tx_plan_snapshot()).await
}

#[cfg(feature = "mcp")]
async fn compose_report_with_snapshot(
    arguments: serde_json::Value,
    snapshot: Snapshot,
) -> Result<serde_json::Value> {
    let request = serde_json::from_value(arguments)
        .map_err(|error| script_audit_mcp::Error::Knowledge(error.to_string()))?;
    compose_typed_report(request, snapshot).await
}

#[cfg(feature = "mcp")]
async fn compose_typed_report(
    request: script_audit_mcp::bundle::compose::ComposeBundleRequest,
    snapshot: Snapshot,
) -> Result<serde_json::Value> {
    let server =
        script_audit_mcp::mcp::McpServer::new(std::sync::Arc::new(CompositionCatalog(snapshot)));
    let result = server
        .compose_ini_bundle(rmcp::handler::server::wrapper::Parameters(request))
        .await
        .map_err(|error| script_audit_mcp::Error::Knowledge(error.to_string()))?;
    assert_ne!(result.is_error, Some(true), "{result:?}");
    result
        .structured_content
        .ok_or_else(|| script_audit_mcp::Error::Knowledge("missing composition result".into()))
}

#[cfg(feature = "mcp")]
struct CompositionCatalog(Snapshot);

#[cfg(feature = "mcp")]
impl script_audit_mcp::Catalog for CompositionCatalog {
    fn snapshot(&self) -> Result<Snapshot> {
        Ok(self.0.clone())
    }
}

#[cfg(feature = "mcp")]
async fn wifi_comparison_report(arguments: serde_json::Value) -> Result<serde_json::Value> {
    let server = script_audit_mcp::mcp::McpServer::new(std::sync::Arc::new(CompositionCatalog(
        wifi_composition_snapshot(),
    )));
    let request = serde_json::from_value(arguments)
        .map_err(|error| script_audit_mcp::Error::Knowledge(error.to_string()))?;
    let result = server
        .compare_plan_to_bundle(rmcp::handler::server::wrapper::Parameters(request))
        .await
        .map_err(|error| script_audit_mcp::Error::Knowledge(error.to_string()))?;
    assert_ne!(result.is_error, Some(true), "{result:?}");
    result
        .structured_content
        .ok_or_else(|| script_audit_mcp::Error::Knowledge("missing comparison result".into()))
}

#[cfg(feature = "mcp")]
async fn reviewed_composition_arguments() -> Result<serde_json::Value> {
    let mut arguments = compose_bundle_arguments();
    for file in arguments["comparison"]["bundle"]["files"]
        .as_array_mut()
        .ok_or_else(|| script_audit_mcp::Error::Knowledge("missing fixture files".into()))?
    {
        file["text"] = format!(
            "; SYNTHETIC FIXTURE ONLY\n{}",
            file["text"].as_str().unwrap_or("")
        )
        .into();
    }
    arguments["comparison"]["bundle"]["files"][0]["text"] = concat!(
        "; SYNTHETIC FIXTURE ONLY\r\n; keep order and CRLF\r\n",
        "[TEST FLOW:Normal]\r\n; INSERT TX HERE\r\n",
        "; alternate stays inactive\r\n; historical checksum: original-unverified\r\n; Password=synthetic-secret\r\n"
    ).into();
    arguments["flow_anchor"] = "; INSERT TX HERE\r\n".into();
    arguments["comparison"]["bundle"]["files"][2]["text"] = concat!(
        "; SYNTHETIC FIXTURE ONLY\n[STATION]\n",
        "Equipment=synthetic\nRoute=synthetic-route\nTimeout=1\nSupport=synthetic.dat\n",
        "Password=synthetic-secret\n"
    )
    .into();
    arguments["station_settings"] = serde_json::json!([
        {"role":"equipment","file":"FACTORY_SETTING.ini","section":"STATION","key":"Equipment"},
        {"role":"routing","file":"FACTORY_SETTING.ini","section":"STATION","key":"Route"},
        {"role":"timing","file":"FACTORY_SETTING.ini","section":"STATION","key":"Timeout"},
        {"role":"support_file","file":"FACTORY_SETTING.ini","section":"STATION","key":"Support"},
        {"role":"credential","file":"FACTORY_SETTING.ini","section":"STATION","key":"Password"}
    ]);
    arguments["template_pack"] =
        serde_json::from_str(include_str!("fixtures/reviewed-tx-template.json"))
            .map_err(|error| script_audit_mcp::Error::Knowledge(error.to_string()))?;
    bind_composition_review(arguments).await
}

#[cfg(feature = "mcp")]
async fn bind_composition_review(mut arguments: serde_json::Value) -> Result<serde_json::Value> {
    let preview = compose_report(arguments.clone()).await?;
    let approval = |identity: &serde_json::Value| {
        serde_json::json!({
            "subject_identity":identity,
            "approver":"synthetic-reviewer",
            "evidence":"SYNTHETIC ONLY - not station approval",
            "kind":"synthetic_fixture"
        })
    };
    arguments["review"] = serde_json::json!({
        "plan":approval(&preview["input_identities"]["plan"]),
        "base":approval(&preview["input_identities"]["base"]),
        "settings":approval(&preview["input_identities"]["settings"])
    });
    arguments["template_pack"]["approval"] =
        approval(&preview["input_identities"]["template_pack"]);
    if let Some(items) = arguments
        .get_mut("procedure_templates")
        .and_then(serde_json::Value::as_array_mut)
    {
        for item in items {
            let id = item["requirement_id"].as_str().unwrap_or("").to_string();
            item["template_pack"]["approval"] =
                approval(&preview["input_identities"]["procedures"][&id]);
        }
    }
    Ok(arguments)
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn compose_requires_reviews_bound_to_the_requested_station() -> Result<()> {
    let mut arguments = reviewed_composition_arguments().await?;
    let original = compose_report(arguments.clone()).await?;
    arguments["comparison"]["plan"]["station"] = "Fixture Station B".into();
    let stale = compose_report(arguments.clone()).await?;
    assert_eq!(stale["ready_for_review"], false);
    for subject in ["plan", "base", "settings", "template_pack"] {
        assert_ne!(
            stale["input_identities"][subject], original["input_identities"][subject],
            "{subject}"
        );
    }

    let mut reviewed = bind_composition_review(arguments).await?;
    for subject in ["plan", "base", "settings"] {
        reviewed["review"][subject]["kind"] = "operator_review".into();
    }
    reviewed["template_pack"]["approval"]["kind"] = "operator_review".into();
    let report = compose_report(reviewed).await?;
    assert_eq!(report["ready_for_review"], true, "{report}");
    assert_eq!(report["export"], "not_performed");
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn compose_draft_approval_is_separate_from_input_review_and_readiness() -> Result<()> {
    let arguments = reviewed_composition_arguments().await?;
    let report = compose_report(arguments.clone()).await?;
    assert_eq!(report["draft_approval"]["status"], "not_supplied");
    assert_eq!(
        report["draft_approval"]["authority"],
        "client_verification_required"
    );
    assert_eq!(report["export"], "not_performed");
    assert_eq!(report["ready_for_review"], false);
    assert_eq!(report["artifact_authority"], "synthetic_only");
    assert_eq!(report["runtime_verification"], "unchecked");
    assert_eq!(report["hardware_verification"], "unchecked");
    assert_eq!(report["packaging"], "unchecked");
    assert_eq!(report["checksum"], "not_refreshed");
    assert_eq!(compose_report(arguments).await?, report);
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn compose_draft_approval_records_only_current_complete_operator_claims() -> Result<()> {
    use serde_json::json;
    let mut arguments = reviewed_composition_arguments().await?;
    for pointer in [
        "/review/plan/kind",
        "/review/base/kind",
        "/review/settings/kind",
        "/template_pack/approval/kind",
    ] {
        *arguments.pointer_mut(pointer).ok_or_else(|| {
            script_audit_mcp::Error::Knowledge("missing fixture approval".into())
        })? = "operator_review".into();
    }
    let preview = compose_report(arguments.clone()).await?;
    assert_eq!(preview["status"], "valid", "{preview}");
    assert_eq!(preview["ready_for_review"], true);
    assert_eq!(preview["draft_approval"]["status"], "not_supplied");
    let approval = json!({"subject_identity":preview["draft_identity"],
        "approver":"fixture-reviewer", "evidence":"Fixture claim only; no physical export authorized",
        "kind":"operator_review"});
    for (field, value, expected) in [
        ("evidence", json!(""), "incomplete_evidence"),
        ("approver", json!(" \t"), "incomplete_evidence"),
        ("subject_identity", json!("sha256:old-draft"), "stale"),
        ("kind", json!("synthetic_fixture"), "blocked"),
        ("evidence", approval["evidence"].clone(), "recorded_claim"),
    ] {
        let mut submitted = arguments.clone();
        submitted["draft_approval"] = approval.clone();
        submitted["draft_approval"][field] = value;
        let report = compose_report(submitted).await?;
        assert_eq!(report["draft_approval"]["status"], expected);
        assert_eq!(report["draft_identity"], preview["draft_identity"]);
        assert_eq!(report["ready_for_review"], true);
        assert_eq!(report["draft_files"], preview["draft_files"]);
        assert_eq!(report["export"], "not_performed");
        assert_eq!(
            report["draft_approval"]["authority"],
            "client_verification_required"
        );
    }
    arguments["draft_approval"] = approval;
    arguments["review"]["base"]["kind"] = "synthetic_fixture".into();
    let blocked_preview = compose_report(arguments.clone()).await?;
    arguments["draft_approval"]["subject_identity"] = blocked_preview["draft_identity"].clone();
    let blocked = compose_report(arguments).await?;
    assert_eq!(blocked["ready_for_review"], false);
    assert_eq!(blocked["draft_approval"]["status"], "blocked");
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn compose_draft_approval_is_stale_after_each_bound_input_or_content_change() -> Result<()> {
    use serde_json::json;
    let mut arguments = reviewed_composition_arguments().await?;
    arguments["comparison"]["plan"]["exceptions"] = json!([]);
    arguments["procedure_templates"] = json!([procedure_pack(
        "TX-OFDM6",
        "DLLWIFI_TEST",
        "TX_MULTI_VERIFICATION"
    )]);
    let mut arguments = bind_composition_review(arguments).await?;
    let baseline = compose_report(arguments.clone()).await?;
    arguments["draft_approval"] = json!({"subject_identity":baseline["draft_identity"],
        "approver":"fixture-reviewer", "evidence":"Fixture only", "kind":"operator_review"});
    let claimed = compose_report(arguments.clone()).await?;
    assert_eq!(claimed["draft_approval"]["status"], "blocked");
    let mut metadata = arguments.clone();
    metadata["report_metadata"] = json!({"request_id":"new", "timestamp":"incidental"});
    assert_eq!(compose_report(metadata).await?, claimed);
    let mut reordered = tx_plan_snapshot();
    reordered.functions.reverse();
    reordered.parameter_definitions.reverse();
    reordered.parameter_links.reverse();
    reordered.criteria_definitions.reverse();
    reordered.criteria_links.reverse();
    assert_eq!(
        compose_report_with_snapshot(arguments.clone(), reordered).await?,
        claimed
    );
    for (path, replacement) in [
        ("/comparison/plan/sources/0/revision", json!("3.9")),
        (
            "/comparison/plan/requirements/0/test/power_target/value",
            json!(18),
        ),
        (
            "/comparison/plan/exceptions",
            json!([{
                "id":"fixture-exception", "conflict_id":"fixture-conflict", "requirement_id":"TX-OFDM6",
                "station":"HH5K Wireless Test_2", "source_revisions":{"plan":"3.8"},
                "decision":arguments["comparison"]["plan"]["requirements"][0]["test"],
                "rationale":"Synthetic decision only", "approver":"fixture-reviewer", "approval_evidence":"fixture only"
            }]),
        ),
        (
            "/comparison/bundle/files/3/text",
            json!("; SYNTHETIC FIXTURE ONLY\n; changed draft bytes\n"),
        ),
        (
            "/comparison/bundle/files/2/text",
            json!(
                "; SYNTHETIC FIXTURE ONLY\n[STATION]\nEquipment=new\nRoute=synthetic-route\nTimeout=1\nSupport=synthetic.dat\nPassword=synthetic-secret\n"
            ),
        ),
        ("/station_settings/0/key", json!("Route")),
        ("/template_pack/version", json!("2")),
        ("/procedure_templates/0/template_pack/version", json!("2")),
        (
            "/comparison/bundle/selected_flow",
            json!("[TEST FLOW:Sampling]"),
        ),
        ("/comparison/flow_variant", json!("sampling")),
        ("/flow_anchor", json!("; NEW ANCHOR\r\n")),
    ] {
        let mut changed = arguments.clone();
        *changed.pointer_mut(path).ok_or_else(|| {
            script_audit_mcp::Error::Knowledge(format!("missing fixture path {path}"))
        })? = replacement;
        let report = compose_report(bind_composition_review(changed).await?).await?;
        assert_ne!(
            report["draft_identity"], baseline["draft_identity"],
            "{path}"
        );
        assert_eq!(report["draft_approval"]["status"], "stale", "{path}");
        assert_eq!(report["export"], "not_performed");
    }
    let mut changed_catalog = tx_plan_snapshot();
    changed_catalog.parameter_definitions[0].default_value =
        Some("unapplied fixture default".into());
    let report = compose_report_with_snapshot(arguments, changed_catalog).await?;
    assert_ne!(
        report["input_identities"]["catalog"],
        baseline["input_identities"]["catalog"]
    );
    assert_eq!(report["draft_files"], baseline["draft_files"]);
    assert_eq!(report["draft_approval"]["status"], "stale");
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn compose_draft_approval_cannot_clear_conflicts_sampling_or_invalidity() -> Result<()> {
    use serde_json::json;
    let mut conflicts = reviewed_composition_arguments().await?;
    conflicts["comparison"]["plan"] = tx_conflict_arguments()["plan"].clone();
    let sampling = sampling_matrix_arguments("sampling").await?;
    let mut invalid = reviewed_composition_arguments().await?;
    invalid["comparison"]["bundle"]["files"][1]["text"] =
        "; SYNTHETIC FIXTURE ONLY\n[BROKEN]\nROW=\"unterminated\n".into();
    for (arguments, blocker, expected_status) in [
        (conflicts, "conflict", "invalid"),
        (sampling, "sampling", "incomplete"),
        (invalid, "", "invalid"),
    ] {
        let mut arguments = bind_composition_review(arguments).await?;
        let baseline =
            compose_report_with_snapshot(arguments.clone(), wifi_composition_snapshot()).await?;
        arguments["draft_approval"] = json!({"subject_identity":baseline["draft_identity"],
            "approver":"fixture-reviewer", "evidence":"Not operational approval", "kind":"operator_review"});
        let report = compose_report_with_snapshot(arguments, wifi_composition_snapshot()).await?;
        assert_eq!(report["status"], expected_status, "{blocker}: {report}");
        assert_eq!(report["draft_approval"]["status"], "blocked");
        assert_eq!(report["ready_for_review"], false);
        assert_eq!(report["blockers"], baseline["blockers"]);
        assert!(
            report["blockers"]
                .to_string()
                .to_lowercase()
                .contains(blocker)
        );
        assert_eq!(report["comparison"], baseline["comparison"]);
        assert_eq!(report["draft_files"], baseline["draft_files"]);
        assert_eq!(report["export"], "not_performed");
    }
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn compose_draft_approval_preserves_claim_text_identity_and_states() -> Result<()> {
    use serde_json::json;
    let mut arguments = reviewed_composition_arguments().await?;
    let preview = compose_report(arguments.clone()).await?;
    arguments["draft_approval"] = json!({"subject_identity":preview["draft_identity"],
        "approver":"synthetic-secret", "evidence":"client_verification_required blocked synthetic-secret",
        "kind":"operator_review"});
    let report = compose_report(arguments).await?;
    assert_eq!(report["draft_approval"]["status"], "blocked");
    assert_eq!(
        report["draft_approval"]["authority"],
        "client_verification_required"
    );
    assert_eq!(
        report["draft_approval"]["claim"]["subject_identity"],
        preview["draft_identity"]
    );
    assert_eq!(
        report["draft_approval"]["claim"]["approver"],
        "synthetic-secret"
    );
    assert_eq!(
        report["draft_approval"]["claim"]["evidence"],
        "client_verification_required blocked synthetic-secret"
    );
    assert!(report["diffs"].to_string().contains("synthetic-secret"));
    assert_eq!(report["draft_files"], preview["draft_files"]);
    assert!(
        report["draft_files"]
            .to_string()
            .contains("synthetic-secret")
    );
    Ok(())
}

#[cfg(feature = "mcp")]
fn procedure_pack(id: &str, device: &str, function: &str) -> serde_json::Value {
    let text = format!(
        "[{{{{section}}}}]\nMEASURE=\"{device}|{function}|{{{{parameters}}}}|{{{{criteria}}}}|*V:STATION-Timeout#|NEXT|FAIL\"\n"
    );
    serde_json::json!({"requirement_id":id,"template_pack":{
        "id":format!("synthetic-{id}"),"version":"1",
        "source":{"name":format!("{id}-source.ini"),"text":text},
        "corrected":{"name":format!("{id}-reviewed.ini"),"text":text},
        "corrections":[],"approval":null
    }})
}

#[cfg(feature = "mcp")]
async fn wifi_lifecycle_arguments() -> Result<serde_json::Value> {
    use serde_json::json;
    let mut arguments = reviewed_composition_arguments().await?;
    let mut requirements = calibration_plan_arguments()["plan"]["requirements"]
        .as_array()
        .ok_or_else(|| {
            script_audit_mcp::Error::Knowledge("missing calibration requirements".into())
        })?
        .clone();
    requirements[1]["test"]["bandwidth"] = json!({"value":160,"unit":"MHz"});
    let mut tx = arguments["comparison"]["plan"]["requirements"][0].clone();
    tx["depends_on"] = json!(["CAL"]);
    requirements.push(tx);
    for (id, purpose, function, parameters, dependencies) in [
        (
            "SAVE",
            "save",
            "SENDSTR",
            "fixture@save",
            json!(["RX-MCS7", "TX-OFDM6"]),
        ),
        (
            "CLEANUP",
            "cleanup",
            "CLOSE",
            "fixture@close",
            json!(["SAVE"]),
        ),
    ] {
        requirements.push(json!({"id":id,"applicability":"mandatory","depends_on":dependencies,
            "provenance":[{"source_id":"plan","revision":"3.8","excerpt":"Synthetic lifecycle requirement"}],
            "test":{"purpose":purpose,"procedure":{"device":"SSH","function":function,"parameters":parameters,"criteria":"NULL"}}}));
    }
    arguments["comparison"]["plan"]["requirements"] = requirements.into();
    arguments["procedure_templates"] = json!([
        procedure_pack("RX-MCS7", "DLLWIFI_TEST", "RX_VERIFY_PER"),
        procedure_pack("CAL", "DLLWIFI_TEST", "BRCM_RSSI_CALIBRATION"),
        procedure_pack("SETUP", "SSH", "OPEN"),
        procedure_pack("SAVE", "SSH", "SENDSTR"),
        procedure_pack("CLEANUP", "SSH", "CLOSE")
    ]);
    bind_composition_review(arguments).await
}

#[cfg(feature = "mcp")]
async fn bluetooth_composition_arguments() -> Result<serde_json::Value> {
    use serde_json::json;
    let mut arguments = wifi_lifecycle_arguments().await?;
    let bluetooth = bluetooth_rx_arguments();
    for requirement in bluetooth["plan"]["requirements"]
        .as_array()
        .ok_or_else(|| {
            script_audit_mcp::Error::Knowledge("missing Bluetooth requirements".into())
        })?
    {
        let id = requirement["id"].as_str().unwrap_or("");
        let function = match requirement["test"]["purpose"].as_str().unwrap_or("") {
            "setup" => "DUT_INSERT",
            "tx" => "TX_MULTI_VERIFY",
            "rx" => "RX_VERIFY_PER",
            _ => unreachable!(),
        };
        arguments["comparison"]["plan"]["requirements"]
            .as_array_mut()
            .ok_or_else(|| {
                script_audit_mcp::Error::Knowledge("missing combined requirements".into())
            })?
            .push(requirement.clone());
        arguments["procedure_templates"]
            .as_array_mut()
            .ok_or_else(|| {
                script_audit_mcp::Error::Knowledge("missing procedure templates".into())
            })?
            .push(procedure_pack(id, "DLLIOT", function));
    }
    arguments["comparison"]["plan"]["requirements"][4]["depends_on"] = json!([
        "RX-MCS7",
        "TX-OFDM6",
        "BT-TX-2404",
        "BT-TX-2480",
        "BT-RX-2404",
        "BT-RX-2480"
    ]);
    bind_composition_review(arguments).await
}

#[cfg(feature = "mcp")]
async fn sampling_matrix_arguments(variant: &str) -> Result<serde_json::Value> {
    use serde_json::json;
    let mut arguments = bluetooth_composition_arguments().await?;
    arguments["comparison"]["flow_variant"] = json!(variant);
    let selected = if variant == "sampling" {
        "[TEST FLOW:Sampling]"
    } else {
        "[TEST FLOW:Normal]"
    };
    arguments["comparison"]["bundle"]["selected_flow"] = json!(selected);
    arguments["comparison"]["bundle"]["files"][0]["text"] =
        arguments["comparison"]["bundle"]["files"][0]["text"]
            .as_str()
            .unwrap_or("")
            .replace("[TEST FLOW:Normal]", selected)
            .into();
    arguments["comparison"]["plan"]["requirements"][0]["test"]["standard"] = json!("11AX");
    arguments["comparison"]["plan"]["requirements"][0]["test"]["bandwidth"] =
        json!({"value":160,"unit":"MHz"});
    arguments["comparison"]["plan"]["requirements"][0]["test"]["frequency"] =
        json!({"value":6345,"unit":"MHz"});
    let tx = arguments["comparison"]["plan"]["requirements"][3].clone();
    let rx = arguments["comparison"]["plan"]["requirements"][0].clone();
    for (purpose, standard, bandwidth, rate, channel, frequency, applicability) in [
        ("tx", "11AX", 160, "MCS11", 47, 6185, "mandatory"),
        ("tx", "11AX", 160, "MCS11", 175, 6825, "mandatory"),
        ("tx", "11BE", 320, "MCS0", 191, 6905, "mandatory"),
        ("tx", "11BE", 320, "MCS13", 63, 6265, "mandatory"),
        ("tx", "11AX", 160, "MCS11", 15, 6025, "sampling"),
        ("tx", "11AX", 160, "MCS11", 79, 6345, "sampling"),
        ("tx", "11AX", 160, "MCS11", 111, 6505, "sampling"),
        ("tx", "11AX", 160, "MCS11", 143, 6665, "sampling"),
        ("tx", "11AX", 160, "MCS11", 207, 6985, "sampling"),
        ("tx", "11BE", 320, "MCS0", 31, 6105, "sampling"),
        ("tx", "11BE", 320, "MCS13", 159, 6745, "sampling"),
        ("rx", "11AX", 160, "MCS7", 143, 6665, "mandatory"),
        ("rx", "11BE", 320, "MCS7", 63, 6265, "mandatory"),
        ("rx", "11AX", 160, "MCS7", 15, 6025, "sampling"),
        ("rx", "11AX", 160, "MCS7", 47, 6185, "sampling"),
        ("rx", "11AX", 160, "MCS7", 111, 6505, "sampling"),
        ("rx", "11AX", 160, "MCS7", 175, 6825, "sampling"),
        ("rx", "11AX", 160, "MCS7", 207, 6985, "sampling"),
        ("rx", "11BE", 320, "MCS7", 127, 6585, "sampling"),
        ("rx", "11BE", 320, "MCS7", 159, 6745, "sampling"),
    ] {
        let id = format!("{purpose}-{standard}-{rate}-CH{channel}");
        let mut requirement = if purpose == "tx" {
            tx.clone()
        } else {
            rx.clone()
        };
        requirement["id"] = json!(id);
        requirement["applicability"] = json!(applicability);
        requirement["test"]["standard"] = json!(standard);
        requirement["test"]["bandwidth"] = json!({"value":bandwidth,"unit":"MHz"});
        requirement["test"]["frequency"] = json!({"value":frequency,"unit":"MHz"});
        requirement["test"]["rate"] = json!(rate);
        requirement["provenance"] = json!([{"source_id":"plan","revision":"3.8",
            "location":"section 6.5, pages 28-34, synthetic transcription fixture",
            "excerpt":format!("{applicability} {standard} {bandwidth} MHz {purpose} {rate} CH{channel}; explicit {frequency} MHz fixture; not production approval")}]);
        arguments["comparison"]["plan"]["requirements"]
            .as_array_mut()
            .ok_or_else(|| script_audit_mcp::Error::Knowledge("missing requirements".into()))?
            .insert(4, requirement);
        if purpose == "rx" {
            arguments["procedure_templates"]
                .as_array_mut()
                .ok_or_else(|| script_audit_mcp::Error::Knowledge("missing templates".into()))?
                .push(procedure_pack(&id, "DLLWIFI_TEST", "RX_VERIFY_PER"));
        }
    }
    bind_composition_review(arguments).await
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn client_workflow_reviews_sources_resolves_scoped_conflicts_and_rejects_stale_handoff()
-> Result<()> {
    use serde_json::json;
    for source_mode in ["document", "prompt", "combined"] {
        for (variant, sampling_count) in [("normal", 0), ("sampling", 14)] {
            let mut arguments = sampling_matrix_arguments(variant).await?;
            let source_kind = if source_mode == "prompt" {
                "prompt"
            } else {
                "test_plan"
            };
            arguments["comparison"]["plan"]["sources"] = json!([
                {"id":"plan","revision":"3.8","kind":source_kind,"approved":true}
            ]);
            if source_mode == "combined" {
                arguments["comparison"]["plan"]["sources"] = json!([
                    {"id":"plan","revision":"3.8","kind":"test_plan","approved":true},
                    {"id":"prompt","revision":"fixture-1","kind":"prompt","approved":true}
                ]);
                arguments["comparison"]["plan"]["requirements"][3]["provenance"]
                    .as_array_mut()
                    .ok_or_else(|| script_audit_mcp::Error::Knowledge("missing provenance".into()))?
                    .push(json!({"source_id":"prompt","revision":"fixture-1",
                        "excerpt":"Synthetic prompt confirms supplied OFDM6 limits; not station approval."}));
            }
            let bluetooth = bluetooth_conflict_arguments();
            arguments["comparison"]["plan"]["conflicts"] = json!([
                bluetooth["plan"]["conflicts"][0],
                bluetooth["plan"]["conflicts"][1]
            ]);
            arguments["comparison"]["plan"]["sampling_policy"] = json!({
                "rate":{"value":5,"unit":"%"},"schedule":"SYNTHETIC ONLY: operator selection each shift",
                "provenance":[{"source_id":"plan","revision":"3.8",
                    "excerpt":"Fixture-only policy; no audited scheduler application or production approval."}]
            });
            arguments = bind_composition_review(arguments).await?;
            let before = wifi_comparison_report(arguments["comparison"].clone()).await?;
            assert_eq!(before["ready_for_review"], false);
            assert_eq!(before["conflicts"][0]["resolved_by"], json!(null));
            assert_eq!(before["conflicts"][1]["resolved_by"], json!(null));
            let unresolved =
                compose_report_with_snapshot(arguments.clone(), wifi_composition_snapshot())
                    .await?;
            assert_eq!(unresolved["status"], "invalid", "{source_mode}/{variant}");
            assert_eq!(
                unresolved["comparison"]["conflicts"][0]["resolved_by"],
                json!(null)
            );
            assert_eq!(
                unresolved["comparison"]["conflicts"][1]["resolved_by"],
                json!(null)
            );
            assert_eq!(unresolved["draft_files"].as_array().map(Vec::len), Some(6));
            assert_eq!(unresolved["ready_for_review"], false);

            arguments["comparison"]["plan"]["exceptions"] =
                json!([bluetooth_exception(&bluetooth, 0, 0)]);
            arguments = bind_composition_review(arguments).await?;
            let scoped =
                compose_report_with_snapshot(arguments.clone(), wifi_composition_snapshot())
                    .await?;
            assert_eq!(
                scoped["comparison"]["conflicts"][0]["resolved_by"],
                "synthetic-BT-approval-0"
            );
            assert_eq!(
                scoped["comparison"]["conflicts"][1]["resolved_by"],
                json!(null)
            );
            assert_eq!(scoped["ready_for_review"], false);

            arguments["comparison"]["plan"]["exceptions"] = json!([
                bluetooth_exception(&bluetooth, 0, 0),
                bluetooth_exception(&bluetooth, 1, 1)
            ]);
            arguments = bind_composition_review(arguments).await?;
            let report =
                compose_report_with_snapshot(arguments.clone(), wifi_composition_snapshot())
                    .await?;
            assert_eq!(report["status"], "incomplete", "{}", report["blockers"]);
            assert_eq!(report["artifact_authority"], "synthetic_only");
            assert_eq!(report["comparison"]["validation"]["status"], "valid");
            assert_eq!(
                report["comparison"]["interpretation_verification"],
                "unchecked_client_interpretation"
            );
            assert_eq!(
                report["comparison"]["mandatory"],
                json!({"total":17,"matched":17})
            );
            assert_eq!(
                report["comparison"]["sampling"],
                json!({"total":sampling_count,"matched":sampling_count})
            );
            for identity in [
                &report["input_identities"]["plan"],
                &report["draft_identity"],
            ] {
                assert!(
                    identity
                        .as_str()
                        .is_some_and(|value| value.starts_with("sha256:") && value.len() == 71)
                );
            }
            assert_ne!(report["draft_identity"], unresolved["draft_identity"]);
            assert_eq!(report["diffs"].as_array().map(Vec::len), Some(2));
            assert_eq!(report["ready_for_review"], false);
            if variant == "sampling" {
                assert_eq!(report["sampling_policy"]["status"], "sourced_requirements");
                assert_eq!(
                    report["sampling_policy"]["runtime_application"],
                    "unchecked_not_encoded"
                );
                assert!(report["blockers"].to_string().contains("application"));
            }
            let main = report["draft_files"][0]["text"].as_str().unwrap_or("");
            let limits = report["draft_files"][5]["text"].as_str().unwrap_or("");
            for expected in [
                "STANDARD=11AG&FREQ=6115&BW=20&DATA_RATE=OFDM6&TX_TARGET_POWER=*V:",
                "DLLIOT|TX_MULTI_VERIFY|ANT=1&FREQ=2404&",
                "DLLIOT|TX_MULTI_VERIFY|ANT=1&FREQ=2480&",
                "DLLIOT|RX_VERIFY_PER|ANT=1&FREQ=2404&",
                "DLLIOT|RX_VERIFY_PER|ANT=1&FREQ=2480&",
            ] {
                assert!(
                    main.contains(expected),
                    "{source_mode}/{variant}: {expected}"
                );
            }
            assert_eq!(
                main.contains("STANDARD=11AX&FREQ=6025&BW=160&DATA_RATE=MCS11&"),
                variant == "sampling"
            );
            for expected in [
                "TARGET=15.5dBm\nPOWER=-1~2dB\nEVM=<-35dB",
                "INPUT=-60dBm\nPER=<10%\nRSSI=-6~6dB",
                "TARGET=20\nPOWER=-3~1\nOFFSET=-150~150",
                "INPUT=-87\nPER=<30.8%",
            ] {
                assert!(limits.contains(expected), "{expected}");
            }
            let mut comparison = arguments["comparison"].clone();
            comparison["bundle"]["files"] = report["draft_files"].clone();
            let checked = wifi_comparison_report(comparison.clone()).await?;
            assert_eq!(checked["mandatory"], json!({"total":17,"matched":17}));
            assert_eq!(
                checked["sampling"],
                json!({"total":sampling_count,"matched":sampling_count})
            );
            for coverage in checked["coverage"].as_array().ok_or_else(|| {
                script_audit_mcp::Error::Knowledge("missing workflow coverage".into())
            })? {
                assert_eq!(coverage["status"], "matched");
                assert!(
                    coverage["provenance"]
                        .as_array()
                        .is_some_and(|items| !items.is_empty())
                );
                assert!(
                    coverage["evidence"]
                        .as_array()
                        .is_some_and(|items| !items.is_empty())
                );
            }
            comparison["bundle"]["files"][0]["text"] =
                main.replace("FREQ=2404", "FREQ=2405").into();
            let changed = wifi_comparison_report(comparison).await?;
            assert!(
                changed["mandatory"]["matched"]
                    .as_u64()
                    .is_some_and(|count| count < 17)
            );

            arguments["draft_approval"] = json!({"subject_identity":report["draft_identity"],
                "approver":"synthetic-reviewer","evidence":"SYNTHETIC ONLY - no export consent",
                "kind":"synthetic_fixture"});
            let claimed =
                compose_report_with_snapshot(arguments.clone(), wifi_composition_snapshot())
                    .await?;
            assert_eq!(claimed["draft_approval"]["status"], "blocked");
            assert_eq!(
                claimed["draft_approval"]["authority"],
                "client_verification_required"
            );
            assert_eq!(claimed["draft_files"], report["draft_files"]);
            assert_eq!(claimed["draft_identity"], report["draft_identity"]);
            arguments["comparison"]["plan"]["unresolved_questions"] = json!([
                "Synthetic source changed: human must inspect table/figure before handoff."
            ]);
            let stale =
                compose_report_with_snapshot(arguments, wifi_composition_snapshot()).await?;
            assert_eq!(stale["draft_approval"]["status"], "stale");
            assert_ne!(stale["draft_identity"], report["draft_identity"]);
            assert_eq!(stale["ready_for_review"], false);
            for result in [&unresolved, &scoped, &report, &claimed, &stale] {
                assert_eq!(result["export"], "not_performed");
                assert_eq!(result["checksum"], "not_refreshed");
                for field in ["runtime_verification", "hardware_verification", "packaging"] {
                    assert_eq!(result[field], "unchecked");
                }
            }
        }
    }
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn client_workflow_supporting_sources_cannot_replace_controlling_authority() -> Result<()> {
    use serde_json::json;
    let mut arguments = reviewed_composition_arguments().await?;
    arguments["comparison"]["plan"]["sources"] = json!([
        {"id":"plan","revision":"3.8","kind":"test_plan","approved":true},
        {"id":"prompt","revision":"fixture-1","kind":"prompt","approved":true}
    ]);
    let supporting = json!({"source_id":"prompt","revision":"fixture-1",
        "excerpt":"SYNTHETIC ONLY: confirm controlling plan limits."});
    arguments["comparison"]["plan"]["requirements"][0]["provenance"]
        .as_array_mut()
        .ok_or_else(|| script_audit_mcp::Error::Knowledge("missing provenance".into()))?
        .push(supporting.clone());
    arguments = bind_composition_review(arguments).await?;
    let baseline = compose_report(arguments.clone()).await?;
    assert_eq!(
        baseline["comparison"]["mandatory"],
        json!({"total":1,"matched":1})
    );
    for case in [
        "missing_controlling",
        "stale_support",
        "unapproved_support",
        "example_support",
        "blank_support",
        "unknown_support",
    ] {
        let mut changed = arguments.clone();
        match case {
            "missing_controlling" => {
                changed["comparison"]["plan"]["requirements"][0]["provenance"] = json!([supporting])
            }
            "stale_support" => {
                changed["comparison"]["plan"]["requirements"][0]["provenance"][1]["revision"] =
                    json!("fixture-0")
            }
            "unapproved_support" => {
                changed["comparison"]["plan"]["sources"][1]["approved"] = json!(false)
            }
            "example_support" => {
                changed["comparison"]["plan"]["sources"][1]["kind"] = json!("example")
            }
            "blank_support" => {
                changed["comparison"]["plan"]["requirements"][0]["provenance"][1]["excerpt"] =
                    json!("")
            }
            _ => {
                changed["comparison"]["plan"]["requirements"][0]["provenance"][1]["source_id"] =
                    json!("unsupplied")
            }
        }
        let mut comparison = changed["comparison"].clone();
        comparison["bundle"]["files"] = baseline["draft_files"].clone();
        let checked = wifi_comparison_report(comparison).await?;
        assert_eq!(
            checked["mandatory"],
            json!({"total":1,"matched":0}),
            "{case}"
        );
        assert!(
            checked["coverage"][0]["reasons"]
                .to_string()
                .contains("controlling-source provenance"),
            "{case}"
        );
        assert_eq!(checked["ready_for_review"], false);
        let changed = bind_composition_review(changed).await?;
        let report = compose_report(changed.clone()).await?;
        assert_eq!(
            report["draft_files"], changed["comparison"]["bundle"]["files"],
            "{case}"
        );
        assert_eq!(report["diffs"], json!([]), "{case}");
        assert_eq!(report["ready_for_review"], false);
    }
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn compose_sampling_matrix_independently_verifies_both_flows_and_revalidation() -> Result<()>
{
    use serde_json::json;
    for (variant, sampling_count) in [("normal", 0), ("sampling", 14)] {
        let arguments = sampling_matrix_arguments(variant).await?;
        let report =
            compose_report_with_snapshot(arguments.clone(), wifi_composition_snapshot()).await?;
        assert_eq!(
            report["comparison"]["mandatory"],
            json!({"total":17,"matched":17}),
            "{}",
            report["blockers"]
        );
        assert_eq!(
            report["comparison"]["sampling"],
            json!({"total":sampling_count,"matched":sampling_count}),
            "{}",
            report["blockers"]
        );
        assert_eq!(report["comparison"]["validation"]["status"], "valid");
        let main = report["draft_files"][0]["text"].as_str().unwrap_or("");
        for expected in [
            "STANDARD=11AG&FREQ=6115&BW=20&DATA_RATE=OFDM6&",
            "STANDARD=11AX&FREQ=6185&BW=160&DATA_RATE=MCS11&",
            "STANDARD=11AX&FREQ=6825&BW=160&DATA_RATE=MCS11&",
            "STANDARD=11BE&FREQ=6905&BW=320&DATA_RATE=MCS0&",
            "STANDARD=11BE&FREQ=6265&BW=320&DATA_RATE=MCS13&",
            "STANDARD=11AX&FREQ=6345&BW=160&DATA_RATE=MCS7&",
            "STANDARD=11AX&FREQ=6665&BW=160&DATA_RATE=MCS7&",
            "STANDARD=11BE&FREQ=6265&BW=320&DATA_RATE=MCS7&",
            "DLLIOT|TX_MULTI_VERIFY|ANT=1&FREQ=2404&",
            "DLLIOT|TX_MULTI_VERIFY|ANT=1&FREQ=2480&",
            "DLLIOT|RX_VERIFY_PER|ANT=1&FREQ=2404&",
            "DLLIOT|RX_VERIFY_PER|ANT=1&FREQ=2480&",
        ] {
            assert!(main.contains(expected), "{variant}: {expected}");
        }
        for expected in [
            "STANDARD=11AX&FREQ=6025&BW=160&DATA_RATE=MCS11&",
            "STANDARD=11AX&FREQ=6345&BW=160&DATA_RATE=MCS11&",
            "STANDARD=11AX&FREQ=6505&BW=160&DATA_RATE=MCS11&",
            "STANDARD=11AX&FREQ=6665&BW=160&DATA_RATE=MCS11&",
            "STANDARD=11AX&FREQ=6985&BW=160&DATA_RATE=MCS11&",
            "STANDARD=11BE&FREQ=6105&BW=320&DATA_RATE=MCS0&",
            "STANDARD=11BE&FREQ=6745&BW=320&DATA_RATE=MCS13&",
            "STANDARD=11AX&FREQ=6025&BW=160&DATA_RATE=MCS7&",
            "STANDARD=11AX&FREQ=6185&BW=160&DATA_RATE=MCS7&",
            "STANDARD=11AX&FREQ=6505&BW=160&DATA_RATE=MCS7&",
            "STANDARD=11AX&FREQ=6825&BW=160&DATA_RATE=MCS7&",
            "STANDARD=11AX&FREQ=6985&BW=160&DATA_RATE=MCS7&",
            "STANDARD=11BE&FREQ=6585&BW=320&DATA_RATE=MCS7&",
            "STANDARD=11BE&FREQ=6745&BW=320&DATA_RATE=MCS7&",
        ] {
            assert_eq!(
                main.contains(expected),
                variant == "sampling",
                "{variant}: {expected}"
            );
        }
        let definitions = report["draft_files"][5]["text"].as_str().unwrap_or("");
        assert_eq!(
            definitions
                .matches("INPUT=-60dBm\nPER=<10%\nRSSI=-6~6dB\n")
                .count(),
            if variant == "sampling" { 10 } else { 3 }
        );
        assert_eq!(
            main.matches("&FRAME_COUNT=500").count(),
            if variant == "sampling" { 24 } else { 10 }
        );
        let mut comparison = arguments["comparison"].clone();
        comparison["bundle"]["files"] = report["draft_files"].clone();
        let checked = wifi_comparison_report(comparison).await?;
        assert_eq!(checked["mandatory"], report["comparison"]["mandatory"]);
        assert_eq!(checked["sampling"], report["comparison"]["sampling"]);
        let repeated = compose_report_with_snapshot(arguments, wifi_composition_snapshot()).await?;
        assert_eq!(report, repeated);
    }
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn compose_sampling_missing_policy_blocks_readiness_without_inventing_values() -> Result<()> {
    let arguments = sampling_matrix_arguments("sampling").await?;
    let report = compose_report_with_snapshot(arguments, wifi_composition_snapshot()).await?;
    assert!(
        report["blockers"]
            .to_string()
            .contains("sampling rate and schedule"),
        "{}",
        report["blockers"]
    );
    assert_eq!(report["comparison"]["mandatory"]["matched"], 17);
    assert_eq!(report["comparison"]["sampling"]["matched"], 14);
    assert_eq!(report["sampling_policy"]["status"], "unresolved");
    assert_eq!(
        report["sampling_policy"]["requirements"],
        serde_json::Value::Null
    );
    assert_eq!(report["ready_for_review"], false);
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn plan_sampling_requires_policy_and_audited_application_despite_full_coverage() -> Result<()>
{
    use serde_json::json;
    let arguments = sampling_matrix_arguments("sampling").await?;
    let generated =
        compose_report_with_snapshot(arguments.clone(), wifi_composition_snapshot()).await?;
    for (policy, status, blocker) in [
        (
            json!({"rate":{"value":5,"unit":"%"},"schedule":"synthetic shift",
            "provenance":[{"source_id":"plan","revision":"3.8","excerpt":"synthetic policy"}]}),
            "sourced_requirements",
            "application",
        ),
        (json!(null), "unresolved", "sampling rate and schedule"),
        (
            json!({"rate":{"value":0,"unit":"%"},"schedule":"synthetic shift",
            "provenance":[{"source_id":"plan","revision":"3.8","excerpt":"synthetic policy"}]}),
            "unresolved",
            "sampling rate and schedule",
        ),
        (
            json!({"rate":{"value":5,"unit":"%"},"schedule":"synthetic shift",
            "provenance":[{"source_id":"plan","revision":"3.7","excerpt":"stale policy"}]}),
            "unresolved",
            "sampling rate and schedule",
        ),
    ] {
        let mut comparison = arguments["comparison"].clone();
        comparison["bundle"]["files"] = generated["draft_files"].clone();
        comparison["plan"]["sampling_policy"] = policy;
        let report = wifi_comparison_report(comparison).await?;
        assert_eq!(report["mandatory"], json!({"total":17,"matched":17}));
        assert_eq!(report["sampling"], json!({"total":14,"matched":14}));
        assert_eq!(report["ready_for_review"], false, "{report}");
        assert_eq!(report["sampling_policy"]["status"], status);
        assert!(report["blockers"].to_string().contains(blocker));
    }
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn compose_sampling_sourced_policy_is_review_bound_and_never_becomes_engine_settings()
-> Result<()> {
    use serde_json::json;
    let mut arguments = sampling_matrix_arguments("sampling").await?;
    let without_policy =
        compose_report_with_snapshot(arguments.clone(), wifi_composition_snapshot()).await?;
    let policy = json!({"rate":{"value":5.0,"unit":"%"},"schedule":"Synthetic operator selection each shift",
        "provenance":[{"source_id":"plan","revision":"3.8","location":"synthetic sampling policy appendix","excerpt":"Fixture-only 5 percent policy; not production approval"}]});
    arguments["comparison"]["plan"]["sampling_policy"] = policy.clone();
    let stale =
        compose_report_with_snapshot(arguments.clone(), wifi_composition_snapshot()).await?;
    assert!(
        stale["blockers"]
            .to_string()
            .contains("Current reviewed plan identity")
    );
    assert_ne!(stale["draft_identity"], without_policy["draft_identity"]);
    let arguments = bind_composition_review(arguments).await?;
    let report =
        compose_report_with_snapshot(arguments.clone(), wifi_composition_snapshot()).await?;
    assert_eq!(report["sampling_policy"]["status"], "sourced_requirements");
    assert_eq!(report["sampling_policy"]["requirements"], policy);
    assert_eq!(
        report["sampling_policy"]["runtime_application"],
        "unchecked_not_encoded"
    );
    assert!(report["blockers"].to_string().contains("application"));
    assert_eq!(report["draft_files"], without_policy["draft_files"]);
    assert!(
        !report["blockers"]
            .to_string()
            .contains("sampling rate and schedule")
    );
    assert_eq!(report["artifact_authority"], "synthetic_only");
    assert_eq!(report["ready_for_review"], false);
    let mut normal = arguments;
    normal["comparison"]["flow_variant"] = json!("normal");
    let normal = bind_composition_review(normal).await?;
    let report = compose_report_with_snapshot(normal, wifi_composition_snapshot()).await?;
    assert_eq!(report["sampling_policy"]["status"], "not_applicable");
    assert_eq!(
        report["comparison"]["sampling"],
        json!({"total":0,"matched":0})
    );
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn compose_sampling_revalidation_rejects_omissions_wrong_channels_and_false_witnesses()
-> Result<()> {
    use serde_json::json;
    let arguments = sampling_matrix_arguments("sampling").await?;
    let generated =
        compose_report_with_snapshot(arguments.clone(), wifi_composition_snapshot()).await?;
    let cases = generated["comparison"]["coverage"]
        .as_array()
        .ok_or_else(|| script_audit_mcp::Error::Knowledge("missing coverage".into()))?;
    let case = cases
        .iter()
        .find(|case| case["requirement_id"] == "tx-11AX-MCS11-CH47")
        .ok_or_else(|| script_audit_mcp::Error::Knowledge("missing mandatory case".into()))?;
    let section = case["evidence"][0]["section"]
        .as_str()
        .ok_or_else(|| script_audit_mcp::Error::Knowledge("missing evidence section".into()))?;
    let main = generated["draft_files"][0]["text"].as_str().unwrap_or("");
    let row = main
        .lines()
        .find(|line| line.contains("STANDARD=11AX&FREQ=6185&BW=160&DATA_RATE=MCS11&"))
        .ok_or_else(|| script_audit_mcp::Error::Knowledge("missing mandatory row".into()))?;
    let entry = format!("{section}=\"{section}\"\r\n");
    assert_eq!(main.matches(&entry).count(), 1);
    for (mutation, changed) in [
        ("removed", main.replace(row, "")),
        ("commented", main.replace(row, &format!(";{row}"))),
        ("unreachable", main.replace(&entry, &format!(";{entry}"))),
        (
            "wrong_channel_same_label",
            main.replace(row, &row.replace("FREQ=6185", "FREQ=6205")),
        ),
        (
            "extra_does_not_substitute",
            main.replace(
                row,
                &row.replace("FREQ=6185", "FREQ=6205")
                    .replace("DATA_RATE=MCS11", "DATA_RATE=MCS9"),
            ),
        ),
        (
            "sampling_replaces_mandatory",
            main.replace(row, &row.replace("FREQ=6185", "FREQ=6025")),
        ),
        (
            "unknown",
            main.replace(row, &row.replace("FREQ=6185", "FREQ=*E:CHANNEL#")),
        ),
    ] {
        let mut comparison = arguments["comparison"].clone();
        comparison["bundle"]["files"] = generated["draft_files"].clone();
        comparison["bundle"]["files"][0]["text"] = json!(changed);
        let report = wifi_comparison_report(comparison).await?;
        let case = report["coverage"]
            .as_array()
            .and_then(|cases| {
                cases
                    .iter()
                    .find(|case| case["requirement_id"] == "tx-11AX-MCS11-CH47")
            })
            .ok_or_else(|| script_audit_mcp::Error::Knowledge("missing mutated case".into()))?;
        assert_ne!(case["status"], "matched", "{mutation}: {report}");
        assert!(
            report["mandatory"]["matched"]
                .as_u64()
                .is_some_and(|count| count < 17),
            "{mutation}"
        );
        assert_eq!(
            report["sampling"],
            json!({"total":14,"matched":14}),
            "{mutation}"
        );
        assert_eq!(report["ready_for_review"], false, "{mutation}");
        if mutation == "extra_does_not_substitute" {
            assert!(
                report["additional"]
                    .as_array()
                    .is_some_and(|rows| !rows.is_empty())
            );
        }
    }
    let mut comparison = arguments["comparison"].clone();
    comparison["bundle"]["files"] = generated["draft_files"].clone();
    comparison["bundle"]["selected_flow"] = json!("[TEST FLOW:Normal]");
    let report = wifi_comparison_report(comparison).await?;
    assert_eq!(report["mandatory"]["matched"], 0);
    assert_eq!(report["sampling"]["matched"], 0);
    assert_eq!(report["ready_for_review"], false);
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn compose_sampling_rejects_unsourced_invalid_or_incomplete_policy() -> Result<()> {
    use serde_json::json;
    let arguments = sampling_matrix_arguments("sampling").await?;
    for (field, value) in [
        ("rate", json!(null)),
        ("rate", json!({"value":0,"unit":"%"})),
        ("rate", json!({"value":101,"unit":"%"})),
        ("rate", json!({"value":5,"unit":"units"})),
        ("schedule", json!(null)),
        ("schedule", json!(" ")),
        ("provenance", json!([])),
        (
            "provenance",
            json!([{"source_id":"plan","revision":"stale","excerpt":"not current"}]),
        ),
        (
            "provenance",
            json!([{"source_id":"example","revision":"3.8","excerpt":"not controlling"}]),
        ),
        ("provenance", json!([{"source_id":"plan","revision":"3.8"}])),
    ] {
        let mut invalid = arguments.clone();
        invalid["comparison"]["plan"]["sampling_policy"] = json!({
            "rate":{"value":5,"unit":"%"},"schedule":"synthetic shift selection",
            "provenance":[{"source_id":"plan","revision":"3.8","excerpt":"Synthetic approved fixture policy"}]
        });
        invalid["comparison"]["plan"]["sampling_policy"][field] = value;
        let invalid = bind_composition_review(invalid).await?;
        let report = compose_report_with_snapshot(invalid, wifi_composition_snapshot()).await?;
        assert_eq!(
            report["sampling_policy"]["status"], "unresolved",
            "{field}: {report}"
        );
        assert!(
            report["blockers"]
                .to_string()
                .contains("sampling rate and schedule")
        );
        assert_eq!(report["ready_for_review"], false);
        assert_eq!(report["comparison"]["sampling"]["matched"], 14);
    }
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn compose_sampling_preserves_unresolved_source_conflicts_and_stale_exceptions() -> Result<()>
{
    use serde_json::json;
    let mut arguments = sampling_matrix_arguments("sampling").await?;
    let bluetooth = bluetooth_conflict_arguments();
    let wifi = tx_conflict_arguments();
    arguments["comparison"]["plan"]["sources"] = wifi["plan"]["sources"].clone();
    let mut conflicts = bluetooth["plan"]["conflicts"]
        .as_array()
        .ok_or_else(|| script_audit_mcp::Error::Knowledge("missing BT conflicts".into()))?
        .clone();
    conflicts.push(wifi["plan"]["conflicts"][0].clone());
    arguments["comparison"]["plan"]["conflicts"] = json!(conflicts);
    let mut stale = bluetooth_exception(&bluetooth, 0, 0);
    stale["source_revisions"]["plan"] = json!("3.7");
    arguments["comparison"]["plan"]["exceptions"] = json!([stale]);
    let report = compose_report_with_snapshot(
        bind_composition_review(arguments).await?,
        wifi_composition_snapshot(),
    )
    .await?;
    assert_eq!(
        report["comparison"]["conflicts"].as_array().map(Vec::len),
        Some(4)
    );
    for index in 0..4 {
        assert_eq!(
            report["comparison"]["conflicts"][index]["resolved_by"],
            serde_json::Value::Null
        );
        for field in ["id", "requirement_id", "kind"] {
            assert_eq!(
                report["comparison"]["conflicts"][index]["conflict"][field],
                conflicts[index][field]
            );
        }
        for statement in 0..2 {
            assert_eq!(
                report["comparison"]["conflicts"][index]["conflict"]["statements"][statement]["provenance"],
                conflicts[index]["statements"][statement]["provenance"]
            );
        }
    }
    assert_eq!(
        report["comparison"]["conflicts"][0]["conflict"]["statements"][0]["test"]["channel"],
        0
    );
    assert_eq!(
        report["comparison"]["conflicts"][1]["conflict"]["statements"][0]["test"]["channel"],
        78
    );
    assert_eq!(
        report["comparison"]["conflicts"][3]["conflict"]["statements"][1]["test"]["power_target"]["value"],
        18.0
    );
    assert_eq!(report["comparison"]["sampling"]["matched"], 14);
    assert!(
        report["comparison"]["mandatory"]["matched"]
            .as_u64()
            .is_some_and(|count| count < 17)
    );
    assert_eq!(report["ready_for_review"], false);
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn compose_sampling_preserves_base_bytes_diffs_links_and_operational_gates() -> Result<()> {
    let arguments = sampling_matrix_arguments("sampling").await?;
    let report =
        compose_report_with_snapshot(arguments.clone(), wifi_composition_snapshot()).await?;
    for index in 1..5 {
        assert_eq!(
            report["draft_files"][index],
            arguments["comparison"]["bundle"]["files"][index]
        );
    }
    for index in [0, 5] {
        let mut remaining = report["draft_files"][index]["text"].as_str().unwrap_or("");
        for original in arguments["comparison"]["bundle"]["files"][index]["text"]
            .as_str()
            .unwrap_or("")
            .split_inclusive('\n')
        {
            let position = remaining.find(original).ok_or_else(|| {
                script_audit_mcp::Error::Knowledge("original bytes missing or reordered".into())
            })?;
            remaining = &remaining[position + original.len()..];
        }
    }
    let diffs = report["diffs"]
        .as_array()
        .ok_or_else(|| script_audit_mcp::Error::Knowledge("missing diffs".into()))?;
    assert_eq!(diffs.len(), 2);
    assert!(
        report["draft_files"]
            .to_string()
            .contains("synthetic-secret")
    );
    assert!(report["diffs"].to_string().contains("synthetic-secret"));
    assert!(
        diffs
            .iter()
            .all(|diff| diff["format"] == "whole_file_unified")
    );
    let links = report["limit_links"]
        .as_array()
        .ok_or_else(|| script_audit_mcp::Error::Knowledge("missing limit links".into()))?;
    assert_eq!(links.len(), 76);
    for link in links {
        assert!(
            report["draft_files"][0]["text"]
                .as_str()
                .unwrap_or("")
                .contains(link["reference"].as_str().unwrap_or("MISSING"))
        );
    }
    for field in ["runtime_verification", "hardware_verification", "packaging"] {
        assert_eq!(report[field], "unchecked");
    }
    assert_eq!(report["export"], "not_performed");
    assert_eq!(report["checksum"], "not_refreshed");
    assert_eq!(
        report["historical_footers"][0]["verification"],
        "unverified_for_changed_content"
    );
    assert_eq!(report["ready_for_review"], false);
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn compose_sampling_preserves_policy_states_and_supplied_policy_text() -> Result<()> {
    use serde_json::json;
    let mut arguments = reviewed_composition_arguments().await?;
    arguments["comparison"]["flow_variant"] = json!("sampling");
    arguments["comparison"]["plan"]["sampling_policy"] = json!({
        "rate":{"value":5,"unit":"%"},"schedule":"Synthetic unchecked schedule",
        "provenance":[{"source_id":"plan","revision":"3.8","excerpt":"Synthetic unchecked policy"}]
    });
    let arguments = bind_composition_review(arguments).await?;
    let report = compose_report(arguments.clone()).await?;
    for policy in [
        &report["sampling_policy"],
        &report["comparison"]["sampling_policy"],
    ] {
        assert_eq!(policy["runtime_application"], "unchecked_not_encoded");
        assert_eq!(policy["status"], "sourced_requirements");
        assert_eq!(
            policy["requirements"]["schedule"],
            "Synthetic unchecked schedule"
        );
        assert_eq!(
            policy["requirements"]["provenance"][0]["excerpt"],
            "Synthetic unchecked policy"
        );
    }
    let mut comparison = arguments["comparison"].clone();
    comparison["bundle"]["files"] = report["draft_files"].clone();
    let checked = plan_report(comparison).await?;
    assert_eq!(
        checked["sampling_policy"]["runtime_application"],
        "unchecked_not_encoded"
    );
    assert_eq!(checked["ready_for_review"], false);
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn compose_sampling_retains_mandatory_wifi_and_bluetooth_coverage() -> Result<()> {
    use serde_json::json;
    let mut arguments = bluetooth_composition_arguments().await?;
    arguments["comparison"]["flow_variant"] = json!("sampling");
    arguments["comparison"]["bundle"]["selected_flow"] = json!("[TEST FLOW:Sampling]");
    let main = arguments["comparison"]["bundle"]["files"][0]["text"]
        .as_str()
        .unwrap_or("")
        .replace("[TEST FLOW:Normal]", "[TEST FLOW:Sampling]");
    arguments["comparison"]["bundle"]["files"][0]["text"] = main.into();
    let mut sampling = arguments["comparison"]["plan"]["requirements"][3].clone();
    sampling["id"] = json!("TX-AX160-CH15-SAMPLING");
    sampling["applicability"] = json!("sampling");
    sampling["test"]["standard"] = json!("11AX");
    sampling["test"]["rate"] = json!("MCS11");
    sampling["test"]["frequency"] = json!({"value":6025,"unit":"MHz"});
    sampling["test"]["bandwidth"] = json!({"value":160,"unit":"MHz"});
    arguments["comparison"]["plan"]["requirements"]
        .as_array_mut()
        .ok_or_else(|| script_audit_mcp::Error::Knowledge("missing requirements".into()))?
        .push(sampling);
    let arguments = bind_composition_review(arguments).await?;
    let report = compose_report_with_snapshot(arguments, wifi_composition_snapshot()).await?;
    assert_eq!(
        report["comparison"]["mandatory"],
        json!({"total":11,"matched":11}),
        "{}",
        report["blockers"]
    );
    assert_eq!(
        report["comparison"]["sampling"],
        json!({"total":1,"matched":1}),
        "{}",
        report["blockers"]
    );
    assert_eq!(report["comparison"]["validation"]["status"], "valid");
    assert_eq!(report["ready_for_review"], false);
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn compose_bluetooth_retains_wifi_and_sourced_limits_in_successful_lifecycle() -> Result<()> {
    let arguments = bluetooth_composition_arguments().await?;
    let report =
        compose_report_with_snapshot(arguments.clone(), wifi_composition_snapshot()).await?;
    assert_eq!(
        report["comparison"]["mandatory"],
        serde_json::json!({"total":11,"matched":11}),
        "{}",
        report["blockers"]
    );
    let main = report["draft_files"][0]["text"].as_str().unwrap_or("");
    let definitions = report["draft_files"][5]["text"].as_str().unwrap_or("");
    assert!(main.contains("DLLIOT|DUT_INSERT|TECH=BT&DUT_NAME=fixture&DUT_CASE=fixture|NULL|*V:STATION-Timeout#|NEXT|FAIL\""));
    for (index, frequency) in [(6, 2404), (7, 2480)] {
        assert!(main.contains(&format!("DLLIOT|TX_MULTI_VERIFY|ANT=1&FREQ={frequency}&TX_TARGET_POWER=*V:BT_DRAFT_{index}-TARGET#|POWER=*V:BT_DRAFT_{index}-POWER#&FREQ_ERROR_KHZ=*V:BT_DRAFT_{index}-OFFSET#|*V:STATION-Timeout#|NEXT|FAIL\"")), "{main}");
        assert!(
            definitions.contains(&format!(
                "[BT_DRAFT_{index}]\nTARGET=20\nPOWER=-3~1\nOFFSET=-150~150\n"
            )),
            "{definitions}"
        );
    }
    for (index, frequency) in [(9, 2404), (10, 2480)] {
        assert!(main.contains(&format!("DLLIOT|RX_VERIFY_PER|ANT=1&FREQ={frequency}&RX_TARGET_POWER=*V:BT_DRAFT_{index}-INPUT#&FRAME_COUNT=500|PER=*V:BT_DRAFT_{index}-PER#|*V:STATION-Timeout#|NEXT|FAIL\"")), "{main}");
        assert!(
            definitions.contains(&format!("[BT_DRAFT_{index}]\nINPUT=-87\nPER=<30.8%\n")),
            "{definitions}"
        );
    }
    assert!(main.contains("BRCM_RSSI_CALIBRATION"));
    assert!(main.contains("TX_MULTI_VERIFICATION"));
    assert!(main.contains("SSH|SENDSTR|fixture@save"));
    assert!(main.contains("SSH|CLOSE|fixture@close"));
    assert_eq!(
        report["comparison"]["validation"]["status"], "valid",
        "{report}"
    );
    assert!(
        !report["blockers"]
            .to_string()
            .contains("Bluetooth composition remains unsupported")
    );
    assert_eq!(report["ready_for_review"], false);
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn compose_bluetooth_revalidation_rejects_changed_limits_frequencies_and_omissions()
-> Result<()> {
    let arguments = bluetooth_composition_arguments().await?;
    let generated =
        compose_report_with_snapshot(arguments.clone(), wifi_composition_snapshot()).await?;
    let mut comparison = arguments["comparison"].clone();
    comparison["bundle"]["files"] = generated["draft_files"].clone();
    for (file, before, after, requirement) in [
        (
            0,
            "ANT=1&FREQ=2404&TX_TARGET",
            "ANT=1&FREQ=2402&TX_TARGET",
            6,
        ),
        (5, "TARGET=20\nPOWER=-3~1", "TARGET=18\nPOWER=-3~1", 6),
        (5, "POWER=-3~1", "POWER=-3~2", 6),
        (5, "OFFSET=-150~150", "OFFSET=-149~150", 6),
        (5, "OFFSET=-150~150", "OFFSET=-150~151", 6),
        (5, "INPUT=-87", "INPUT=-86", 9),
        (5, "PER=<30.8%", "PER=<=30.8%", 9),
        (5, "PER=<30.8%", "PER=30.8%", 9),
        (
            0,
            "FRAME_COUNT=500|PER=*V:BT_DRAFT_9",
            "FRAME_COUNT=499|PER=*V:BT_DRAFT_9",
            9,
        ),
        (
            0,
            "BT_DRAFT_10=\"BT_DRAFT_10\"",
            ";BT_DRAFT_10=\"BT_DRAFT_10\"",
            10,
        ),
        (0, "TECH=BT&DUT_NAME", "TECH=ZIGBEE&DUT_NAME", 6),
        (
            0,
            "DUT_CASE=fixture|NULL|*V:STATION-Timeout#|NEXT|FAIL\"",
            "DUT_CASE=fixture|NULL|*V:STATION-Timeout#|NEXT|NEXT\"",
            6,
        ),
    ] {
        let mut changed = comparison.clone();
        let text = changed["bundle"]["files"][file]["text"]
            .as_str()
            .unwrap_or("");
        assert!(text.contains(before), "missing mutation anchor {before}");
        changed["bundle"]["files"][file]["text"] = text.replace(before, after).into();
        let report = wifi_comparison_report(changed).await?;
        assert_ne!(
            report["coverage"][requirement]["status"], "matched",
            "{before} -> {after}"
        );
        assert_eq!(report["mandatory"]["total"], 11);
        assert_eq!(report["ready_for_review"], false);
    }
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn compose_bluetooth_preserves_conflicts_and_consumes_only_current_specific_exceptions()
-> Result<()> {
    use serde_json::json;
    let baseline = bluetooth_composition_arguments().await?;
    let conflict_plan = bluetooth_conflict_arguments();
    let exceptions: Vec<_> = [(0, 0), (1, 1), (2, 0)]
        .into_iter()
        .map(|(conflict, requirement)| bluetooth_exception(&conflict_plan, conflict, requirement))
        .collect();
    for case in [
        "unresolved",
        "partial",
        "stale",
        "wrong_requirement",
        "missing_evidence",
        "approved",
        "channel_only",
    ] {
        let mut arguments = baseline.clone();
        arguments["comparison"]["plan"]["conflicts"] = conflict_plan["plan"]["conflicts"].clone();
        arguments["comparison"]["plan"]["exceptions"] = match case {
            "unresolved" => json!([]),
            "partial" => json!([exceptions[0]]),
            _ => json!(exceptions),
        };
        match case {
            "stale" => {
                arguments["comparison"]["plan"]["exceptions"][0]["source_revisions"]["plan"] =
                    "3.7".into()
            }
            "wrong_requirement" => {
                arguments["comparison"]["plan"]["exceptions"][0]["requirement_id"] =
                    "BT-TX-2480".into()
            }
            "missing_evidence" => {
                arguments["comparison"]["plan"]["exceptions"][0]["approval_evidence"] = "".into()
            }
            "channel_only" => {
                arguments["comparison"]["plan"]["exceptions"][0]["decision"] =
                    conflict_plan["plan"]["conflicts"][0]["statements"][0]["test"].clone()
            }
            _ => (),
        }
        let arguments = bind_composition_review(arguments).await?;
        let report =
            compose_report_with_snapshot(arguments.clone(), wifi_composition_snapshot()).await?;
        let main = report["draft_files"][0]["text"].as_str().unwrap_or("");
        assert!(main.contains("[TX_DRAFT_3]"), "{case}");
        assert!(main.contains("[BT_DRAFT_9]"), "{case}");
        for conflict in 0..3 {
            for field in ["id", "kind", "requirement_id"] {
                assert_eq!(
                    report["comparison"]["conflicts"][conflict]["conflict"][field],
                    conflict_plan["plan"]["conflicts"][conflict][field]
                );
            }
            for statement in 0..2 {
                assert_eq!(
                    report["comparison"]["conflicts"][conflict]["conflict"]["statements"]
                        [statement]["provenance"],
                    conflict_plan["plan"]["conflicts"][conflict]["statements"][statement]["provenance"]
                );
            }
        }
        assert_eq!(
            report["comparison"]["conflicts"][0]["conflict"]["statements"][0]["test"]["channel"],
            0
        );
        assert_eq!(
            report["comparison"]["conflicts"][1]["conflict"]["statements"][0]["test"]["channel"],
            78
        );
        if case == "approved" {
            assert_eq!(
                report["comparison"]["mandatory"]["matched"], 11,
                "{}",
                report["blockers"]
            );
            assert!(main.contains("[BT_DRAFT_6]"));
            assert!(main.contains("[BT_DRAFT_7]"));
        } else {
            assert!(!main.contains("[BT_DRAFT_6]"), "{case}");
            assert!(
                report["comparison"]["mandatory"]["matched"]
                    .as_u64()
                    .is_some_and(|count| count < 11)
            );
        }
        assert_eq!(report["ready_for_review"], false);
    }
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn compose_bluetooth_requires_current_templates_station_settings_and_scoped_catalog()
-> Result<()> {
    use serde_json::json;
    let baseline = bluetooth_composition_arguments().await?;
    for case in [
        "missing_template",
        "stale_template",
        "template_question",
        "wrong_timing",
        "unsupported_catalog",
        "orphan_definition",
        "missing_default",
        "wrong_scope",
        "missing_routing",
        "missing_support",
    ] {
        let mut arguments = baseline.clone();
        let mut snapshot = wifi_composition_snapshot();
        match case {
            "missing_template" => {
                arguments["procedure_templates"]
                    .as_array_mut()
                    .ok_or_else(|| {
                        script_audit_mcp::Error::Knowledge("missing procedure templates".into())
                    })?
                    .remove(5);
            }
            "stale_template" => {
                arguments["procedure_templates"][5]["template_pack"]["version"] = "2".into()
            }
            "template_question" => {
                arguments["procedure_templates"][5]["template_pack"]["unresolved_questions"] =
                    json!(["BT template requires engineering review"]);
                arguments = bind_composition_review(arguments).await?;
            }
            "wrong_timing" => {
                for field in ["source", "corrected"] {
                    arguments["procedure_templates"][5]["template_pack"][field]["text"] = arguments
                        ["procedure_templates"][5]["template_pack"][field]["text"]
                        .as_str()
                        .unwrap_or("")
                        .replace("*V:STATION-Timeout#", "100000")
                        .into();
                }
                arguments = bind_composition_review(arguments).await?;
            }
            "unsupported_catalog" => snapshot.functions.retain(|function| {
                function.interface != "IOT" || function.name != "TX_MULTI_VERIFY"
            }),
            "orphan_definition" => snapshot.criteria_definitions.retain(|definition| {
                definition.device_name != "IOT" || definition.name != "FREQ_ERROR_KHZ"
            }),
            "missing_default" => {
                snapshot.parameter_definitions.push(Definition {
                    name: "REQUIRED_ROUTE".into(),
                    device_name: "IOT".into(),
                    kind: "string".into(),
                    cardinality: "SINGLE".into(),
                    value_pattern: "<value>".into(),
                    default_value: Some("never-insert".into()),
                    ..Definition::default()
                });
                snapshot.parameter_links.push(Link {
                    name: "REQUIRED_ROUTE".into(),
                    function_source: "DLL".into(),
                    function_name: "TX_MULTI_VERIFY".into(),
                    device_name: "IOT".into(),
                    required: true,
                    position: None,
                });
            }
            "wrong_scope" => {}
            "missing_routing" | "missing_support" => {
                arguments["station_settings"][if case == "missing_routing" { 1 } else { 3 }]["key"] =
                    "UNSUPPLIED".into();
                arguments = bind_composition_review(arguments).await?;
            }
            _ => unreachable!(),
        }
        let report = if case == "wrong_scope" {
            let mut request: script_audit_mcp::bundle::compose::ComposeBundleRequest =
                serde_json::from_value(arguments.clone())
                    .map_err(|error| script_audit_mcp::Error::Knowledge(error.to_string()))?;
            request.comparison.bundle.device_scope = Some("OTHER-STATION".into());
            compose_typed_report(request, snapshot).await?
        } else {
            compose_report_with_snapshot(arguments.clone(), snapshot).await?
        };
        let main = report["draft_files"][0]["text"].as_str().unwrap_or("");
        assert!(!main.contains("[BT_DRAFT_6]"), "{case}");
        assert!(!main.contains("never-insert"));
        if matches!(case, "missing_routing" | "missing_support") {
            assert_eq!(
                report["draft_files"],
                arguments["comparison"]["bundle"]["files"]
            );
        } else if case != "wrong_scope" {
            assert!(main.contains("[TX_DRAFT_3]"), "{case}");
            assert!(main.contains("[BT_DRAFT_9]"), "{case}");
        }
        assert!(
            report["blockers"]
                .as_array()
                .is_some_and(|items| !items.is_empty()),
            "{case}"
        );
        assert_eq!(report["ready_for_review"], false);
    }
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn compose_bluetooth_direct_macro_preserves_arguments_and_failure_returns() -> Result<()> {
    let mut arguments = bluetooth_composition_arguments().await?;
    arguments["procedure_templates"][5] = procedure_pack("BT-TX-2404", "MACRO", "BT_TX_BODY");
    arguments["comparison"]["bundle"]["files"][1]["text"] = concat!(
        "; SYNTHETIC FIXTURE ONLY\n; reviewed macro retained\n[BT_TX_BODY]\n",
        "TX=\"DLLIOT|TX_MULTI_VERIFY|ANT=*V:Macro-Param_ANT#&FREQ=*V:Macro-Param_FREQ#&TX_TARGET_POWER=*V:Macro-Param_TX_TARGET_POWER#|POWER=*V:Macro-Criteria_POWER#&FREQ_ERROR_KHZ=*V:Macro-Criteria_FREQ_ERROR_KHZ#|*V:STATION-Timeout#|PASS|FAIL\"\n"
    ).into();
    let arguments = bind_composition_review(arguments).await?;
    let report =
        compose_report_with_snapshot(arguments.clone(), wifi_composition_snapshot()).await?;
    assert_eq!(
        report["comparison"]["mandatory"]["matched"], 11,
        "{}",
        report["blockers"]
    );
    assert!(report["comparison"]["coverage"][6]["evidence"][0]["call_site"].is_string());
    assert_eq!(
        report["draft_files"][1],
        arguments["comparison"]["bundle"]["files"][1]
    );
    let mut failed = arguments;
    failed["comparison"]["bundle"]["files"][1]["text"] = failed["comparison"]["bundle"]["files"][1]
        ["text"]
        .as_str()
        .unwrap_or("")
        .replace("|PASS|FAIL\"", "|PASS|PASS\"")
        .into();
    let report = compose_report_with_snapshot(
        bind_composition_review(failed).await?,
        wifi_composition_snapshot(),
    )
    .await?;
    assert_ne!(report["comparison"]["coverage"][4]["status"], "matched");
    assert_eq!(report["ready_for_review"], false);
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn compose_bluetooth_is_deterministic_and_preserves_base_and_complete_diffs() -> Result<()> {
    let arguments = bluetooth_composition_arguments().await?;
    let report =
        compose_report_with_snapshot(arguments.clone(), wifi_composition_snapshot()).await?;
    assert_eq!(
        compose_report_with_snapshot(arguments.clone(), wifi_composition_snapshot()).await?,
        report
    );
    for file in 1..5 {
        assert_eq!(
            report["draft_files"][file],
            arguments["comparison"]["bundle"]["files"][file]
        );
    }
    assert_eq!(report["diffs"].as_array().map(Vec::len), Some(2));
    assert_eq!(report["limit_links"].as_array().map(Vec::len), Some(16));
    for (id, section, keys) in [
        (
            "BT-TX-2404",
            "BT_DRAFT_6",
            vec!["TARGET", "POWER", "OFFSET"],
        ),
        (
            "BT-TX-2480",
            "BT_DRAFT_7",
            vec!["TARGET", "POWER", "OFFSET"],
        ),
        ("BT-RX-2404", "BT_DRAFT_9", vec!["INPUT", "PER"]),
        ("BT-RX-2480", "BT_DRAFT_10", vec!["INPUT", "PER"]),
    ] {
        for key in keys {
            assert!(
                report["limit_links"]
                    .as_array()
                    .is_some_and(|links| links.iter().any(|link| link["requirement_id"] == id
                        && link["definition"]["section"] == section
                        && link["definition"]["key"] == key
                        && link["definition"]["file"] == "TEST_SPEC.ini"
                        && link["usage"]["row"] == "MEASURE"
                        && link["reference"] == format!("*V:{section}-{key}#")))
            );
        }
    }
    assert!(
        report["draft_files"][0]["text"]
            .as_str()
            .unwrap_or("")
            .starts_with("; SYNTHETIC FIXTURE ONLY\r\n; keep order and CRLF\r\n")
    );
    assert!(
        report["diffs"][0]["text"]
            .as_str()
            .unwrap_or("")
            .contains("TX_MULTI_VERIFY")
    );
    assert!(report["diffs"].to_string().contains("synthetic-secret"));
    for key in ["runtime_verification", "hardware_verification", "packaging"] {
        assert_eq!(report[key], "unchecked");
    }
    assert_eq!(report["checksum"], "not_refreshed");
    assert_eq!(report["export"], "not_performed");
    assert_eq!(report["artifact_authority"], "synthetic_only");
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn compose_bluetooth_never_guesses_missing_units_channels_or_measurement_dimensions()
-> Result<()> {
    use serde_json::json;
    let baseline = bluetooth_composition_arguments().await?;
    for (requirement, field, value) in [
        (6, "frequency", json!({"value":2404,"unit":"kHz"})),
        (6, "frequency", json!(null)),
        (6, "channel", json!(0)),
        (6, "bandwidth", json!({"value":2,"unit":"MHz"})),
        (6, "power_target", json!({"value":20,"unit":"dB"})),
        (
            6,
            "power_tolerance",
            json!({"lower":-3,"upper":1,"unit":"dBm"}),
        ),
        (
            6,
            "frequency_offset",
            json!({"lower":-150,"upper":150,"unit":"Hz"}),
        ),
        (6, "frequency_offset", json!(null)),
        (6, "chains", json!({"kind":"count","value":1})),
        (9, "packet_count", json!(null)),
        (9, "input_level", json!({"value":-87,"unit":"dB"})),
        (
            9,
            "per",
            json!({"operator":"le","threshold":{"value":30.8,"unit":"%"}}),
        ),
    ] {
        let mut arguments = baseline.clone();
        arguments["comparison"]["plan"]["requirements"][requirement]["test"][field] = value;
        let report = compose_report_with_snapshot(
            bind_composition_review(arguments).await?,
            wifi_composition_snapshot(),
        )
        .await?;
        let main = report["draft_files"][0]["text"].as_str().unwrap_or("");
        assert!(
            !main.contains(&format!("[BT_DRAFT_{requirement}]")),
            "{requirement}: {field}"
        );
        assert!(main.contains("[TX_DRAFT_3]"));
        assert_eq!(report["comparison"]["mandatory"]["total"], 11);
        assert_eq!(report["ready_for_review"], false);
    }
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn compose_bluetooth_tagged_save_cleanup_revalidate_without_weakening_setup() -> Result<()> {
    let mut arguments = bluetooth_composition_arguments().await?;
    for index in [4, 5] {
        arguments["comparison"]["plan"]["requirements"][index]["test"]["technology"] =
            "bluetooth".into();
    }
    let arguments = bind_composition_review(arguments).await?;
    let report =
        compose_report_with_snapshot(arguments.clone(), wifi_composition_snapshot()).await?;
    assert_eq!(
        report["comparison"]["mandatory"]["matched"], 11,
        "{}",
        report["blockers"]
    );
    assert_eq!(report["comparison"]["coverage"][4]["status"], "matched");
    assert_eq!(report["comparison"]["coverage"][5]["status"], "matched");
    let mut comparison = arguments["comparison"].clone();
    comparison["bundle"]["files"] = report["draft_files"].clone();
    for (before, after, requirement) in [
        ("TECH=BT&DUT_NAME", "TECH=ZIGBEE&DUT_NAME", 6),
        (
            "fixture@save|NULL|*V:STATION-Timeout#|NEXT|FAIL\"",
            "fixture@save|NULL|*V:STATION-Timeout#|NEXT|NEXT\"",
            5,
        ),
    ] {
        let mut changed = comparison.clone();
        let text = changed["bundle"]["files"][0]["text"].as_str().unwrap_or("");
        assert!(text.contains(before));
        changed["bundle"]["files"][0]["text"] = text.replace(before, after).into();
        let report = wifi_comparison_report(changed).await?;
        assert_ne!(
            report["coverage"][requirement]["status"], "matched",
            "{before}"
        );
        assert_eq!(report["ready_for_review"], false);
    }
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn compose_wifi_lifecycle_follows_successful_dependencies_not_plan_list_order() -> Result<()>
{
    let arguments = wifi_lifecycle_arguments().await?;
    let report =
        compose_report_with_snapshot(arguments.clone(), wifi_composition_snapshot()).await?;
    assert_eq!(
        report["comparison"]["mandatory"],
        serde_json::json!({"total":6,"matched":6}),
        "{report}"
    );
    let main = report["draft_files"][0]["text"].as_str().unwrap_or("");
    assert!(
        main.contains(concat!(
            "WIFI_DRAFT_2=\"WIFI_DRAFT_2\"\r\nWIFI_DRAFT_1=\"WIFI_DRAFT_1\"\r\n",
            "WIFI_DRAFT_0=\"WIFI_DRAFT_0\"\r\nTX_DRAFT_3=\"TX_DRAFT_3\"\r\n",
            "WIFI_DRAFT_4=\"WIFI_DRAFT_4\"\r\nWIFI_DRAFT_5=\"WIFI_DRAFT_5\"\r\n"
        )),
        "{main}"
    );
    assert!(main.contains("BRCM_RSSI_CALIBRATION|BAND=6G&ANT=1,2,4,8&STANDARD=11AX&BW=160|NULL|*V:STATION-Timeout#|NEXT|FAIL\""));
    assert!(main.contains("SSH|OPEN|fixture@fixture-host|NULL|*V:STATION-Timeout#|NEXT|FAIL\""));
    assert!(main.contains("SSH|SENDSTR|fixture@save|NULL|*V:STATION-Timeout#|NEXT|FAIL\""));
    assert!(main.contains("SSH|CLOSE|fixture@close|NULL|*V:STATION-Timeout#|NEXT|FAIL\""));
    assert_eq!(
        report["comparison"]["validation"]["status"], "valid",
        "{report}"
    );
    assert!(
        !report["blockers"]
            .to_string()
            .contains("Bluetooth composition remains unsupported")
    );
    assert_eq!(report["ready_for_review"], false);
    assert_eq!(report["export"], "not_performed");
    assert_eq!(
        compose_report_with_snapshot(arguments, wifi_composition_snapshot()).await?,
        report
    );
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn compose_wifi_calibration_without_limits_preserves_unterminated_spec_bytes() -> Result<()> {
    let mut arguments = wifi_lifecycle_arguments().await?;
    let mut calibration = arguments["comparison"]["plan"]["requirements"][1].clone();
    calibration["depends_on"] = serde_json::json!([]);
    arguments["comparison"]["plan"]["requirements"] = serde_json::json!([calibration]);
    arguments["procedure_templates"] = serde_json::json!([procedure_pack(
        "CAL",
        "DLLWIFI_TEST",
        "BRCM_RSSI_CALIBRATION"
    )]);
    arguments["comparison"]["bundle"]["files"][5]["text"] =
        "; SYNTHETIC FIXTURE ONLY\n[KEEP]\nValue=original".into();
    let report = compose_report_with_snapshot(
        bind_composition_review(arguments.clone()).await?,
        wifi_composition_snapshot(),
    )
    .await?;
    assert_eq!(report["comparison"]["mandatory"]["matched"], 1);
    assert_eq!(
        report["draft_files"][5],
        arguments["comparison"]["bundle"]["files"][5]
    );
    assert_eq!(report["diffs"].as_array().map(Vec::len), Some(1));
    assert_eq!(report["limit_links"], serde_json::json!([]));
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn compose_wifi_revalidation_rejects_independent_limit_and_order_mutations() -> Result<()> {
    let arguments = wifi_lifecycle_arguments().await?;
    let generated =
        compose_report_with_snapshot(arguments.clone(), wifi_composition_snapshot()).await?;
    let mut comparison = arguments["comparison"].clone();
    comparison["bundle"]["files"] = generated["draft_files"].clone();
    for (file, before, after, case) in [
        (0, "FRAME_COUNT=500|PER=", "FRAME_COUNT=499|PER=", 0),
        (5, "PER=<10%", "PER=<=10%", 0),
        (
            0,
            "RX_VERIFY_PER|BAND=6G&ANT=1,2,4,8",
            "RX_VERIFY_PER|BAND=6G&ANT=1,2,4",
            0,
        ),
        (
            0,
            "WIFI_DRAFT_2=\"WIFI_DRAFT_2\"\r\nWIFI_DRAFT_1=\"WIFI_DRAFT_1\"",
            "WIFI_DRAFT_1=\"WIFI_DRAFT_1\"\r\nWIFI_DRAFT_2=\"WIFI_DRAFT_2\"",
            1,
        ),
        (0, "STANDARD=11AX&BW=160", "STANDARD=11BE&BW=160", 1),
        (0, "STANDARD=11AX&BW=160", "STANDARD=11AX&BW=320", 1),
        (
            0,
            "fixture@fixture-host|NULL|*V:STATION-Timeout#|NEXT|FAIL\"",
            "fixture@fixture-host|NULL|*V:STATION-Timeout#|NEXT|NEXT\"",
            0,
        ),
    ] {
        let mut changed = comparison.clone();
        let text = changed["bundle"]["files"][file]["text"]
            .as_str()
            .unwrap_or("");
        assert!(text.contains(before), "missing mutation anchor {before}");
        changed["bundle"]["files"][file]["text"] = text.replace(before, after).into();
        let report = wifi_comparison_report(changed).await?;
        assert_ne!(
            report["coverage"][case]["status"], "matched",
            "{before} -> {after}"
        );
        assert_eq!(report["ready_for_review"], false);
    }
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn compose_wifi_missing_or_unapproved_templates_preserve_available_tx_and_base() -> Result<()>
{
    let baseline = wifi_lifecycle_arguments().await?;
    for (index, change) in [
        (0, "missing"),
        (1, "unapproved"),
        (1, "stale"),
        (0, "timing"),
        (1, "question"),
        (0, "macro"),
    ] {
        let mut arguments = baseline.clone();
        match change {
            "missing" => {
                arguments["procedure_templates"]
                    .as_array_mut()
                    .ok_or_else(|| {
                        script_audit_mcp::Error::Knowledge("missing procedure templates".into())
                    })?
                    .remove(index);
            }
            "unapproved" => {
                arguments["procedure_templates"][index]["template_pack"]["approval"] =
                    serde_json::Value::Null
            }
            "stale" => {
                arguments["procedure_templates"][index]["template_pack"]["version"] = "2".into()
            }
            "timing" => {
                for field in ["source", "corrected"] {
                    arguments["procedure_templates"][index]["template_pack"][field]["text"] =
                        arguments["procedure_templates"][index]["template_pack"][field]["text"]
                            .as_str()
                            .unwrap_or("")
                            .replace("*V:STATION-Timeout#", "20000")
                            .into();
                }
                arguments = bind_composition_review(arguments).await?;
            }
            "question" => {
                arguments["procedure_templates"][index]["template_pack"]["unresolved_questions"] =
                    serde_json::json!(["Unapproved calibration repair"]);
                arguments = bind_composition_review(arguments).await?;
            }
            "macro" => {
                arguments["procedure_templates"][index] =
                    procedure_pack("RX-MCS7", "MACRO", "UNSUPPLIED");
                arguments = bind_composition_review(arguments).await?;
            }
            _ => unreachable!(),
        }
        let report =
            compose_report_with_snapshot(arguments.clone(), wifi_composition_snapshot()).await?;
        let main = report["draft_files"][0]["text"].as_str().unwrap_or("");
        assert!(main.contains("TX_MULTI_VERIFICATION"));
        assert!(!main.contains(&format!("[WIFI_DRAFT_{index}]")), "{change}");
        for file in 1..5 {
            assert_eq!(
                report["draft_files"][file],
                arguments["comparison"]["bundle"]["files"][file]
            );
        }
        assert!(
            report["blockers"]
                .to_string()
                .contains("approved RX/calibration/procedure template")
        );
        assert_eq!(report["ready_for_review"], false);
    }
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn compose_wifi_preserves_history_uncertainty_and_requires_supplied_support_settings()
-> Result<()> {
    let mut arguments = wifi_lifecycle_arguments().await?;
    arguments["comparison"]["plan"]["requirements"][1]["test"]["calibration_interval"] =
        serde_json::json!({"value":2,"unit":"weeks"});
    arguments = bind_composition_review(arguments).await?;
    let report =
        compose_report_with_snapshot(arguments.clone(), wifi_composition_snapshot()).await?;
    assert_eq!(report["comparison"]["coverage"][1]["status"], "unknown");
    assert!(
        report["comparison"]["coverage"][1]["reasons"]
            .to_string()
            .contains("scheduling and calibration history remain unchecked")
    );
    assert!(
        report["draft_files"][0]["text"]
            .as_str()
            .unwrap_or("")
            .contains("BRCM_RSSI_CALIBRATION")
    );
    assert_eq!(report["runtime_verification"], "unchecked");
    assert_eq!(report["hardware_verification"], "unchecked");
    arguments["station_settings"][3]["key"] = "MISSING_SUPPORT".into();
    let report = compose_report_with_snapshot(
        bind_composition_review(arguments.clone()).await?,
        wifi_composition_snapshot(),
    )
    .await?;
    assert_eq!(
        report["draft_files"],
        arguments["comparison"]["bundle"]["files"]
    );
    assert!(report["blockers"].to_string().contains("SupportFile"));
    assert_eq!(report["ready_for_review"], false);
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn compose_wifi_ax160_and_be320_preserve_sourced_values_and_review_identity() -> Result<()> {
    let arguments = wifi_lifecycle_arguments().await?;
    let baseline =
        compose_report_with_snapshot(arguments.clone(), wifi_composition_snapshot()).await?;
    let mut ax = arguments.clone();
    ax["comparison"]["plan"]["requirements"][0]["test"]["standard"] = "11AX".into();
    ax["comparison"]["plan"]["requirements"][0]["test"]["bandwidth"]["value"] = 160.into();
    let report = compose_report_with_snapshot(
        bind_composition_review(ax).await?,
        wifi_composition_snapshot(),
    )
    .await?;
    assert_eq!(report["comparison"]["mandatory"]["matched"], 6);
    assert!(
        report["draft_files"][0]["text"]
            .as_str()
            .unwrap_or("")
            .contains("STANDARD=11AX&FREQ=6105&BW=160&DATA_RATE=MCS7")
    );
    assert_ne!(report["draft_identity"], baseline["draft_identity"]);
    let mut metadata = arguments.clone();
    metadata["report_metadata"] = serde_json::json!({"note":"incidental"});
    assert_eq!(
        compose_report_with_snapshot(metadata, wifi_composition_snapshot()).await?,
        baseline
    );
    assert!(baseline["diffs"].to_string().contains("synthetic-secret"));
    assert_eq!(baseline["diffs"].as_array().map(Vec::len), Some(2));
    assert_eq!(baseline["limit_links"].as_array().map(Vec::len), Some(6));
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn compose_wifi_uses_supplied_direct_macro_contract_and_success_returns() -> Result<()> {
    let mut arguments = wifi_lifecycle_arguments().await?;
    arguments["procedure_templates"][1] = procedure_pack("CAL", "MACRO", "CAL_BODY");
    arguments["comparison"]["bundle"]["files"][1]["text"] = concat!(
        "; SYNTHETIC FIXTURE ONLY\n; unchanged macro evidence\n[CAL_BODY]\n",
        "CAL=\"DLLWIFI_TEST|BRCM_RSSI_CALIBRATION|BAND=*V:Macro-Param_BAND#&ANT=*V:Macro-Param_ANT#&STANDARD=*V:Macro-Param_STANDARD#&BW=*V:Macro-Param_BW#|NULL|*V:STATION-Timeout#|PASS|FAIL\"\n"
    ).into();
    let report = compose_report_with_snapshot(
        bind_composition_review(arguments.clone()).await?,
        wifi_composition_snapshot(),
    )
    .await?;
    assert_eq!(report["comparison"]["mandatory"]["matched"], 6, "{report}");
    assert!(report["comparison"]["coverage"][1]["evidence"][0]["call_site"].is_string());
    assert_eq!(
        report["draft_files"][1],
        arguments["comparison"]["bundle"]["files"][1]
    );
    assert!(report["draft_files"][0]["text"].as_str().unwrap_or("").contains("MACRO|CAL_BODY|BAND=6G&ANT=1,2,4,8&STANDARD=11AX&BW=160|NULL|*V:STATION-Timeout#|NEXT|FAIL\""));
    let mut failed = arguments.clone();
    failed["comparison"]["bundle"]["files"][1]["text"] = failed["comparison"]["bundle"]["files"][1]
        ["text"]
        .as_str()
        .unwrap_or("")
        .replace("|PASS|FAIL\"", "|PASS|PASS\"")
        .into();
    let failed = compose_report_with_snapshot(
        bind_composition_review(failed).await?,
        wifi_composition_snapshot(),
    )
    .await?;
    assert_ne!(failed["comparison"]["coverage"][0]["status"], "matched");
    assert_eq!(failed["ready_for_review"], false);
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn compose_rx_uses_reviewed_limits_and_retains_tx() -> Result<()> {
    let mut arguments = reviewed_composition_arguments().await?;
    let rx = rx_plan_arguments()["plan"]["requirements"][0].clone();
    arguments["comparison"]["plan"]["requirements"]
        .as_array_mut()
        .ok_or_else(|| script_audit_mcp::Error::Knowledge("missing TX requirements".into()))?
        .push(rx);
    let pack = serde_json::json!({
        "id":"synthetic-rx", "version":"1",
        "source":{"name":"rx-source.ini","text":"[{{section}}]\nMEASURE=\"DLLWIFI_TEST|RX_VERIFY_PER|{{parameters}}|{{criteria}}|*V:STATION-Timeout#|NEXT|FAIL\"\n"},
        "corrected":{"name":"rx-reviewed.ini","text":"[{{section}}]\nMEASURE=\"DLLWIFI_TEST|RX_VERIFY_PER|{{parameters}}|{{criteria}}|*V:STATION-Timeout#|NEXT|FAIL\"\n"},
        "corrections":[], "approval":null
    });
    arguments["procedure_templates"] = serde_json::json!([
        {"requirement_id":"RX-MCS7", "template_pack":pack}
    ]);
    let preview = compose_report(arguments.clone()).await?;
    arguments["procedure_templates"][0]["template_pack"]["approval"] = serde_json::json!({
        "subject_identity":preview["input_identities"]["procedures"]["RX-MCS7"],
        "approver":"synthetic-reviewer", "evidence":"SYNTHETIC ONLY", "kind":"synthetic_fixture"
    });
    let arguments = bind_composition_review(arguments).await?;
    let report = compose_report_with_snapshot(arguments, wifi_composition_snapshot()).await?;
    let main = report["draft_files"][0]["text"].as_str().unwrap_or("");
    assert!(main.contains("RX_VERIFY_PER|BAND=6G&ANT=1,2,4,8&STANDARD=11BE&FREQ=6105&BW=320&DATA_RATE=MCS7&RX_TARGET_POWER=*V:WIFI_DRAFT_1-INPUT#&FRAME_COUNT=500|PER=*V:WIFI_DRAFT_1-PER#&RSSI=*V:WIFI_DRAFT_1-RSSI#"), "{report}");
    assert!(
        report["draft_files"][5]["text"]
            .as_str()
            .unwrap_or("")
            .contains("[WIFI_DRAFT_1]\nINPUT=-60dBm\nPER=<10%\nRSSI=-6~6dB\n")
    );
    assert_eq!(report["comparison"]["mandatory"]["matched"], 2, "{report}");
    assert_eq!(report["ready_for_review"], false);
    Ok(())
}

#[cfg(feature = "mcp")]
fn wifi_composition_snapshot() -> Snapshot {
    let mut snapshot = tx_plan_snapshot();
    add_bluetooth_catalog(&mut snapshot);
    snapshot.functions.push(Function {
        source: "DLL".into(),
        interface: "WIFI_TEST".into(),
        name: "RX_VERIFY_PER".into(),
        convention: Some(2),
        ..Function::default()
    });
    let parameters: Vec<_> = snapshot
        .parameter_links
        .iter()
        .filter(|link| link.function_name == "TX_MULTI_VERIFICATION")
        .cloned()
        .map(|mut link| {
            link.function_name = "RX_VERIFY_PER".into();
            if link.name == "TX_TARGET_POWER" {
                link.name = "RX_TARGET_POWER".into();
            }
            link
        })
        .collect();
    snapshot.parameter_links.extend(parameters);
    for (criteria, names) in [
        (false, vec!["RX_TARGET_POWER"]),
        (true, vec!["PER", "RSSI"]),
    ] {
        for name in names {
            let definition = Definition {
                name: name.into(),
                device_name: "WIFI_TEST".into(),
                kind: "string".into(),
                cardinality: "SINGLE".into(),
                value_pattern: "<value>".into(),
                ..Definition::default()
            };
            if criteria {
                snapshot.criteria_definitions.push(definition);
                snapshot.criteria_links.push(Link {
                    name: name.into(),
                    function_source: "DLL".into(),
                    function_name: "RX_VERIFY_PER".into(),
                    device_name: "WIFI_TEST".into(),
                    required: true,
                    position: None,
                });
            } else {
                snapshot.parameter_definitions.push(definition);
            }
        }
    }
    snapshot.functions.push(Function {
        source: "DLL".into(),
        interface: "WIFI_TEST".into(),
        name: "BRCM_RSSI_CALIBRATION".into(),
        convention: Some(2),
        ..Function::default()
    });
    let calibration: Vec<_> = snapshot
        .parameter_links
        .iter()
        .filter(|link| link.function_name == "RX_VERIFY_PER")
        .cloned()
        .map(|mut link| {
            link.function_name = "BRCM_RSSI_CALIBRATION".into();
            link.required = false;
            link
        })
        .collect();
    snapshot.parameter_links.extend(calibration);
    let ssh = fixture_snapshot();
    snapshot.parameter_definitions.extend(
        ssh.parameter_definitions
            .into_iter()
            .filter(|definition| definition.device_name == "SSH"),
    );
    snapshot.criteria_definitions.extend(
        ssh.criteria_definitions
            .into_iter()
            .filter(|definition| definition.device_name == "SSH"),
    );
    snapshot.parameter_links.extend(
        ssh.parameter_links
            .into_iter()
            .filter(|link| link.device_name == "SSH"),
    );
    snapshot.criteria_links.extend(
        ssh.criteria_links
            .into_iter()
            .filter(|link| link.device_name == "SSH"),
    );
    for function in ["SENDSTR", "CLOSE"] {
        snapshot.functions.push(Function {
            source: "BUILT-IN".into(),
            interface: "SSH".into(),
            name: function.into(),
            convention: Some(1),
            ..Function::default()
        });
        for criteria in [false, true] {
            let link = Link {
                name: if criteria {
                    "EXPECTED_RESPONSE"
                } else {
                    "SESSION_PAYLOAD"
                }
                .into(),
                function_source: "BUILT-IN".into(),
                function_name: function.into(),
                device_name: "SSH".into(),
                required: !criteria,
                position: Some(1),
            };
            if criteria {
                snapshot.criteria_links.push(link);
            } else {
                snapshot.parameter_links.push(link);
            }
        }
    }
    snapshot
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn compose_expands_reviewed_tx_with_independent_text_and_preservation_proof() -> Result<()> {
    let arguments = reviewed_composition_arguments().await?;
    let report = compose_report(arguments.clone()).await?;
    assert_eq!(report["comparison"]["mandatory"]["matched"], 1, "{report}");
    let main = report["draft_files"][0]["text"].as_str().unwrap_or("");
    assert!(
        main.starts_with(concat!(
            "; SYNTHETIC FIXTURE ONLY\r\n; keep order and CRLF\r\n",
            "[TEST FLOW:Normal]\r\n; INSERT TX HERE\r\nTX_DRAFT_0=\"TX_DRAFT_0\"\r\n",
            "; alternate stays inactive\r\n; historical checksum: original-unverified\r\n"
        )),
        "{main}"
    );
    assert!(main.contains(concat!(
        "[TX_DRAFT_0]\r\n",
        "MEASURE=\"DLLWIFI_TEST|TX_MULTI_VERIFICATION|BAND=6G&ANT=1,2,4,8&STANDARD=11AG&FREQ=6115&BW=20&DATA_RATE=OFDM6&TX_TARGET_POWER=*V:TX_DRAFT_0-TARGET#&FRAME_COUNT=500|POWER=*V:TX_DRAFT_0-POWER#&EVM=*V:TX_DRAFT_0-EVM#|*V:STATION-Timeout#|NEXT|FAIL\"\r\n"
    )), "{main}");
    assert_eq!(
        report["draft_files"][5]["text"],
        concat!(
            "; SYNTHETIC FIXTURE ONLY\n; original definitions\n",
            "[TX_DRAFT_0]\nTARGET=15.5dBm\nPOWER=-1~2dB\nEVM=<-35dB\n"
        )
    );
    for index in 1..5 {
        assert_eq!(
            report["draft_files"][index],
            arguments["comparison"]["bundle"]["files"][index]
        );
    }
    assert_eq!(report["diffs"].as_array().map(Vec::len), Some(2));
    assert_eq!(report["limit_links"].as_array().map(Vec::len), Some(3));
    assert_eq!(
        report["comparison"]["validation"]["status"], "valid",
        "{report}"
    );
    assert_eq!(report["artifact_authority"], "synthetic_only");
    assert_eq!(report["ready_for_review"], false);
    assert_eq!(
        report["historical_footers"][0]["verification"],
        "unverified_for_changed_content"
    );
    assert!(report["diffs"].to_string().contains("synthetic-secret"));
    assert_eq!(compose_report(arguments).await?, report);
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn compose_reviewed_tx_checks_optional_error_code() -> Result<()> {
    let reviewed = reviewed_composition_arguments().await?;
    for (suffix, accepted) in [
        ("|ErrCODE:E1", true),
        ("|", false),
        ("|ErrorCode:E1", false),
    ] {
        let mut arguments = reviewed.clone();
        let template = &mut arguments["template_pack"];
        let text = template["corrected"]["text"]
            .as_str()
            .unwrap_or_default()
            .replace("|FAIL\"", &format!("|FAIL{suffix}\""));
        template["source"]["text"] = text.clone().into();
        template["corrected"]["text"] = text.into();
        template["corrections"] = serde_json::json!([]);
        let report = compose_report(bind_composition_review(arguments).await?).await?;
        if accepted {
            assert_eq!(report["comparison"]["mandatory"]["matched"], 1, "{report}");
            let main = report["draft_files"][0]["text"]
                .as_str()
                .unwrap_or_default();
            assert!(main.contains(&format!("|FAIL{suffix}\"")), "{main}");
        } else {
            assert_eq!(report["diffs"], serde_json::json!([]), "{report}");
            assert!(
                report["blockers"]
                    .to_string()
                    .contains("reviewed TX template")
            );
        }
    }
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn compose_keeps_ambiguous_branch_corrections_blocked_even_with_fixture_approval()
-> Result<()> {
    let mut arguments = reviewed_composition_arguments().await?;
    let source = arguments["template_pack"]["source"]["text"]
        .as_str()
        .unwrap_or("")
        .replace("|NEXT|", "|SET_IPLAS_INFO|");
    arguments["template_pack"]["source"]["text"] = source.into();
    arguments["template_pack"]["corrections"] = serde_json::json!([
        {"before":"|SET_IPLAS_INFO|FAIL\n","after":"|SET_IPLAS_INFO|FAIL\"\n","evidence":"Synthetic closing-quote evidence"},
        {"before":"SET_IPLAS_INFO","after":"NEXT","evidence":"Ambiguous target: no operational authority"}
    ]);
    let arguments = bind_composition_review(arguments).await?;
    let report = compose_report(arguments.clone()).await?;
    assert_eq!(
        report["draft_files"],
        arguments["comparison"]["bundle"]["files"]
    );
    assert_eq!(report["diffs"], serde_json::json!([]));
    assert_eq!(report["ready_for_review"], false);
    assert!(report["blockers"].to_string().contains("corrections"));
    assert!(
        report["template_provenance"]["source"]["text"]
            .as_str()
            .is_some_and(|text| text.contains("SET_IPLAS_INFO"))
    );
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn compose_preserves_requirement_order_and_unrelated_repeated_rows() -> Result<()> {
    let mut arguments = reviewed_composition_arguments().await?;
    let mut second = arguments["comparison"]["plan"]["requirements"][0].clone();
    second["id"] = "TX-SECOND".into();
    second["test"]["frequency"]["value"] = 6435.into();
    arguments["comparison"]["plan"]["requirements"] =
        serde_json::json!([arguments["comparison"]["plan"]["requirements"][0], second]);
    let unrelated = concat!(
        "[UNRELATED]\r\n; inactive alternate remains\r\n",
        "SAME=\"DLLWIFI_TEST|TX_MULTI_VERIFICATION|ANT=1|NULL|1|QUIT|FAIL\"\r\n",
        "SAME=\"DLLWIFI_TEST|TX_MULTI_VERIFICATION|ANT=2|NULL|1|QUIT|FAIL\"\r\n"
    );
    arguments["comparison"]["bundle"]["files"][0]["text"] = format!(
        "{}{unrelated}",
        arguments["comparison"]["bundle"]["files"][0]["text"]
            .as_str()
            .unwrap_or("")
    )
    .into();
    let report = compose_report(bind_composition_review(arguments).await?).await?;
    let main = report["draft_files"][0]["text"].as_str().unwrap_or("");
    assert!(
        main.contains("TX_DRAFT_0=\"TX_DRAFT_0\"\r\nTX_DRAFT_1=\"TX_DRAFT_1\"\r\n"),
        "{main}"
    );
    assert!(main.contains(unrelated));
    assert_eq!(report["comparison"]["mandatory"]["matched"], 2, "{report}");
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn compose_never_substitutes_unbound_template_timing() -> Result<()> {
    let mut arguments = reviewed_composition_arguments().await?;
    for field in ["source", "corrected"] {
        arguments["template_pack"][field]["text"] = arguments["template_pack"][field]["text"]
            .as_str()
            .unwrap_or("")
            .replace("*V:STATION-Timeout#", "7")
            .into();
    }
    let arguments = bind_composition_review(arguments).await?;
    let report = compose_report(arguments.clone()).await?;
    assert_eq!(
        report["draft_files"],
        arguments["comparison"]["bundle"]["files"]
    );
    assert!(report["blockers"].to_string().contains("timing"));
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn compose_binds_approvals_to_all_substantive_inputs_but_not_report_metadata() -> Result<()> {
    let arguments = reviewed_composition_arguments().await?;
    let baseline = compose_report(arguments.clone()).await?;
    let mut metadata = arguments.clone();
    metadata["report_metadata"] =
        serde_json::json!({"request_id":"incidental-123","timestamp":"not-part-of-identity"});
    assert_eq!(compose_report(metadata).await?, baseline);
    for path in [
        "/comparison/plan/requirements/0/test/power_target/value",
        "/comparison/bundle/files/2/text",
        "/template_pack/version",
        "/station_settings/0/key",
    ] {
        let mut changed = arguments.clone();
        let value = changed
            .pointer_mut(path)
            .ok_or_else(|| script_audit_mcp::Error::Knowledge("fixture path missing".into()))?;
        *value = if path.ends_with("value") {
            serde_json::json!(18)
        } else {
            serde_json::json!("changed-without-approval")
        };
        let report = compose_report(changed.clone()).await?;
        assert_eq!(
            report["draft_files"], changed["comparison"]["bundle"]["files"],
            "{path}"
        );
        assert_eq!(report["ready_for_review"], false);
        assert_ne!(report["draft_identity"], baseline["draft_identity"]);
        assert!(
            report["blockers"].to_string().contains("approval")
                || report["blockers"].to_string().contains("reviewed")
        );
    }
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn compose_missing_base_settings_or_real_artifact_authority_never_generates() -> Result<()> {
    let arguments = reviewed_composition_arguments().await?;
    for missing in [
        "base",
        "settings",
        "credential",
        "marker",
        "template_question",
        "flow",
        "collision",
    ] {
        let mut changed = arguments.clone();
        match missing {
            "base" => { changed["comparison"]["bundle"]["files"].as_array_mut().map(|files| files.remove(4)); }
            "settings" => changed["station_settings"] = serde_json::json!([]),
            "credential" => changed["comparison"]["bundle"]["files"][2]["text"] = "; SYNTHETIC FIXTURE ONLY\n[STATION]\nEquipment=synthetic\nRoute=route\nTimeout=1\nSupport=synthetic.dat\n".into(),
            "marker" => changed["comparison"]["bundle"]["files"][3]["text"] = "; real station content cannot use synthetic approval\n".into(),
            "template_question" => changed["template_pack"]["unresolved_questions"] = serde_json::json!(["SET_IPLAS_INFO remains an undefined branch target"]),
            "flow" => changed["flow_anchor"] = "; absent marker\n".into(),
            _ => changed["comparison"]["bundle"]["files"][5]["text"] = "; SYNTHETIC FIXTURE ONLY\n[TX_DRAFT_0]\nKEEP=original\n".into(),
        }
        let changed = bind_composition_review(changed).await?;
        let report = compose_report(changed.clone()).await?;
        assert_eq!(
            report["draft_files"], changed["comparison"]["bundle"]["files"],
            "{missing}"
        );
        assert_eq!(report["diffs"], serde_json::json!([]));
        assert_eq!(report["ready_for_review"], false);
    }
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn compose_preserves_source_conflicts_and_unfinished_radio_coverage() -> Result<()> {
    let mut arguments = reviewed_composition_arguments().await?;
    arguments["comparison"]["plan"] = tx_conflict_arguments()["plan"].clone();
    let report = compose_report(bind_composition_review(arguments.clone()).await?).await?;
    assert_eq!(
        report["draft_files"],
        arguments["comparison"]["bundle"]["files"]
    );
    assert_eq!(report["comparison"]["coverage"][0]["status"], "conflicting");
    assert!(report["comparison"]["conflicts"][0]["resolved_by"].is_null());
    let mut arguments = reviewed_composition_arguments().await?;
    let tx = arguments["comparison"]["plan"]["requirements"][0].clone();
    let mut rx = tx.clone();
    rx["id"] = "RX-unfinished".into();
    rx["test"]["purpose"] = "rx".into();
    let mut bluetooth = tx.clone();
    bluetooth["id"] = "BT-unfinished".into();
    bluetooth["test"]["technology"] = "bluetooth".into();
    arguments["comparison"]["plan"]["requirements"] = serde_json::json!([tx, rx, bluetooth]);
    let report = compose_report(bind_composition_review(arguments).await?).await?;
    assert_eq!(report["comparison"]["mandatory"]["total"], 3);
    assert_eq!(report["comparison"]["mandatory"]["matched"], 1);
    assert_eq!(report["limit_links"].as_array().map(Vec::len), Some(3));
    assert!(report["blockers"].to_string().contains("RX-unfinished"));
    assert!(report["blockers"].to_string().contains("BT-unfinished"));
    assert_eq!(report["ready_for_review"], false);
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn compose_generation_budget_returns_available_files_without_false_ready_truncation()
-> Result<()> {
    let mut arguments = reviewed_composition_arguments().await?;
    arguments["comparison"]["bundle"]["files"][3]["text"] =
        format!("; SYNTHETIC FIXTURE ONLY\n{}", "; preserved\n".repeat(4000)).into();
    let original = arguments["comparison"]["plan"]["requirements"][0].clone();
    arguments["comparison"]["plan"]["requirements"] = (0..32)
        .map(|index| {
            let mut requirement = original.clone();
            requirement["id"] = format!("TX-{index}").into();
            requirement["test"]["frequency"]["value"] = (6115 + index * 20).into();
            requirement
        })
        .collect::<Vec<_>>()
        .into();
    let arguments = bind_composition_review(arguments).await?;
    let report = compose_report(arguments.clone()).await?;
    assert_eq!(report["draft_files"].as_array().map(Vec::len), Some(6));
    assert_eq!(
        report["draft_files"][3],
        arguments["comparison"]["bundle"]["files"][3]
    );
    assert_eq!(report["comparison"]["mandatory"]["total"], 32);
    assert!(
        report["comparison"]["mandatory"]["matched"]
            .as_u64()
            .is_some_and(|count| count > 0 && count < 32)
    );
    assert!(report["blockers"].to_string().contains("budget"));
    assert_eq!(report["ready_for_review"], false);
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn compose_reuses_scoped_catalog_without_defaults_and_hashes_knowledge_deterministically()
-> Result<()> {
    let arguments = reviewed_composition_arguments().await?;
    let baseline = compose_report(arguments.clone()).await?;
    let mut reordered = tx_plan_snapshot();
    reordered.functions.reverse();
    reordered.parameter_links.reverse();
    reordered.parameter_definitions.reverse();
    reordered.criteria_links.reverse();
    reordered.criteria_definitions.reverse();
    assert_eq!(
        compose_report_with_snapshot(arguments.clone(), reordered).await?,
        baseline
    );
    let mut changed = tx_plan_snapshot();
    for definition in &mut changed.parameter_definitions {
        if definition.name == "TX_TARGET_POWER" {
            definition.default_value = Some("99dBm".into());
        }
    }
    let report = compose_report_with_snapshot(arguments.clone(), changed).await?;
    assert_ne!(
        report["input_identities"]["catalog"],
        baseline["input_identities"]["catalog"]
    );
    assert_ne!(report["draft_identity"], baseline["draft_identity"]);
    assert_eq!(report["draft_files"], baseline["draft_files"]);
    let mut unrelated = tx_plan_snapshot();
    for definition in &mut unrelated.parameter_definitions {
        definition.device_name = "UNRELATED".into();
    }
    let report = compose_report_with_snapshot(arguments.clone(), unrelated).await?;
    assert_eq!(
        report["draft_files"],
        arguments["comparison"]["bundle"]["files"]
    );
    assert!(report["blockers"].to_string().contains("catalog"));
    let mut incomplete = arguments.clone();
    incomplete["comparison"]["plan"]["requirements"][0]["test"]["power_target"] =
        serde_json::Value::Null;
    let incomplete = bind_composition_review(incomplete).await?;
    let report = compose_report(incomplete.clone()).await?;
    assert_eq!(
        report["draft_files"],
        incomplete["comparison"]["bundle"]["files"]
    );
    assert_eq!(report["ready_for_review"], false);
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn compose_preserves_literal_values_in_diffs() -> Result<()> {
    for binding in [
        "AuthBlob=custom-credential-08\n",
        "AuthBlob=*V:AUTH-Value#\nValue=custom-credential-08\n",
    ] {
        let mut arguments = reviewed_composition_arguments().await?;
        arguments["comparison"]["bundle"]["files"][5]["text"] =
            format!("; SYNTHETIC FIXTURE ONLY\n[AUTH]\n{binding}").into();
        arguments["station_settings"][4] = serde_json::json!({
            "role":"credential","file":"TEST_SPEC.ini","section":"AUTH","key":"AuthBlob"
        });
        let report = compose_report(bind_composition_review(arguments).await?).await?;
        assert_eq!(report["comparison"]["mandatory"]["matched"], 1);
        assert!(
            report["draft_files"][5]["text"]
                .as_str()
                .is_some_and(|text| text.contains(binding))
        );
        assert!(report["diffs"].to_string().contains("custom-credential-08"));
        assert!(!report["diffs"].to_string().contains("[REDACTED]"));
    }
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn compose_literal_credentials_preserve_hashes_and_invalid_precedence() -> Result<()> {
    for credential in ["256", "invalid", "status"] {
        let mut arguments = reviewed_composition_arguments().await?;
        arguments["comparison"]["bundle"]["files"][2]["text"] =
            arguments["comparison"]["bundle"]["files"][2]["text"]
                .as_str()
                .unwrap_or("")
                .replace("synthetic-secret", credential)
                .into();
        if credential != "256" {
            arguments["comparison"]["bundle"]["files"][0]["text"] = format!("{}[BROKEN]\nBAD=\"DLLWIFI_TEST|TX_MULTI_VERIFICATION|ANT=1|NULL|1|SET_IPLAS_INFO|FAIL\"\n",
                arguments["comparison"]["bundle"]["files"][0]["text"].as_str().unwrap_or("")).into();
        }
        let preview = compose_report(arguments.clone()).await?;
        assert!(
            preview["input_identities"]["base"]
                .as_str()
                .is_some_and(|identity| identity.starts_with("sha256:")),
            "{credential}"
        );
        let report = compose_report(bind_composition_review(arguments).await?).await?;
        assert_eq!(
            report["comparison"]["mandatory"]["matched"], 1,
            "{credential}"
        );
        if credential != "256" {
            assert_eq!(report["status"], "invalid", "{credential}");
            assert_eq!(report["comparison"]["status"], "invalid", "{credential}");
            assert_eq!(
                report["comparison"]["validation"]["status"], "invalid",
                "{credential}"
            );
        }
    }
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn compose_preserves_template_evidence() -> Result<()> {
    let mut arguments = reviewed_composition_arguments().await?;
    arguments["template_pack"]["corrections"][0]["evidence"] = "s".into();
    let report = compose_report(arguments).await?;
    assert_eq!(
        report["template_provenance"]["corrections"][0]["evidence"],
        "s"
    );
    assert!(report.to_string().len() < 100_000);
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn compose_combined_plan_budget_preserves_available_partial_drafts() -> Result<()> {
    let mut arguments = reviewed_composition_arguments().await?;
    let original = arguments["comparison"]["plan"]["requirements"][0].clone();
    arguments["comparison"]["plan"]["requirements"] = (0..128)
        .map(|index| {
            let mut requirement = original.clone();
            requirement["id"] = format!("TX-BUDGET-{index}").into();
            requirement["test"]["frequency"]["value"] = (6115 + index * 20).into();
            requirement
        })
        .collect::<Vec<_>>()
        .into();
    let typed: script_audit_mcp::bundle::compose::ComposeBundleRequest =
        serde_json::from_value(arguments.clone())
            .map_err(|error| script_audit_mcp::Error::Knowledge(error.to_string()))?;
    let initial = serde_json::to_vec(&typed)
        .map_err(|error| script_audit_mcp::Error::Knowledge(error.to_string()))?
        .len();
    let padding = 1_025_000_usize.saturating_sub(initial);
    let mut comments = String::from("; SYNTHETIC FIXTURE ONLY\n");
    for chunk in vec![b'x'; padding].chunks(8000) {
        comments.push(';');
        comments.push_str(&"x".repeat(chunk.len()));
        comments.push('\n');
    }
    arguments["comparison"]["bundle"]["files"][3]["text"] = comments.into();
    let arguments = bind_composition_review(arguments).await?;
    let report = compose_report(arguments.clone()).await?;
    assert_eq!(report["draft_files"].as_array().map(Vec::len), Some(6));
    assert_eq!(
        report["draft_files"][3],
        arguments["comparison"]["bundle"]["files"][3]
    );
    assert!(
        report["limit_links"]
            .as_array()
            .is_some_and(|links| !links.is_empty() && links.len() < 384)
    );
    assert!(report["blockers"].to_string().contains("budget"));
    assert_eq!(report["ready_for_review"], false);
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn compose_review_preserves_typed_reports_and_literal_marker_credentials() -> Result<()> {
    for credential in [
        "[REDACTED]suffix",
        "256",
        "invalid",
        "resolved",
        "reachable",
        "supported",
    ] {
        let mut arguments = reviewed_composition_arguments().await?;
        arguments["comparison"]["bundle"]["files"][2]["text"] =
            arguments["comparison"]["bundle"]["files"][2]["text"]
                .as_str()
                .unwrap_or("")
                .replace("synthetic-secret", credential)
                .into();
        arguments["comparison"]["bundle"]["files"][0]["text"] = format!("{}; Password={credential}\r\n[BROKEN]\nBAD=\"DLLWIFI_TEST|TX_MULTI_VERIFICATION|ANT=1|NULL|1|SET_IPLAS_INFO|FAIL\"\n", arguments["comparison"]["bundle"]["files"][0]["text"].as_str().unwrap_or("")).into();
        let report = compose_report(bind_composition_review(arguments).await?).await?;
        assert!(
            report["diffs"]
                .to_string()
                .contains(&format!("Password={credential}")),
            "{credential}"
        );
        assert_eq!(
            report["template_provenance"]["approval"]["subject_identity"],
            report["input_identities"]["template_pack"],
            "{credential}"
        );
        assert_eq!(
            report["comparison"]["validation"]["layers"]["control_flow"], "invalid",
            "{credential}"
        );
        assert!(
            report["comparison"]["validation"]["execution"]
                .as_array()
                .is_some_and(|execution| execution.iter().any(|row| row["references"]
                    == "resolved"
                    && row["reachability"] == "reachable")),
            "{credential}"
        );
        assert!(
            report["comparison"]["validation"]["execution_edges"]
                .as_array()
                .is_some_and(|edges| edges.iter().any(|edge| edge["certainty"] == "supported")),
            "{credential}"
        );
    }
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn compose_review_expanded_row_budget_preserves_available_base() -> Result<()> {
    let mut arguments = reviewed_composition_arguments().await?;
    let mut main = String::from("; SYNTHETIC FIXTURE ONLY\n[TEST FLOW:Normal]\n; INSERT TX HERE\n");
    main.push_str(&"HOLD=\"HOLD\"\n".repeat(128));
    main.push_str("[HOLD]\n");
    for index in 0..128 {
        main.push_str(&format!(
            "KEEP{index}=\"VOID|VOID|NULL|NULL|1|NEXT|FAIL\"\n"
        ));
    }
    arguments["comparison"]["bundle"]["files"][0]["text"] = main.into();
    arguments["flow_anchor"] = "; INSERT TX HERE\n".into();
    let arguments = bind_composition_review(arguments).await?;
    let report = compose_report(arguments.clone()).await?;
    assert_eq!(
        report["draft_files"],
        arguments["comparison"]["bundle"]["files"]
    );
    assert_eq!(report["diffs"], serde_json::json!([]));
    assert!(report["blockers"].to_string().contains("budget"));
    assert_eq!(report["ready_for_review"], false);
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn compose_large_review_evidence_returns_unchanged_within_bounds() -> Result<()> {
    let mut arguments = reviewed_composition_arguments().await?;
    arguments["template_pack"]["corrections"][0]["evidence"] = "s".repeat(800_000).into();
    let report = compose_report(arguments).await?;
    let evidence = report["template_provenance"]["corrections"][0]["evidence"]
        .as_str()
        .unwrap_or("");
    assert_eq!(evidence, "s".repeat(800_000));
    assert!(report.to_string().len() < 16_777_216);
    assert_eq!(report["ready_for_review"], false);
    Ok(())
}

#[cfg(feature = "mcp")]
fn tx_plan_snapshot() -> Snapshot {
    let mut snapshot = fixture_snapshot();
    snapshot.parameter_definitions.clear();
    snapshot.parameter_links.clear();
    snapshot.criteria_definitions.clear();
    snapshot.criteria_links.clear();
    for (criteria, names) in [
        (
            false,
            vec![
                "BAND",
                "ANT",
                "STANDARD",
                "FREQ",
                "BW",
                "DATA_RATE",
                "TX_TARGET_POWER",
                "FRAME_COUNT",
            ],
        ),
        (true, vec!["POWER", "EVM"]),
    ] {
        for name in names {
            let definition = Definition {
                name: name.into(),
                device_name: "WIFI_TEST".into(),
                kind: "string".into(),
                cardinality: "SINGLE".into(),
                value_pattern: "<value>".into(),
                ..Definition::default()
            };
            let link = Link {
                name: name.into(),
                function_source: "DLL".into(),
                function_name: "TX_MULTI_VERIFICATION".into(),
                device_name: "WIFI_TEST".into(),
                position: None,
                required: true,
            };
            if criteria {
                snapshot.criteria_definitions.push(definition);
                snapshot.criteria_links.push(link);
            } else {
                snapshot.parameter_definitions.push(definition);
                snapshot.parameter_links.push(link);
            }
        }
    }
    snapshot
}

#[cfg(feature = "mcp")]
async fn call_plan(arguments: serde_json::Value) -> Result<rmcp::model::CallToolResult> {
    struct TxCatalog;
    impl script_audit_mcp::Catalog for TxCatalog {
        fn snapshot(&self) -> Result<Snapshot> {
            let mut snapshot = tx_plan_snapshot();
            snapshot.functions.push(Function {
                source: "DLL".into(),
                interface: "WIFI_TEST".into(),
                name: "RX_VERIFY_PER".into(),
                convention: Some(2),
                ..Function::default()
            });
            for (criteria, names) in [
                (
                    false,
                    vec![
                        "BAND",
                        "ANT",
                        "STANDARD",
                        "FREQ",
                        "BW",
                        "DATA_RATE",
                        "RX_TARGET_POWER",
                        "FRAME_COUNT",
                    ],
                ),
                (true, vec!["PER", "RSSI"]),
            ] {
                for name in names {
                    let definition = Definition {
                        name: name.into(),
                        device_name: "WIFI_TEST".into(),
                        kind: "string".into(),
                        cardinality: "SINGLE".into(),
                        value_pattern: "<value>".into(),
                        ..Definition::default()
                    };
                    let link = Link {
                        name: name.into(),
                        function_source: "DLL".into(),
                        function_name: "RX_VERIFY_PER".into(),
                        device_name: "WIFI_TEST".into(),
                        required: name != "RSSI",
                        position: None,
                    };
                    if criteria {
                        if !snapshot
                            .criteria_definitions
                            .iter()
                            .any(|existing| existing.name == name)
                        {
                            snapshot.criteria_definitions.push(definition);
                        }
                        snapshot.criteria_links.push(link);
                    } else {
                        if !snapshot
                            .parameter_definitions
                            .iter()
                            .any(|existing| existing.name == name)
                        {
                            snapshot.parameter_definitions.push(definition);
                        }
                        snapshot.parameter_links.push(link);
                    }
                }
            }
            snapshot.functions.push(Function {
                source: "DLL".into(),
                interface: "WIFI_TEST".into(),
                name: "BRCM_RSSI_CALIBRATION".into(),
                convention: Some(2),
                ..Function::default()
            });
            for links in [&mut snapshot.parameter_links, &mut snapshot.criteria_links] {
                let calibration: Vec<_> = links
                    .iter()
                    .filter(|link| link.function_name == "RX_VERIFY_PER")
                    .cloned()
                    .map(|mut link| {
                        link.function_name = "BRCM_RSSI_CALIBRATION".into();
                        link.required = false;
                        link
                    })
                    .collect();
                links.extend(calibration);
            }
            add_bluetooth_catalog(&mut snapshot);
            snapshot.parameter_definitions.push(Definition {
                name: "SESSION_PAYLOAD".into(),
                device_name: "SSH".into(),
                kind: "string".into(),
                cardinality: "SINGLE".into(),
                value_pattern: "<session>@<payload>".into(),
                ..Definition::default()
            });
            snapshot.parameter_links.push(Link {
                name: "SESSION_PAYLOAD".into(),
                function_source: "BUILT-IN".into(),
                function_name: "OPEN".into(),
                device_name: "SSH".into(),
                required: true,
                position: None,
            });
            Ok(snapshot)
        }
    }
    let request = serde_json::from_value(arguments)
        .map_err(|error| script_audit_mcp::Error::Knowledge(error.to_string()))?;
    script_audit_mcp::mcp::McpServer::new(std::sync::Arc::new(TxCatalog))
        .compare_plan_to_bundle(rmcp::handler::server::wrapper::Parameters(request))
        .await
        .map_err(|error| script_audit_mcp::Error::Knowledge(error.to_string()))
}

#[cfg(feature = "mcp")]
fn add_bluetooth_catalog(snapshot: &mut Snapshot) {
    for (function, parameters, criteria) in [
        (
            "TX_MULTI_VERIFY",
            vec!["ANT", "FREQ", "TX_TARGET_POWER"],
            vec!["POWER", "FREQ_ERROR_KHZ"],
        ),
        (
            "RX_VERIFY_PER",
            vec!["ANT", "FREQ", "RX_TARGET_POWER", "FRAME_COUNT"],
            vec!["PER"],
        ),
        ("DUT_INSERT", vec!["TECH", "DUT_NAME", "DUT_CASE"], vec![]),
    ] {
        snapshot.functions.push(Function {
            source: "DLL".into(),
            interface: "IOT".into(),
            name: function.into(),
            convention: Some(2),
            ..Function::default()
        });
        for (criteria, names) in [(false, parameters), (true, criteria)] {
            let (definitions, links) = if criteria {
                (
                    &mut snapshot.criteria_definitions,
                    &mut snapshot.criteria_links,
                )
            } else {
                (
                    &mut snapshot.parameter_definitions,
                    &mut snapshot.parameter_links,
                )
            };
            for name in names {
                if !definitions
                    .iter()
                    .any(|existing| existing.name == name && existing.device_name == "IOT")
                {
                    definitions.push(Definition {
                        name: name.into(),
                        device_name: "IOT".into(),
                        kind: "string".into(),
                        cardinality: "SINGLE".into(),
                        value_pattern: "<value>".into(),
                        ..Definition::default()
                    });
                }
                links.push(Link {
                    name: name.into(),
                    function_source: "DLL".into(),
                    function_name: function.into(),
                    device_name: "IOT".into(),
                    required: true,
                    position: None,
                });
            }
        }
    }
}

#[cfg(feature = "mcp")]
fn bluetooth_plan_arguments() -> serde_json::Value {
    serde_json::json!({
        "bundle": bundle_arguments(concat!(
            "[TEST FLOW:Normal]\nRUN=\"RUN\"\n[RUN]\n",
            "BT_SETUP=\"DLLIOT|DUT_INSERT|TECH=BT&DUT_NAME=fixture&DUT_CASE=fixture|NULL|20000|NEXT|FAIL\"\n",
            "BT_TX_LOW=\"DLLIOT|TX_MULTI_VERIFY|ANT=1&FREQ=2404&TX_TARGET_POWER=20|POWER=-3~1&FREQ_ERROR_KHZ=-150~150|100000|NEXT|FAIL\"\n",
            "BT_TX_HIGH=\"DLLIOT|TX_MULTI_VERIFY|ANT=1&FREQ=2480&TX_TARGET_POWER=20|POWER=-3~1&FREQ_ERROR_KHZ=-150~150|100000|QUIT|FAIL\"\n"
        )),
        "flow_variant":"normal",
        "plan":{
            "controlling_source":"plan", "station":"HH5K Wireless Test_2",
            "sources":[{"id":"plan","revision":"3.8","kind":"test_plan","approved":true}],
            "requirements":[{
                "id":"BT-TX-2404", "applicability":"mandatory", "depends_on":["BT-SETUP"],
                "provenance":[{"source_id":"plan","revision":"3.8","location":"section 6.5, Bluetooth setup/result table","excerpt":"2404 MHz; TX 20 dBm, -3/+1 dB; frequency offset +/-150 kHz"}],
                "test":{
                    "technology":"bluetooth", "purpose":"tx",
                    "frequency":{"value":2404,"unit":"MHz"},
                    "chains":{"kind":"bitmask","value":1},
                    "power_target":{"value":20,"unit":"dBm"},
                    "power_tolerance":{"lower":-3,"upper":1,"unit":"dB"},
                    "frequency_offset":{"lower":-150,"upper":150,"unit":"kHz"}
                }
            },{
                "id":"BT-TX-2480", "applicability":"mandatory", "depends_on":["BT-SETUP"],
                "provenance":[{"source_id":"plan","revision":"3.8","location":"section 6.5, Bluetooth setup/result table","excerpt":"2480 MHz; TX 20 dBm, -3/+1 dB; frequency offset +/-150 kHz"}],
                "test":{
                    "technology":"bluetooth", "purpose":"tx",
                    "frequency":{"value":2480,"unit":"MHz"},
                    "chains":{"kind":"bitmask","value":1},
                    "power_target":{"value":20,"unit":"dBm"},
                    "power_tolerance":{"lower":-3,"upper":1,"unit":"dB"},
                    "frequency_offset":{"lower":-150,"upper":150,"unit":"kHz"}
                }
            },{
                "id":"BT-SETUP", "applicability":"mandatory",
                "provenance":[{"source_id":"plan","revision":"3.8","location":"section 6.5, Bluetooth setup","excerpt":"Bluetooth setup before measurement; synthetic station payload"}],
                "test":{
                    "technology":"bluetooth", "purpose":"setup",
                    "procedure":{"device":"DLLIOT","function":"DUT_INSERT","parameters":"TECH=BT&DUT_NAME=fixture&DUT_CASE=fixture","criteria":"NULL"}
                }
            }]
        }
    })
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn plan_bluetooth_tx_matches_independent_frequency_power_and_offset_requirements()
-> Result<()> {
    let arguments = bluetooth_plan_arguments();
    let report = plan_report(arguments.clone()).await?;
    assert_eq!(report["status"], "valid", "{report}");
    assert_eq!(
        report["mandatory"],
        serde_json::json!({"total":3,"matched":3})
    );
    assert_eq!(report["coverage"][0]["evidence"][0]["row"], "BT_TX_LOW");
    assert_eq!(report["coverage"][1]["evidence"][0]["row"], "BT_TX_HIGH");
    assert_eq!(
        report["coverage"][0]["provenance"],
        arguments["plan"]["requirements"][0]["provenance"]
    );
    assert_eq!(report["validation"]["hardware_verification"], "unchecked");
    Ok(())
}

#[cfg(feature = "mcp")]
fn bluetooth_rx_arguments() -> serde_json::Value {
    use serde_json::json;
    let mut arguments = bluetooth_plan_arguments();
    replace_plan_script(&mut arguments, "100000|QUIT|FAIL", "100000|NEXT|FAIL");
    let text = arguments["bundle"]["files"][0]["text"]
        .as_str()
        .unwrap_or_default();
    arguments["bundle"]["files"][0]["text"] = json!(format!(
        "{text}{}",
        concat!(
            "BT_RX_LOW=\"DLLIOT|RX_VERIFY_PER|ANT=1&FREQ=2404&RX_TARGET_POWER=-87&FRAME_COUNT=500|PER=<30.8%|100000|NEXT|FAIL\"\n",
            "BT_RX_HIGH=\"DLLIOT|RX_VERIFY_PER|ANT=1&FREQ=2480&RX_TARGET_POWER=-87&FRAME_COUNT=500|PER=<30.8%|100000|QUIT|FAIL\"\n"
        )
    ));
    for requirement in [
        json!({
            "id":"BT-RX-2404", "applicability":"mandatory", "depends_on":["BT-SETUP"],
            "provenance":[{"source_id":"plan","revision":"3.8","location":"section 6.5, Bluetooth setup/result table","excerpt":"2404 MHz; RX -87 dBm, 500 packets; PER strictly below 30.8%"}],
            "test":{
                "technology":"bluetooth", "purpose":"rx", "frequency":{"value":2404,"unit":"MHz"},
                "chains":{"kind":"bitmask","value":1}, "input_level":{"value":-87,"unit":"dBm"},
                "packet_count":500, "per":{"operator":"lt","threshold":{"value":30.8,"unit":"%"}}
            }
        }),
        json!({
            "id":"BT-RX-2480", "applicability":"mandatory", "depends_on":["BT-SETUP"],
            "provenance":[{"source_id":"plan","revision":"3.8","location":"section 6.5, Bluetooth setup/result table","excerpt":"2480 MHz; RX -87 dBm, 500 packets; PER strictly below 30.8%"}],
            "test":{
                "technology":"bluetooth", "purpose":"rx", "frequency":{"value":2480,"unit":"MHz"},
                "chains":{"kind":"bitmask","value":1}, "input_level":{"value":-87,"unit":"dBm"},
                "packet_count":500, "per":{"operator":"lt","threshold":{"value":30.8,"unit":"%"}}
            }
        }),
    ] {
        if let Some(requirements) = arguments["plan"]["requirements"].as_array_mut() {
            requirements.push(requirement);
        }
    }
    arguments
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn plan_bluetooth_rx_is_independent_and_missing_rx_is_not_replaced_by_tx_or_wifi()
-> Result<()> {
    let arguments = bluetooth_rx_arguments();
    let report = plan_report(arguments.clone()).await?;
    assert_eq!(report["status"], "valid", "{report}");
    assert_eq!(
        report["mandatory"],
        serde_json::json!({"total":5,"matched":5})
    );
    assert_eq!(report["coverage"][3]["evidence"][0]["row"], "BT_RX_LOW");
    assert_eq!(report["coverage"][4]["evidence"][0]["row"], "BT_RX_HIGH");
    let mut missing = arguments;
    replace_plan_script(&mut missing, "BT_RX_LOW=", ";BT_RX_LOW=");
    replace_plan_script(&mut missing, "BT_RX_HIGH=", ";BT_RX_HIGH=");
    let report = plan_report(missing).await?;
    assert_eq!(report["coverage"][3]["status"], "missing", "{report}");
    assert_eq!(report["coverage"][4]["status"], "missing", "{report}");
    assert_eq!(report["ready_for_review"], false);
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn plan_bluetooth_tx_preserves_power_offset_frequency_and_unit_boundaries() -> Result<()> {
    for (from, to, expected) in [
        ("TX_TARGET_POWER=20", "TX_TARGET_POWER=19.9", "conflicting"),
        ("TX_TARGET_POWER=20", "TX_TARGET_POWER=20.1", "conflicting"),
        ("TX_TARGET_POWER=20", "TX_TARGET_POWER=20dBm", "matched"),
        ("TX_TARGET_POWER=20", "TX_TARGET_POWER=20dB", "unknown"),
        ("POWER=-3~1", "POWER=-2.9~1", "conflicting"),
        ("POWER=-3~1", "POWER=-3.1~1", "conflicting"),
        ("POWER=-3~1", "POWER=-3~0.9", "conflicting"),
        ("POWER=-3~1", "POWER=-3~1.1", "conflicting"),
        ("POWER=-3~1", "POWER=-3~1dB", "matched"),
        ("POWER=-3~1", "POWER=-3~1dBm", "unknown"),
        (
            "FREQ_ERROR_KHZ=-150~150",
            "FREQ_ERROR_KHZ=-149.9~150",
            "conflicting",
        ),
        (
            "FREQ_ERROR_KHZ=-150~150",
            "FREQ_ERROR_KHZ=-150.1~150",
            "conflicting",
        ),
        (
            "FREQ_ERROR_KHZ=-150~150",
            "FREQ_ERROR_KHZ=-150~149.9",
            "conflicting",
        ),
        (
            "FREQ_ERROR_KHZ=-150~150",
            "FREQ_ERROR_KHZ=-150~150.1",
            "conflicting",
        ),
        (
            "FREQ_ERROR_KHZ=-150~150",
            "FREQ_ERROR_KHZ=-150~150kHz",
            "matched",
        ),
        (
            "FREQ_ERROR_KHZ=-150~150",
            "FREQ_ERROR_KHZ=-150~150MHz",
            "unknown",
        ),
        ("FREQ=2404", "FREQ=2402", "conflicting"),
        ("FREQ=2404", "FREQ=2404MHz", "matched"),
        ("FREQ=2404", "FREQ=2404kHz", "unknown"),
        ("ANT=1", "ANT=2", "conflicting"),
    ] {
        let mut arguments = bluetooth_plan_arguments();
        replace_plan_script(&mut arguments, "BT_TX_HIGH=", ";BT_TX_HIGH=");
        if let Some(requirements) = arguments["plan"]["requirements"].as_array_mut() {
            requirements.remove(1);
        }
        replace_plan_script(&mut arguments, from, to);
        let report = plan_report(arguments).await?;
        assert_eq!(
            report["coverage"][0]["status"], expected,
            "{from} -> {to}: {report}"
        );
        assert_eq!(
            report["ready_for_review"],
            expected == "matched",
            "{report}"
        );
    }
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn plan_bluetooth_rx_preserves_strict_per_exact_counts_and_input_units() -> Result<()> {
    for (from, to, expected) in [
        ("FRAME_COUNT=500", "FRAME_COUNT=499", "conflicting"),
        ("FRAME_COUNT=500", "FRAME_COUNT=501", "conflicting"),
        (
            "RX_TARGET_POWER=-87",
            "RX_TARGET_POWER=-87.1",
            "conflicting",
        ),
        (
            "RX_TARGET_POWER=-87",
            "RX_TARGET_POWER=-86.9",
            "conflicting",
        ),
        ("RX_TARGET_POWER=-87", "RX_TARGET_POWER=-87dBm", "matched"),
        ("RX_TARGET_POWER=-87", "RX_TARGET_POWER=-87dB", "unknown"),
        ("PER=<30.8%", "PER=<30.7%", "conflicting"),
        ("PER=<30.8%", "PER=<30.9%", "conflicting"),
        ("PER=<30.8%", "PER=>30.8%", "conflicting"),
        ("PER=<30.8%", "PER=30.8%", "unknown"),
        ("PER=<30.8%", "PER=<=30.8%", "unknown"),
        ("PER=<30.8%", "PER=<30.8dB", "unknown"),
        ("PER=<30.8%", "PER=<0.308", "unknown"),
        (
            "DLLIOT|RX_VERIFY_PER",
            "DLLIOT#UNPROVEN|RX_VERIFY_PER",
            "unknown",
        ),
    ] {
        let mut arguments = bluetooth_rx_arguments();
        replace_plan_script(&mut arguments, "BT_RX_HIGH=", ";BT_RX_HIGH=");
        if let Some(requirements) = arguments["plan"]["requirements"].as_array_mut() {
            requirements.remove(4);
        }
        replace_plan_script(&mut arguments, from, to);
        let report = plan_report(arguments).await?;
        assert_eq!(
            report["coverage"][3]["status"], expected,
            "{from} -> {to}: {report}"
        );
        assert_eq!(
            report["ready_for_review"],
            expected == "matched",
            "{report}"
        );
    }
    for operator in ["le", "eq"] {
        let mut arguments = bluetooth_rx_arguments();
        arguments["plan"]["requirements"][3]["test"]["per"]["operator"] =
            serde_json::json!(operator);
        let report = plan_report(arguments).await?;
        assert_eq!(report["coverage"][3]["status"], "conflicting", "{report}");
        assert_eq!(report["ready_for_review"], false);
    }
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn plan_bluetooth_requires_sourced_successful_setup_and_never_borrows_wifi() -> Result<()> {
    for (from, to, setup, measurement) in [
        ("BT_SETUP=", ";BT_SETUP=", "missing", "conflicting"),
        ("TECH=BT", "TECH=ZIGBEE", "conflicting", "conflicting"),
        (
            "20000|NEXT|FAIL",
            "20000|NEXT|BT_TX_LOW",
            "matched",
            "conflicting",
        ),
        ("TECH=BT", "TECH=*E:Radio-Mode#", "unknown", "unknown"),
    ] {
        let mut arguments = bluetooth_plan_arguments();
        replace_plan_script(&mut arguments, from, to);
        let report = plan_report(arguments).await?;
        assert_eq!(
            report["coverage"][2]["status"], setup,
            "{from} -> {to}: {report}"
        );
        assert_eq!(
            report["coverage"][0]["status"], measurement,
            "{from} -> {to}: {report}"
        );
        assert_eq!(report["ready_for_review"], false);
    }
    let mut arguments = bluetooth_plan_arguments();
    arguments["plan"]["requirements"][0]["depends_on"] = serde_json::json!([]);
    let report = plan_report(arguments).await?;
    assert_eq!(report["coverage"][0]["status"], "unknown", "{report}");
    let mut arguments = bluetooth_rx_arguments();
    arguments["bundle"] = tx_plan_arguments()["bundle"].clone();
    let report = plan_report(arguments).await?;
    for index in [0, 1, 3, 4] {
        assert_eq!(report["coverage"][index]["status"], "missing", "{report}");
    }
    assert_eq!(report["mandatory"]["matched"], 0);
    assert_eq!(report["additional"][0]["row"], "OFDM6");
    Ok(())
}

#[cfg(feature = "mcp")]
fn bluetooth_conflict_arguments() -> serde_json::Value {
    use serde_json::json;
    let mut arguments = bluetooth_plan_arguments();
    let low = arguments["plan"]["requirements"][0]["test"].clone();
    let high = arguments["plan"]["requirements"][1]["test"].clone();
    let mut channel_zero = low.clone();
    channel_zero["frequency"] = json!(null);
    channel_zero["channel"] = json!(0);
    let mut channel_seventy_eight = high.clone();
    channel_seventy_eight["frequency"] = json!(null);
    channel_seventy_eight["channel"] = json!(78);
    arguments["plan"]["conflicts"] = json!([
        {"id":"BT-low-channel-frequency", "requirement_id":"BT-TX-2404", "kind":"within_source", "statements":[
            {"provenance":{"source_id":"plan","revision":"3.8","location":"section 6.5, Bluetooth success matrix","excerpt":"CH0"},"test":channel_zero},
            {"provenance":{"source_id":"plan","revision":"3.8","location":"section 6.5, Bluetooth setup/result table","excerpt":"2404 MHz"},"test":low}
        ]},
        {"id":"BT-high-channel-frequency", "requirement_id":"BT-TX-2480", "kind":"within_source", "statements":[
            {"provenance":{"source_id":"plan","revision":"3.8","location":"section 6.5, Bluetooth success matrix","excerpt":"CH78"},"test":channel_seventy_eight},
            {"provenance":{"source_id":"plan","revision":"3.8","location":"section 6.5, Bluetooth setup/result table","excerpt":"2480 MHz"},"test":high}
        ]},
        {"id":"BT-incorrect-cross-reference", "requirement_id":"BT-TX-2404", "kind":"within_source", "statements":[
            {"provenance":{"source_id":"plan","revision":"3.8","location":"section 6.5, Bluetooth success matrix cross-reference","excerpt":"The success-matrix reference points to another section/table; intended target unresolved."},"test":low},
            {"provenance":{"source_id":"plan","revision":"3.8","location":"section 6.5, Bluetooth setup/result table","excerpt":"Bluetooth result and setup statements; cross-reference not approved."},"test":low}
        ]}
    ]);
    arguments
}

#[cfg(feature = "mcp")]
fn bluetooth_exception(
    arguments: &serde_json::Value,
    conflict: usize,
    requirement: usize,
) -> serde_json::Value {
    serde_json::json!({
        "id":format!("synthetic-BT-approval-{conflict}"),
        "conflict_id":arguments["plan"]["conflicts"][conflict]["id"],
        "requirement_id":arguments["plan"]["requirements"][requirement]["id"],
        "station":"HH5K Wireless Test_2", "source_revisions":{"plan":"3.8"},
        "decision":arguments["plan"]["requirements"][requirement]["test"],
        "rationale":"Synthetic reviewer chooses only the identified statement/reference conflict.",
        "approver":"fixture-reviewer", "approval_evidence":"fixture approval; not real station authorization"
    })
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn plan_bluetooth_preserves_channels_frequencies_and_bad_cross_references_without_precedence()
-> Result<()> {
    let arguments = bluetooth_conflict_arguments();
    let report = plan_report(arguments.clone()).await?;
    assert_eq!(report["status"], "invalid", "{report}");
    assert_eq!(report["coverage"][0]["status"], "conflicting");
    assert_eq!(report["coverage"][1]["status"], "conflicting");
    for index in 0..3 {
        assert_eq!(
            report["conflicts"][index]["resolved_by"],
            serde_json::Value::Null
        );
        for field in ["id", "kind", "requirement_id"] {
            assert_eq!(
                report["conflicts"][index]["conflict"][field],
                arguments["plan"]["conflicts"][index][field]
            );
        }
        for statement in 0..2 {
            assert_eq!(
                report["conflicts"][index]["conflict"]["statements"][statement]["provenance"],
                arguments["plan"]["conflicts"][index]["statements"][statement]["provenance"]
            );
        }
    }
    assert_eq!(
        report["conflicts"][0]["conflict"]["statements"][0]["test"]["channel"],
        0
    );
    assert_eq!(
        report["conflicts"][1]["conflict"]["statements"][0]["test"]["channel"],
        78
    );
    assert_eq!(
        report["conflicts"][0]["conflict"]["statements"][1]["test"]["frequency"]["value"].as_f64(),
        Some(2404.0)
    );
    assert_eq!(
        report["conflicts"][1]["conflict"]["statements"][1]["test"]["frequency"]["value"].as_f64(),
        Some(2480.0)
    );
    assert_eq!(report["ready_for_review"], false);
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn plan_bluetooth_exceptions_clear_only_current_identified_conflicts_with_evidence()
-> Result<()> {
    use serde_json::json;
    let original = bluetooth_conflict_arguments();
    for (key, value) in [
        ("approval_evidence", json!("")),
        ("rationale", json!("")),
        ("approver", json!("")),
        ("source_revisions", json!({"plan":"3.7"})),
        ("conflict_id", json!("unrelated-conflict")),
        ("requirement_id", json!("BT-TX-2480")),
        ("station", json!("other station")),
    ] {
        let mut arguments = original.clone();
        let mut exception = bluetooth_exception(&arguments, 0, 0);
        exception[key] = value;
        arguments["plan"]["exceptions"] = json!([exception]);
        let report = plan_report(arguments).await?;
        assert_eq!(
            report["conflicts"][0]["resolved_by"],
            serde_json::Value::Null,
            "{key}: {report}"
        );
        assert_eq!(report["ready_for_review"], false);
        assert!(
            report["blockers"]
                .as_array()
                .is_some_and(|items| items.iter().any(|item| item
                    .as_str()
                    .is_some_and(|text| text.contains("exception is unrelated")))),
            "{report}"
        );
    }
    let mut arguments = original;
    let low = bluetooth_exception(&arguments, 0, 0);
    arguments["plan"]["exceptions"] = json!([low]);
    let report = plan_report(arguments.clone()).await?;
    assert_eq!(
        report["conflicts"][0]["resolved_by"],
        "synthetic-BT-approval-0"
    );
    assert_eq!(
        report["conflicts"][1]["resolved_by"],
        serde_json::Value::Null
    );
    assert_eq!(
        report["conflicts"][2]["resolved_by"],
        serde_json::Value::Null
    );
    assert_eq!(report["coverage"][0]["status"], "conflicting");
    assert_eq!(report["ready_for_review"], false);
    let high = bluetooth_exception(&arguments, 1, 1);
    let reference = bluetooth_exception(&arguments, 2, 0);
    arguments["plan"]["exceptions"] = json!([low, high, reference]);
    let report = plan_report(arguments).await?;
    assert_eq!(report["status"], "valid", "{report}");
    assert_eq!(
        report["conflicts"][2]["resolved_by"],
        "synthetic-BT-approval-2"
    );
    assert_eq!(report["validation"]["hardware_verification"], "unchecked");
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn plan_bluetooth_channel_decisions_are_explicit_not_automatic_conversion() -> Result<()> {
    use serde_json::json;
    let mut arguments = bluetooth_conflict_arguments();
    let frequency_decision = bluetooth_exception(&arguments, 0, 0);
    arguments["plan"]["requirements"][0]["test"] =
        arguments["plan"]["conflicts"][0]["statements"][0]["test"].clone();
    let report = plan_report(arguments.clone()).await?;
    assert_eq!(report["coverage"][0]["status"], "conflicting");
    if let Some(conflicts) = arguments["plan"]["conflicts"].as_array_mut() {
        conflicts.truncate(1);
    }
    arguments["plan"]["exceptions"] = json!([frequency_decision]);
    let report = plan_report(arguments.clone()).await?;
    assert_eq!(report["coverage"][0]["status"], "matched", "{report}");
    assert_eq!(
        report["coverage"][0]["test"]["frequency"]["value"].as_f64(),
        Some(2404.0)
    );
    assert_eq!(
        report["coverage"][0]["test"]["channel"],
        serde_json::Value::Null
    );
    arguments["plan"]["exceptions"][0]["decision"]["frequency"]["value"] = json!(2402);
    let report = plan_report(arguments).await?;
    assert_eq!(
        report["conflicts"][0]["resolved_by"],
        serde_json::Value::Null
    );
    assert_eq!(report["ready_for_review"], false);
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn plan_bluetooth_does_not_reuse_a_setup_after_radio_reselection() -> Result<()> {
    use serde_json::json;
    for identity in [
        "DLLIOT|DUT_INSERT",
        "DLLIOT|dut_insert",
        "DLLiot|DUT_INSERT",
    ] {
        for via_macro in [false, true] {
            let mut arguments = bluetooth_plan_arguments();
            if via_macro {
                replace_plan_script(
                    &mut arguments,
                    "BT_TX_LOW=",
                    concat!(
                        "OTHER_RADIO=\"MACRO|SELECT_OTHER|TECH=ZIGBEE|NULL|20000|NEXT|FAIL\"\n",
                        "BT_TX_LOW="
                    ),
                );
                if let Some(files) = arguments["bundle"]["files"].as_array_mut() {
                    files.push(json!({"name":"MACRO_LIST.ini","text":format!(
                        "[SELECT_OTHER]\nCHANGE=\"{identity}|TECH=*V:Macro-Param_TECH#&DUT_NAME=fixture&DUT_CASE=fixture|NULL|20000|QUIT|FAIL\"\n"
                    )}));
                }
            } else {
                replace_plan_script(
                    &mut arguments,
                    "BT_TX_LOW=",
                    &format!(
                        "OTHER_RADIO=\"{identity}|TECH=ZIGBEE&DUT_NAME=fixture&DUT_CASE=fixture|NULL|20000|NEXT|FAIL\"\nBT_TX_LOW="
                    ),
                );
            }
            let report = plan_report(arguments).await?;
            assert_eq!(
                report["coverage"][0]["status"], "unknown",
                "{identity}, macro={via_macro}: {report}"
            );
            assert_eq!(report["coverage"][1]["status"], "unknown", "{report}");
            assert_eq!(report["ready_for_review"], false);
        }
    }
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn plan_bluetooth_resolves_supplied_specs_but_keeps_runtime_bindings_unchecked() -> Result<()>
{
    use serde_json::json;
    let mut arguments = bluetooth_plan_arguments();
    replace_plan_script(
        &mut arguments,
        "POWER=-3~1&FREQ_ERROR_KHZ=-150~150",
        "*V:BT_TX_SPEC#",
    );
    if let Some(files) = arguments["bundle"]["files"].as_array_mut() {
        files.push(json!({"name":"TEST_SPEC.ini","text":"[BT_TX_SPEC]\nPOWER=-3~1\nFREQ_ERROR_KHZ=-150~150\n"}));
    }
    let report = plan_report(arguments.clone()).await?;
    assert_eq!(report["status"], "valid", "{report}");
    assert_eq!(
        report["validation"]["source_files"],
        arguments["bundle"]["files"]
    );
    for (from, to, reference, value, rx) in [
        (
            "FREQ=2404",
            "FREQ=*E:BT-Frequency#",
            "*E:BT-Frequency#",
            "2404",
            false,
        ),
        (
            "TX_TARGET_POWER=20",
            "TX_TARGET_POWER=*E:BT-Power#",
            "*E:BT-Power#",
            "20",
            false,
        ),
        (
            "FREQ_ERROR_KHZ=-150~150",
            "FREQ_ERROR_KHZ=*E:BT-Offset#",
            "*E:BT-Offset#",
            "-150~150",
            false,
        ),
        (
            "RX_TARGET_POWER=-87",
            "RX_TARGET_POWER=*E:BT-Input#",
            "*E:BT-Input#",
            "-87",
            true,
        ),
        (
            "FRAME_COUNT=500",
            "FRAME_COUNT=*E:BT-Count#",
            "*E:BT-Count#",
            "500",
            true,
        ),
        ("PER=<30.8%", "PER=*E:BT-PER#", "*E:BT-PER#", "<30.8%", true),
    ] {
        let mut arguments = if rx {
            bluetooth_rx_arguments()
        } else {
            bluetooth_plan_arguments()
        };
        replace_plan_script(
            &mut arguments,
            if rx { "BT_RX_HIGH=" } else { "BT_TX_HIGH=" },
            if rx { ";BT_RX_HIGH=" } else { ";BT_TX_HIGH=" },
        );
        if let Some(requirements) = arguments["plan"]["requirements"].as_array_mut() {
            requirements.remove(if rx { 4 } else { 1 });
        }
        replace_plan_script(&mut arguments, from, to);
        arguments["bundle"]["runtime_bindings"] = json!([{"reference":reference,"value":value}]);
        let report = plan_report(arguments).await?;
        assert_eq!(
            report["coverage"][if rx { 3 } else { 0 }]["status"],
            "unknown",
            "{from}: {report}"
        );
        assert_eq!(report["ready_for_review"], false);
        assert_eq!(report["validation"]["runtime_verification"], "unchecked");
    }
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn plan_bluetooth_reports_additional_rows_and_excludes_dead_measurements() -> Result<()> {
    use serde_json::json;
    let mut arguments = bluetooth_plan_arguments();
    replace_plan_script(&mut arguments, "100000|QUIT|FAIL", "100000|NEXT|FAIL");
    let text = arguments["bundle"]["files"][0]["text"]
        .as_str()
        .unwrap_or_default();
    arguments["bundle"]["files"][0]["text"] = json!(format!(
        "{text}{}",
        "EXTRA_BT=\"DLLIOT|TX_MULTI_VERIFY|ANT=1&FREQ=2440&TX_TARGET_POWER=20|POWER=-3~1&FREQ_ERROR_KHZ=-150~150|100000|QUIT|FAIL\"\n"
    ));
    let report = plan_report(arguments).await?;
    assert_eq!(report["mandatory"], json!({"total":3,"matched":3}));
    assert_eq!(report["additional"].as_array().map(Vec::len), Some(1));
    assert_eq!(report["additional"][0]["row"], "EXTRA_BT");
    let mut arguments = bluetooth_plan_arguments();
    replace_plan_script(&mut arguments, "20000|NEXT|FAIL", "20000|QUIT|FAIL");
    let report = plan_report(arguments).await?;
    assert_eq!(report["coverage"][0]["status"], "missing", "{report}");
    assert_eq!(report["coverage"][1]["status"], "missing", "{report}");
    assert_eq!(report["additional"], json!([]));
    assert_eq!(report["ready_for_review"], false);
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn plan_bluetooth_never_ignores_unaudited_dimensions_or_erases_offset_in_exceptions()
-> Result<()> {
    use serde_json::json;
    for (field, value) in [
        ("channel", json!(0)),
        ("bandwidth", json!({"value":2,"unit":"MHz"})),
        ("standard", json!("unreviewed")),
        ("rate", json!("unreviewed")),
        (
            "evm",
            json!({"operator":"lt","threshold":{"value":-35,"unit":"dB"}}),
        ),
    ] {
        let mut arguments = bluetooth_plan_arguments();
        replace_plan_script(&mut arguments, "BT_TX_HIGH=", ";BT_TX_HIGH=");
        if let Some(requirements) = arguments["plan"]["requirements"].as_array_mut() {
            requirements.remove(1);
        }
        arguments["plan"]["requirements"][0]["test"][field] = value;
        let report = plan_report(arguments).await?;
        assert_eq!(
            report["coverage"][0]["status"], "unknown",
            "{field}: {report}"
        );
        assert_eq!(report["ready_for_review"], false);
    }
    let mut arguments = bluetooth_conflict_arguments();
    let mut exception = bluetooth_exception(&arguments, 0, 0);
    exception["decision"]["frequency_offset"] = json!(null);
    arguments["plan"]["exceptions"] = json!([exception]);
    let report = plan_report(arguments).await?;
    assert_eq!(
        report["conflicts"][0]["resolved_by"],
        serde_json::Value::Null
    );
    assert_eq!(report["ready_for_review"], false);
    let mut arguments = bluetooth_plan_arguments();
    arguments["plan"]["requirements"][0]["test"]["frequency_offset"]["unit"] =
        json!("x".repeat(257));
    assert_eq!(call_plan(arguments).await?.is_error, Some(true));
    Ok(())
}

#[cfg(feature = "mcp")]
fn rx_plan_arguments() -> serde_json::Value {
    use serde_json::json;
    let mut arguments = tx_plan_arguments();
    arguments["bundle"] = bundle_arguments(concat!(
        "[TEST FLOW:Normal]\nRUN=\"RUN\"\n[RUN]\n",
        "RX=\"DLLWIFI_TEST|RX_VERIFY_PER|BAND=6G&ANT=1,2,4,8&STANDARD=11BE&FREQ=6105&BW=320&DATA_RATE=MCS7&RX_TARGET_POWER=-60dBm&FRAME_COUNT=500|PER=<10%&RSSI=6dB|1|QUIT|FAIL\"\n"
    ));
    arguments["plan"]["requirements"][0] = json!({
        "id":"RX-MCS7", "applicability":"mandatory",
        "provenance":[{"source_id":"plan","revision":"3.8","location":"section 6.5, RX fixture","excerpt":"500 packets; PER strictly below 10%; RSSI +/-6 dB"}],
        "test":{
            "technology":"wifi", "purpose":"rx", "band":"6G", "standard":"11BE",
            "frequency":{"value":6105,"unit":"MHz"}, "bandwidth":{"value":320,"unit":"MHz"},
            "rate":"MCS7", "chains":{"kind":"per_chain","value":[1,2,4,8]},
            "input_level":{"value":-60,"unit":"dBm"}, "packet_count":500,
            "per":{"operator":"lt","threshold":{"value":10,"unit":"%"}},
            "rssi_tolerance":{"lower":-6,"upper":6,"unit":"dB"}
        }
    });
    arguments
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn plan_rx_matches_sourced_limits_through_public_tool() -> Result<()> {
    let arguments = rx_plan_arguments();
    let report = plan_report(arguments.clone()).await?;
    assert_eq!(report["coverage"][0]["status"], "matched", "{report}");
    assert_eq!(report["status"], "valid", "{report}");
    assert_eq!(
        report["mandatory"],
        serde_json::json!({"total":1,"matched":1})
    );
    assert_eq!(report["coverage"][0]["evidence"][0]["row"], "RX");
    assert_eq!(
        report["coverage"][0]["provenance"],
        arguments["plan"]["requirements"][0]["provenance"]
    );
    assert_eq!(report["validation"]["hardware_verification"], "unchecked");
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn plan_rx_distinguishes_exact_counts_units_and_acceptance_boundaries() -> Result<()> {
    for (from, to, expected) in [
        ("FRAME_COUNT=500", "FRAME_COUNT=499", "conflicting"),
        ("FRAME_COUNT=500", "FRAME_COUNT=501", "conflicting"),
        ("PER=<10%", "PER=<9.9%", "conflicting"),
        ("PER=<10%", "PER=<10.1%", "conflicting"),
        ("PER=<10%", "PER=<=10%", "unknown"),
        ("PER=<10%", "PER=10%", "unknown"),
        (
            "RX_TARGET_POWER=-60dBm",
            "RX_TARGET_POWER=-60.1dBm",
            "conflicting",
        ),
        (
            "RX_TARGET_POWER=-60dBm",
            "RX_TARGET_POWER=-59.9dBm",
            "conflicting",
        ),
        ("RX_TARGET_POWER=-60dBm", "RX_TARGET_POWER=-60dB", "unknown"),
        ("RSSI=6dB", "RSSI=5.9dB", "conflicting"),
        ("RSSI=6dB", "RSSI=6.1dB", "conflicting"),
        ("RSSI=6dB", "RSSI=-6~6dB", "matched"),
        ("RSSI=6dB", "RSSI=-5.9~6dB", "conflicting"),
        ("RSSI=6dB", "RSSI=-6.1~6dB", "conflicting"),
        ("RSSI=6dB", "RSSI=-6~5.9dB", "conflicting"),
        ("RSSI=6dB", "RSSI=-6~6.1dB", "conflicting"),
        ("RSSI=6dB", "RSSI=6dBm", "unknown"),
        ("FREQ=6105", "FREQ=6100", "conflicting"),
        ("BW=320", "BW=160", "conflicting"),
        ("STANDARD=11BE", "STANDARD=11AX", "conflicting"),
        ("DATA_RATE=MCS7", "DATA_RATE=MCS6", "conflicting"),
        ("ANT=1,2,4,8", "ANT=15", "conflicting"),
    ] {
        let mut arguments = rx_plan_arguments();
        replace_plan_script(&mut arguments, from, to);
        let report = plan_report(arguments).await?;
        assert_eq!(
            report["coverage"][0]["status"], expected,
            "{from} -> {to}: {report}"
        );
        assert_eq!(
            report["ready_for_review"],
            expected == "matched",
            "{report}"
        );
    }
    let mut arguments = rx_plan_arguments();
    arguments["plan"]["requirements"][0]["test"]["per"]["operator"] = serde_json::json!("le");
    let report = plan_report(arguments).await?;
    assert_eq!(report["coverage"][0]["status"], "conflicting", "{report}");
    assert_eq!(report["ready_for_review"], false);
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn plan_rx_never_counts_unreachable_runtime_or_unknown_semantics() -> Result<()> {
    for (from, to, expected) in [
        ("RX=", ";RX=", "missing"),
        (
            "RX_TARGET_POWER=-60dBm",
            "RX_TARGET_POWER=*E:Input-Level#",
            "unknown",
        ),
        ("FRAME_COUNT=500", "FRAME_COUNT=*E:Input-Count#", "unknown"),
        ("PER=<10%", "PER=*E:Input-PER#", "unknown"),
        ("RSSI=6dB", "RSSI=*E:Input-RSSI#", "unknown"),
        ("DLLWIFI_TEST|", "DLLWIFI_TEST#UNPROVEN|", "unknown"),
    ] {
        let mut arguments = rx_plan_arguments();
        replace_plan_script(&mut arguments, from, to);
        let report = plan_report(arguments).await?;
        assert_eq!(
            report["coverage"][0]["status"], expected,
            "{from} -> {to}: {report}"
        );
        assert_eq!(report["mandatory"]["matched"], 0);
        assert_eq!(report["ready_for_review"], false);
    }
    let mut arguments = rx_plan_arguments();
    replace_plan_script(
        &mut arguments,
        "[RUN]\n",
        "[RUN]\nSTOP=\"DLLWIFI_TEST|RX_VERIFY_PER|BAND=6G&ANT=1,2,4,8&STANDARD=11BE&FREQ=6105&BW=320&DATA_RATE=MCS7&RX_TARGET_POWER=-60dBm&FRAME_COUNT=499|PER=<10%&RSSI=6dB|1|QUIT|FAIL\"\n",
    );
    let report = plan_report(arguments).await?;
    assert_eq!(report["coverage"][0]["status"], "conflicting", "{report}");
    assert_eq!(
        report["coverage"][0]["evidence"].as_array().map(Vec::len),
        Some(1)
    );
    assert_eq!(report["coverage"][0]["evidence"][0]["row"], "STOP");
    Ok(())
}

#[cfg(feature = "mcp")]
fn calibration_plan_arguments() -> serde_json::Value {
    use serde_json::json;
    let mut arguments = rx_plan_arguments();
    replace_plan_script(
        &mut arguments,
        "[RUN]\n",
        concat!(
            "[RUN]\n",
            "SETUP=\"SSH|OPEN|fixture@fixture-host|NULL|1|NEXT|FAIL\"\n",
            "CAL=\"DLLWIFI_TEST|BRCM_RSSI_CALIBRATION|BAND=6G&STANDARD=11AX&ANT=1,2,4,8|NULL|1|NEXT|FAIL\"\n"
        ),
    );
    arguments["plan"]["requirements"][0]["depends_on"] = json!(["CAL"]);
    if let Some(requirements) = arguments["plan"]["requirements"].as_array_mut() {
        requirements.push(json!({
            "id":"CAL", "applicability":"mandatory", "depends_on":["SETUP"],
            "provenance":[{"source_id":"plan","revision":"3.8","location":"section 6.5 setup/calibration fixture"}],
            "test":{"technology":"wifi","purpose":"calibration","band":"6G","standard":"11AX",
                "chains":{"kind":"per_chain","value":[1,2,4,8]}}
        }));
        requirements.push(json!({
            "id":"SETUP", "applicability":"mandatory",
            "provenance":[{"source_id":"plan","revision":"3.8","excerpt":"Approved fixture connection before calibration"}],
            "test":{"purpose":"setup","procedure":{"device":"SSH","function":"OPEN","parameters":"fixture@fixture-host","criteria":"NULL"}}
        }));
    }
    arguments
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn plan_calibration_proves_declared_success_order_independent_of_plan_list_order()
-> Result<()> {
    let report = plan_report(calibration_plan_arguments()).await?;
    assert_eq!(report["status"], "valid", "{report}");
    assert_eq!(
        report["mandatory"],
        serde_json::json!({"total":3,"matched":3})
    );
    assert_eq!(report["coverage"][0]["evidence"][0]["row"], "RX");
    assert_eq!(report["coverage"][1]["evidence"][0]["row"], "CAL");
    assert_eq!(report["coverage"][2]["evidence"][0]["row"], "SETUP");
    assert_eq!(report["validation"]["runtime_verification"], "unchecked");
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn plan_calibration_blocks_wrong_modes_missing_chains_bypasses_and_failed_setup() -> Result<()>
{
    for (from, to) in [
        ("STANDARD=11AX&ANT=1,2,4,8", "STANDARD=11BE&ANT=1,2,4,8"),
        ("STANDARD=11AX&ANT=1,2,4,8", "STANDARD=11AX&ANT=1,2,4"),
        ("CAL=", ";CAL="),
        (
            "fixture@fixture-host|NULL|1|NEXT|FAIL",
            "fixture@fixture-host|NULL|1|RX|CAL",
        ),
        (
            "fixture@fixture-host|NULL|1|NEXT|FAIL",
            "fixture@fixture-host|NULL|1|NEXT|RX",
        ),
        (
            "STANDARD=11AX&ANT=1,2,4,8|NULL|1|NEXT|FAIL",
            "STANDARD=11AX&ANT=1,2,4,8|NULL|1|NEXT|RX",
        ),
        ("fixture@fixture-host", "fixture@wrong-host"),
    ] {
        let mut arguments = calibration_plan_arguments();
        replace_plan_script(&mut arguments, from, to);
        let report = plan_report(arguments).await?;
        assert_ne!(
            report["coverage"][0]["status"], "matched",
            "{from} -> {to}: {report}"
        );
        assert_eq!(report["ready_for_review"], false, "{report}");
        assert!(!report["blockers"].as_array().is_none_or(Vec::is_empty));
    }
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn plan_calibration_preserves_two_week_note_without_inventing_operator_history() -> Result<()>
{
    use serde_json::json;
    let mut arguments = calibration_plan_arguments();
    arguments["plan"]["requirements"][1]["test"]["calibration_interval"] =
        json!({"value":2,"unit":"weeks"});
    arguments["plan"]["requirements"][1]["provenance"][0]["excerpt"] =
        json!("Calibrate every two weeks; sourced operator requirement, no history supplied.");
    let report = plan_report(arguments.clone()).await?;
    assert_eq!(
        report["coverage"][1]["test"]["calibration_interval"],
        json!({"value":2.0,"unit":"weeks"})
    );
    assert_eq!(
        report["coverage"][1]["provenance"],
        arguments["plan"]["requirements"][1]["provenance"]
    );
    assert_eq!(report["coverage"][1]["evidence"][0]["row"], "CAL");
    assert_eq!(report["coverage"][1]["status"], "unknown", "{report}");
    assert!(
        report["coverage"][1]["reasons"]
            .to_string()
            .contains("scheduling and calibration history remain unchecked")
    );
    assert_ne!(report["coverage"][0]["status"], "matched");
    assert_eq!(report["ready_for_review"], false);
    assert!(report.get("execution_record").is_none());
    assert!(report.get("schedule").is_none());
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn plan_calibration_runtime_and_dead_procedures_cannot_satisfy_dependencies() -> Result<()> {
    for (from, to) in [
        ("STANDARD=11AX", "STANDARD=*E:Calibration-Mode#"),
        (
            "STANDARD=11AX&ANT=1,2,4,8",
            "STANDARD=11AX&ANT=*E:Calibration-Chains#",
        ),
        (
            "fixture@fixture-host|NULL|1|NEXT|FAIL",
            "fixture@fixture-host|NULL|1|RX|FAIL",
        ),
    ] {
        let mut arguments = calibration_plan_arguments();
        replace_plan_script(&mut arguments, from, to);
        let report = plan_report(arguments).await?;
        assert_ne!(report["coverage"][1]["status"], "matched", "{report}");
        assert_ne!(report["coverage"][0]["status"], "matched", "{report}");
        assert_eq!(report["ready_for_review"], false);
    }
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn plan_calibration_requires_each_chain_before_measurement_not_just_any_chain() -> Result<()>
{
    let mut arguments = calibration_plan_arguments();
    replace_plan_script(
        &mut arguments,
        "CAL=\"DLLWIFI_TEST|BRCM_RSSI_CALIBRATION|BAND=6G&STANDARD=11AX&ANT=1,2,4,8|NULL|1|NEXT|FAIL\"",
        concat!(
            "CAL=\"DLLWIFI_TEST|BRCM_RSSI_CALIBRATION|BAND=6G&STANDARD=11AX&ANT=1|NULL|1|NEXT|FAIL\"\n",
            "CAL2=\"DLLWIFI_TEST|BRCM_RSSI_CALIBRATION|BAND=6G&STANDARD=11AX&ANT=2|NULL|1|NEXT|RX\"\n",
            "CAL4=\"DLLWIFI_TEST|BRCM_RSSI_CALIBRATION|BAND=6G&STANDARD=11AX&ANT=4|NULL|1|NEXT|FAIL\"\n",
            "CAL8=\"DLLWIFI_TEST|BRCM_RSSI_CALIBRATION|BAND=6G&STANDARD=11AX&ANT=8|NULL|1|NEXT|FAIL\""
        ),
    );
    let report = plan_report(arguments.clone()).await?;
    assert_eq!(report["coverage"][0]["status"], "conflicting", "{report}");
    assert_eq!(report["ready_for_review"], false);
    replace_plan_script(
        &mut arguments,
        "ANT=2|NULL|1|NEXT|RX",
        "ANT=2|NULL|1|NEXT|FAIL",
    );
    let report = plan_report(arguments).await?;
    assert_eq!(report["status"], "valid", "{report}");
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn plan_calibration_orders_macro_return_evidence_in_its_call_context() -> Result<()> {
    use serde_json::json;
    let mut arguments = calibration_plan_arguments();
    replace_plan_script(
        &mut arguments,
        "CAL=\"DLLWIFI_TEST|BRCM_RSSI_CALIBRATION|BAND=6G&STANDARD=11AX&ANT=1,2,4,8|NULL|1|NEXT|FAIL\"",
        "CAL=\"MACRO|CALIBRATE|MODE=11AX|NULL|1|NEXT|FAIL\"",
    );
    if let Some(files) = arguments["bundle"]["files"].as_array_mut() {
        files.push(json!({"name":"MACRO_LIST.ini","text":concat!(
            "[CALIBRATE]\n",
            "MEASURE=\"DLLWIFI_TEST|BRCM_RSSI_CALIBRATION|BAND=6G&STANDARD=*V:Macro-Param_MODE#&ANT=1,2,4,8|NULL|1|QUIT|FAIL\"\n"
        )}));
    }
    let report = plan_report(arguments.clone()).await?;
    assert_eq!(report["status"], "valid", "{report}");
    assert_eq!(
        report["coverage"][1]["evidence"][0]["file"],
        "MACRO_LIST.ini"
    );
    assert!(report["coverage"][1]["evidence"][0]["call_site"].is_string());
    for failed_return in ["PASS", "END"] {
        let mut masked_failure = arguments.clone();
        let body = masked_failure["bundle"]["files"][1]["text"]
            .as_str()
            .unwrap_or_default();
        masked_failure["bundle"]["files"][1]["text"] =
            json!(body.replace("|QUIT|FAIL", &format!("|QUIT|{failed_return}")));
        let report = plan_report(masked_failure).await?;
        assert_eq!(
            report["coverage"][0]["status"], "conflicting",
            "{failed_return}: {report}"
        );
        assert_eq!(report["ready_for_review"], false, "{report}");
    }
    replace_plan_script(
        &mut arguments,
        "MODE=11AX|NULL|1|NEXT|FAIL",
        "MODE=11AX|NULL|1|NEXT|RX",
    );
    let report = plan_report(arguments).await?;
    assert_eq!(report["coverage"][0]["status"], "conflicting", "{report}");
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn plan_rx_only_requires_rssi_where_applicable_and_never_ignores_other_dimensions()
-> Result<()> {
    let mut arguments = rx_plan_arguments();
    arguments["plan"]["requirements"][0]["test"]["rssi_tolerance"] = serde_json::Value::Null;
    replace_plan_script(&mut arguments, "&RSSI=6dB", "");
    let report = plan_report(arguments).await?;
    assert_eq!(report["status"], "valid", "{report}");
    let mut arguments = calibration_plan_arguments();
    arguments["plan"]["requirements"][2]["test"]["packet_count"] = serde_json::json!(500);
    let report = plan_report(arguments).await?;
    assert_ne!(report["coverage"][2]["status"], "matched", "{report}");
    assert_eq!(report["ready_for_review"], false);
    Ok(())
}

#[cfg(feature = "mcp")]
async fn plan_report(arguments: serde_json::Value) -> Result<serde_json::Value> {
    let result = call_plan(arguments).await?;
    assert_ne!(result.is_error, Some(true), "{result:?}");
    result
        .structured_content
        .ok_or_else(|| script_audit_mcp::Error::Knowledge("missing plan report".into()))
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn plan_prerequisite_coverage_is_independent_of_requirement_order() -> Result<()> {
    use serde_json::json;
    let mut arguments = tx_plan_arguments();
    let bundle = &mut arguments["bundle"]["files"][0]["text"];
    let text = bundle.as_str().unwrap_or_default();
    let row = text.lines().last().unwrap_or_default();
    let followup = row
        .replace("OFDM6", "OFDM9")
        .replace("FREQ=6115", "FREQ=6135");
    *bundle = json!(format!(
        "{}{followup}\n",
        text.replace("|QUIT|FAIL", "|NEXT|FAIL")
    ));
    let mut middle = arguments["plan"]["requirements"][0].clone();
    middle["depends_on"] = json!(["SETUP"]);
    let mut leaf = middle.clone();
    leaf["id"] = json!("TX-OFDM9");
    leaf["depends_on"] = json!(["TX-OFDM6"]);
    leaf["test"]["rate"] = json!("OFDM9");
    leaf["test"]["frequency"]["value"] = json!(6135);
    let root = json!({
        "id":"SETUP", "applicability":"mandatory",
        "provenance":middle["provenance"],
        "test":{"purpose":"setup","procedure":{"device":"SSH","function":"OPEN","parameters":"fixture@fixture-host","criteria":"NULL"}}
    });
    let cases = [
        (&root, "missing"),
        (&middle, "conflicting"),
        (&leaf, "unknown"),
    ];
    let mut outcomes = Vec::new();
    for order in [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ] {
        arguments["plan"]["requirements"] = json!(order.map(|index| cases[index].0));
        let report = plan_report(arguments.clone()).await?;
        let coverage = report["coverage"]
            .as_array()
            .ok_or_else(|| script_audit_mcp::Error::Knowledge("missing coverage array".into()))?;
        let statuses: Vec<_> = coverage.iter().map(|case| case["status"].clone()).collect();
        outcomes.push((order, statuses));
    }
    for (order, statuses) in &outcomes {
        assert_eq!(
            *statuses,
            order.map(|index| cases[index].1),
            "coverage statuses by permutation: {outcomes:?}"
        );
    }
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn plan_matches_sourced_tx_values_and_executable_locations() -> Result<()> {
    let arguments = tx_plan_arguments();
    let report = plan_report(arguments.clone()).await?;
    assert_eq!(report["coverage"][0]["status"], "matched", "{report}");
    assert_eq!(report["status"], "valid", "{report}");
    assert_eq!(report["ready_for_review"], true);
    assert_eq!(
        report["mandatory"],
        serde_json::json!({"total":1,"matched":1})
    );
    assert_eq!(
        report["sampling"],
        serde_json::json!({"total":0,"matched":0})
    );
    assert_eq!(
        report["coverage"][0]["provenance"],
        arguments["plan"]["requirements"][0]["provenance"]
    );
    assert_eq!(
        report["coverage"][0]["evidence"][0]["file"],
        "MAIN_FLOW.ini"
    );
    assert_eq!(report["coverage"][0]["evidence"][0]["line"], 4);
    assert_eq!(report["coverage"][0]["evidence"][0]["row"], "OFDM6");
    assert_eq!(
        report["validation"]["source_files"],
        arguments["bundle"]["files"]
    );
    assert_eq!(
        report["interpretation_verification"],
        "unchecked_client_interpretation"
    );
    assert_eq!(report["validation"]["hardware_verification"], "unchecked");
    Ok(())
}

#[cfg(feature = "mcp")]
fn tx_conflict_arguments() -> serde_json::Value {
    use serde_json::json;
    let mut arguments = tx_plan_arguments();
    if let Some(sources) = arguments["plan"]["sources"].as_array_mut() {
        sources.push(json!({
            "id":"example","revision":"later-script","kind":"example","approved":false
        }));
    }
    let plan_statement = arguments["plan"]["requirements"][0]["test"].clone();
    let mut example_statement = plan_statement.clone();
    example_statement["power_target"]["value"] = json!(18);
    example_statement["evm"]["threshold"]["value"] = json!(-5);
    arguments["plan"]["conflicts"] = json!([{
        "id":"OFDM6-plan-example", "requirement_id":"TX-OFDM6", "kind":"plan_example",
        "statements":[
            {"provenance":arguments["plan"]["requirements"][0]["provenance"][0],"test":plan_statement},
            {"provenance":{"source_id":"example","revision":"later-script","location":"TEST_SPEC.ini / 6G_TX_TARGET and 6G_TX_11AG_OFDM6_SPEC","excerpt":"18dBm; EVM -5dB (operator unproven)"},"test":example_statement}
        ]
    }]);
    arguments
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn plan_preserves_source_conflicts_until_current_specific_approval() -> Result<()> {
    use serde_json::json;
    let mut arguments = tx_conflict_arguments();
    let report = plan_report(arguments.clone()).await?;
    assert_eq!(report["coverage"][0]["status"], "conflicting", "{report}");
    assert_eq!(report["ready_for_review"], false);
    assert_eq!(
        report["conflicts"][0]["resolved_by"],
        serde_json::Value::Null
    );
    assert_eq!(
        report["conflicts"][0]["conflict"]["statements"][1]["test"]["power_target"]["value"],
        serde_json::json!(18.0)
    );
    let exception = json!({
        "id":"review-1", "conflict_id":"OFDM6-plan-example", "requirement_id":"TX-OFDM6",
        "station":"HH5K Wireless Test_2", "source_revisions":{"plan":"3.8","example":"later-script"},
        "decision":arguments["plan"]["requirements"][0]["test"],
        "rationale":"Keep the controlling plan values for this synthetic fixture.",
        "approver":"fixture reviewer", "approval_evidence":"fixture review record 05"
    });
    for (field, value) in [
        ("requirement_id", json!("unrelated")),
        ("approval_evidence", json!("")),
        ("station", json!("other-station")),
    ] {
        let mut invalid = exception.clone();
        invalid[field] = value;
        arguments["plan"]["exceptions"] = json!([invalid]);
        let report = plan_report(arguments.clone()).await?;
        assert_eq!(report["coverage"][0]["status"], "conflicting", "{report}");
        assert_eq!(
            report["conflicts"][0]["resolved_by"],
            serde_json::Value::Null
        );
    }
    let mut stale = exception.clone();
    stale["source_revisions"]["plan"] = json!("3.7");
    arguments["plan"]["exceptions"] = json!([stale]);
    assert_eq!(
        plan_report(arguments.clone()).await?["coverage"][0]["status"],
        "conflicting"
    );
    arguments["plan"]["exceptions"] = json!([exception]);
    let report = plan_report(arguments.clone()).await?;
    assert_eq!(report["coverage"][0]["status"], "matched", "{report}");
    assert_eq!(report["conflicts"][0]["resolved_by"], "review-1");
    assert_eq!(report["ready_for_review"], true);
    arguments["plan"]["conflicts"][0]["kind"] = json!("within_source");
    arguments["plan"]["conflicts"][0]["statements"][1]["provenance"]["source_id"] = json!("plan");
    arguments["plan"]["conflicts"][0]["statements"][1]["provenance"]["revision"] = json!("3.8");
    arguments["plan"]["exceptions"] = json!([]);
    assert_eq!(
        plan_report(arguments).await?["coverage"][0]["status"],
        "conflicting"
    );
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn plan_never_matches_unaudited_or_invalid_execution() -> Result<()> {
    for (from, to) in [
        ("DLLWIFI_TEST|", "DLLWIFI_TEST#UNPROVEN|"),
        ("EVM=<-35dB", "EVM=-35dB"),
        ("FREQ=6115", "FREQ=*E:Station-Frequency#"),
        ("BAND=6G", "BAND=6G&BAND=6G"),
    ] {
        let mut arguments = tx_plan_arguments();
        let original = arguments["bundle"]["files"][0]["text"]
            .as_str()
            .unwrap_or_default();
        arguments["bundle"]["files"][0]["text"] = serde_json::json!(original.replace(from, to));
        let report = plan_report(arguments).await?;
        assert_eq!(
            report["coverage"][0]["status"], "unknown",
            "{from} -> {to}: {report}"
        );
        assert_eq!(report["mandatory"]["matched"], 0);
        assert_eq!(report["ready_for_review"], false);
    }
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn plan_preserves_literal_values_in_review_evidence() -> Result<()> {
    use serde_json::json;
    let mut arguments = tx_conflict_arguments();
    arguments["plan"]["station"] = json!("fixture-secret station");
    arguments["plan"]["requirements"][0]["provenance"][0]["excerpt"] =
        json!("fixture-secret supplied note");
    let mut report = plan_report(arguments.clone()).await?;
    assert_eq!(
        report["validation"]["source_files"],
        arguments["bundle"]["files"]
    );
    report["validation"] = serde_json::Value::Null;
    let summary = report.to_string();
    assert!(
        summary.contains("fixture-secret supplied note"),
        "{summary}"
    );
    assert!(summary.contains("OFDM6"), "{summary}");
    assert!(!summary.contains("[REDACTED]"));
    let report = plan_report(tx_plan_arguments()).await?;
    assert_eq!(
        report["coverage"][0]["status"], "matched",
        "sensitive state leaked between requests: {report}"
    );
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn plan_preserves_review_evidence_with_static_alias_values() -> Result<()> {
    use serde_json::json;
    let mut arguments = tx_plan_arguments();
    if let Some(files) = arguments["bundle"]["files"].as_array_mut() {
        files.push(json!({"name":"Settings.ini","text":"[Settings]\nKey=resolved-fixture-secret\nPASSWORD=*V:Settings-Key#\n"}));
    }
    arguments["plan"]["requirements"][0]["provenance"][0]["excerpt"] =
        json!("review note resolved-fixture-secret");
    let report = plan_report(arguments).await?;
    assert_eq!(
        report["coverage"][0]["provenance"][0]["excerpt"],
        "review note resolved-fixture-secret"
    );
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn plan_preserves_values_resolved_through_nested_references() -> Result<()> {
    use serde_json::json;
    let mut arguments = tx_plan_arguments();
    if let Some(files) = arguments["bundle"]["files"].as_array_mut() {
        files.push(json!({"name":"Settings.ini","text":"[Settings]\nKey=resolved-fixture-secret\nSel=Key\n"}));
    }
    replace_plan_script(
        &mut arguments,
        "[RUN]\n",
        "[RUN]\nLOGIN=\"SSH|OPEN|PASSWORD=*V:Settings-*V:Settings-Sel##|root#|1|OFDM6|FAIL\"\n",
    );
    arguments["plan"]["requirements"][0]["provenance"][0]["excerpt"] =
        json!("review note resolved-fixture-secret");
    let report = plan_report(arguments).await?;
    assert_eq!(
        report["validation"]["execution"][0]["parameters"],
        "PASSWORD=resolved-fixture-secret"
    );
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn plan_rejects_oversized_dimensions_before_diagnostic_expansion() -> Result<()> {
    let mut arguments = tx_plan_arguments();
    arguments["plan"]["requirements"][0]["test"]["rate"] = serde_json::json!("x".repeat(900_000));
    let result = call_plan(arguments).await?;
    assert_eq!(
        result.is_error,
        Some(true),
        "oversized dimensions must be rejected before analysis"
    );
    assert_eq!(
        result
            .structured_content
            .as_ref()
            .map(|value| &value["error"]["code"]),
        Some(&serde_json::json!("invalid_input"))
    );
    Ok(())
}

#[cfg(feature = "mcp")]
fn replace_plan_script(arguments: &mut serde_json::Value, from: &str, to: &str) {
    let text = arguments["bundle"]["files"][0]["text"]
        .as_str()
        .unwrap_or_default();
    arguments["bundle"]["files"][0]["text"] = serde_json::json!(text.replace(from, to));
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn plan_correct_labels_cannot_hide_wrong_dimensions_limits_or_chains() -> Result<()> {
    for (from, to) in [
        ("FREQ=6115", "FREQ=6116"),
        ("BW=20", "BW=40"),
        ("STANDARD=11AG", "STANDARD=11AX"),
        ("DATA_RATE=OFDM6", "DATA_RATE=MCS0"),
        ("TX_TARGET_POWER=15.5dBm", "TX_TARGET_POWER=18dBm"),
        ("POWER=-1~2dB", "POWER=-2~1dB"),
        ("EVM=<-35dB", "EVM=<-34.9dB"),
        ("FRAME_COUNT=500", "FRAME_COUNT=499"),
        ("ANT=1,2,4,8", "ANT=15"),
        ("ANT=1,2,4,8", "ANT=1,2,4"),
    ] {
        let mut arguments = tx_plan_arguments();
        replace_plan_script(&mut arguments, from, to);
        let report = plan_report(arguments).await?;
        assert_eq!(
            report["coverage"][0]["status"], "conflicting",
            "{from} -> {to}: {report}"
        );
        assert_eq!(report["status"], "invalid");
        assert_eq!(report["mandatory"]["matched"], 0);
    }
    let mut arguments = tx_plan_arguments();
    arguments["plan"]["requirements"][0]["test"]["evm"]["operator"] = serde_json::json!("le");
    assert_eq!(
        plan_report(arguments).await?["coverage"][0]["status"],
        "conflicting"
    );
    let mut arguments = tx_plan_arguments();
    arguments["plan"]["requirements"][0]["test"]["power_target"]["unit"] = serde_json::json!("dB");
    assert_eq!(
        plan_report(arguments).await?["coverage"][0]["status"],
        "conflicting"
    );
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn plan_keeps_unsupported_requirements_and_missing_source_facts_unknown() -> Result<()> {
    use serde_json::json;
    for (field, value) in [
        ("technology", json!("bluetooth")),
        ("purpose", json!("rx")),
        ("band", json!("5G")),
        ("standard", serde_json::Value::Null),
        ("frequency", serde_json::Value::Null),
        ("channel", json!(33)),
        ("chains", json!({"kind":"count","value":4})),
    ] {
        let mut arguments = tx_plan_arguments();
        arguments["plan"]["requirements"][0]["test"][field] = value;
        let report = plan_report(arguments).await?;
        assert_eq!(
            report["coverage"][0]["status"], "unknown",
            "{field}: {report}"
        );
        assert_eq!(report["ready_for_review"], false);
    }
    let mut arguments = tx_plan_arguments();
    arguments["plan"]["requirements"][0]["provenance"][0]["revision"] = json!("");
    assert_eq!(
        plan_report(arguments).await?["coverage"][0]["status"],
        "unknown"
    );
    let mut arguments = tx_plan_arguments();
    arguments["plan"]["requirements"][0]["depends_on"] = json!(["SETUP"]);
    let report = plan_report(arguments).await?;
    assert_eq!(report["coverage"][0]["status"], "unknown");
    assert_eq!(report["coverage"][0]["depends_on"], json!(["SETUP"]));
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn plan_excludes_comments_dead_rows_and_separates_additional_cases() -> Result<()> {
    use serde_json::json;
    let mut arguments = tx_plan_arguments();
    let row = arguments["bundle"]["files"][0]["text"]
        .as_str()
        .unwrap_or_default()
        .lines()
        .last()
        .unwrap_or_default()
        .to_string();
    let dead = row.replace("OFDM6=", "DEAD=");
    let text = arguments["bundle"]["files"][0]["text"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    arguments["bundle"]["files"][0]["text"] = json!(format!("{text}{dead}\n;{dead}\n"));
    replace_plan_script(&mut arguments, "FREQ=6115", "FREQ=6116");
    let report = plan_report(arguments).await?;
    assert_eq!(report["mandatory"]["matched"], 0);
    assert_eq!(
        report["coverage"][0]["evidence"].as_array().map(Vec::len),
        Some(1)
    );
    assert_eq!(report["coverage"][0]["evidence"][0]["row"], "OFDM6");
    assert_eq!(report["additional"], json!([]));
    let mut arguments = tx_plan_arguments();
    arguments["bundle"]["files"][0]["text"] = json!(format!(
        "{}{}\n",
        text.replace("|QUIT|FAIL", "|NEXT|FAIL"),
        row.replace("OFDM6=", "EXTRA=")
            .replace("FREQ=6115", "FREQ=6175")
    ));
    let report = plan_report(arguments).await?;
    assert_eq!(report["coverage"][0]["status"], "matched", "{report}");
    assert_eq!(report["additional"][0]["row"], "EXTRA");
    for prefix in [";", "//", ";//", "  ;", "\t//"] {
        let mut arguments = tx_plan_arguments();
        replace_plan_script(&mut arguments, "OFDM6=", &format!("{prefix}OFDM6="));
        let report = plan_report(arguments).await?;
        assert_eq!(
            report["coverage"][0]["status"], "missing",
            "{prefix:?}: {report}"
        );
        assert_eq!(report["coverage"][0]["evidence"], json!([]), "{prefix:?}");
        assert_eq!(report["mandatory"]["matched"], 0, "{prefix:?}");
        assert_eq!(report["ready_for_review"], false, "{prefix:?}");
    }
    // A single '/' is not a comment: the tester runs the row, so audit must not drop it.
    let mut arguments = tx_plan_arguments();
    replace_plan_script(&mut arguments, "OFDM6=", "/OFDM6=");
    let report = plan_report(arguments).await?;
    assert_eq!(report["coverage"][0]["status"], "unknown", "{report}");
    assert_eq!(report["coverage"][0]["evidence"][0]["row"], "/OFDM6");
    assert_eq!(report["mandatory"]["matched"], 0);
    assert_eq!(report["ready_for_review"], false);
    assert_eq!(
        report["validation"]["diagnostics"][0]["code"],
        "INVALID_COMMENT_PREFIX"
    );
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn plan_keeps_unrelated_operating_points_additional_when_requirement_is_missing() -> Result<()>
{
    for label in ["UNRELATED", "OFDM6"] {
        let mut arguments = tx_plan_arguments();
        replace_plan_script(&mut arguments, "OFDM6=", &format!("{label}="));
        replace_plan_script(&mut arguments, "FREQ=6115", "FREQ=6175");
        replace_plan_script(&mut arguments, "DATA_RATE=OFDM6", "DATA_RATE=MCS11");
        let report = plan_report(arguments).await?;
        assert_eq!(report["coverage"][0]["status"], "missing", "{report}");
        assert_eq!(report["mandatory"]["matched"], 0);
        assert_eq!(report["ready_for_review"], false);
        assert_eq!(report["coverage"][0]["evidence"], serde_json::json!([]));
        assert_eq!(report["additional"].as_array().map(Vec::len), Some(1));
        assert_eq!(report["additional"][0]["row"], label);
        assert_eq!(report["additional"][0]["line"], 4);
    }
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn plan_never_excludes_unaudited_dispatch_as_an_unrelated_case() -> Result<()> {
    for (mode, expected) in [
        ("UNPROVEN", "unknown"),
        ("QUICK", "missing"),
        ("PROXY", "missing"),
    ] {
        let mut arguments = tx_plan_arguments();
        replace_plan_script(
            &mut arguments,
            "DLLWIFI_TEST|",
            &format!("DLLWIFI_TEST#{mode}|"),
        );
        replace_plan_script(&mut arguments, "FREQ=6115", "FREQ=6175");
        replace_plan_script(&mut arguments, "DATA_RATE=OFDM6", "DATA_RATE=MCS11");
        let report = plan_report(arguments).await?;
        assert_eq!(
            report["coverage"][0]["status"], expected,
            "{mode}: {report}"
        );
        assert_eq!(report["ready_for_review"], false);
        if expected == "unknown" {
            assert_eq!(report["coverage"][0]["evidence"][0]["line"], 4);
            assert_eq!(report["additional"], serde_json::json!([]));
        } else {
            assert_eq!(report["additional"].as_array().map(Vec::len), Some(1));
        }
    }
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn plan_reports_selected_flow_mandatory_and_sampling_denominators() -> Result<()> {
    use serde_json::json;
    let mut arguments = tx_plan_arguments();
    let mut sampling = arguments["plan"]["requirements"][0].clone();
    sampling["id"] = json!("TX-SAMPLING");
    sampling["applicability"] = json!("sampling");
    sampling["test"]["rate"] = json!("MCS11");
    if let Some(requirements) = arguments["plan"]["requirements"].as_array_mut() {
        requirements.push(sampling);
    }
    let report = plan_report(arguments.clone()).await?;
    assert_eq!(report["mandatory"], json!({"total":1,"matched":1}));
    assert_eq!(report["sampling"], json!({"total":0,"matched":0}));
    arguments["flow_variant"] = json!("sampling");
    let report = plan_report(arguments.clone()).await?;
    assert_eq!(report["sampling"], json!({"total":1,"matched":0}));
    assert_eq!(report["ready_for_review"], false);
    let text = arguments["bundle"]["files"][0]["text"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    let sampling_row = text
        .lines()
        .last()
        .unwrap_or_default()
        .replace("OFDM6=", "SAMPLE=")
        .replace("DATA_RATE=OFDM6", "DATA_RATE=MCS11");
    arguments["bundle"]["files"][0]["text"] = json!(format!(
        "{}{sampling_row}\n",
        text.replace("|QUIT|FAIL", "|NEXT|FAIL")
    ));
    let report = plan_report(arguments).await?;
    assert_eq!(report["mandatory"], json!({"total":1,"matched":1}));
    assert_eq!(report["sampling"], json!({"total":1,"matched":1}));
    assert_eq!(report["ready_for_review"], false, "{report}");
    assert_eq!(report["sampling_policy"]["status"], "unresolved");
    assert!(
        report["blockers"]
            .to_string()
            .contains("sampling rate and schedule")
    );
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn plan_combines_individual_chain_evidence_without_counting_composite_masks() -> Result<()> {
    let mut arguments = tx_plan_arguments();
    let text = arguments["bundle"]["files"][0]["text"]
        .as_str()
        .unwrap_or_default();
    let row = text.lines().last().unwrap_or_default();
    let mut individual = "[TEST FLOW:Normal]\nRUN=\"RUN\"\n[RUN]\n".to_string();
    for (index, mask) in std::iter::repeat_n(1, 65).chain([2, 4, 8]).enumerate() {
        individual.push_str(
            &row.replace("OFDM6=", &format!("CHAIN{index}="))
                .replace("ANT=1,2,4,8", &format!("ANT={mask}"))
                .replace(
                    "|QUIT|FAIL",
                    if mask == 8 {
                        "|QUIT|FAIL"
                    } else {
                        "|NEXT|FAIL"
                    },
                ),
        );
        individual.push('\n');
    }
    arguments["bundle"]["files"][0]["text"] = serde_json::json!(individual);
    let report = plan_report(arguments.clone()).await?;
    assert_eq!(report["coverage"][0]["status"], "matched", "{report}");
    assert_eq!(
        report["coverage"][0]["evidence"].as_array().map(Vec::len),
        Some(4)
    );
    assert_eq!(report["additional"], serde_json::json!([]));
    replace_plan_script(&mut arguments, "ANT=8", "ANT=15");
    let report = plan_report(arguments).await?;
    assert_eq!(report["coverage"][0]["status"], "conflicting");
    assert_eq!(report["mandatory"]["matched"], 0);
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn plan_review_split_chains_cannot_bypass_setup() -> Result<()> {
    use serde_json::json;
    let mut args = tx_plan_arguments();
    let mut setup = args["plan"]["requirements"][0].clone();
    setup["id"] = json!("SETUP");
    setup["test"]["frequency"]["value"] = json!(6175);
    args["plan"]["requirements"][0]["test"]["chains"]["value"] = json!([1, 2]);
    args["plan"]["requirements"][0]["depends_on"] = json!(["SETUP"]);
    args["plan"]["requirements"] = json!([args["plan"]["requirements"][0], setup]);
    let row = args["bundle"]["files"][0]["text"]
        .as_str()
        .and_then(|text| text.lines().last())
        .unwrap_or_default();
    let mut text = "[TEST FLOW:Normal]\nRUN=\"RUN\"\n[RUN]\n".to_string();
    for (name, freq, ant, pass, fail) in [
        ("SELECT", "6235", "1", "EARLY1", "EARLY2"),
        ("EARLY1", "6115", "1", "SETUP", "FAIL"),
        ("EARLY2", "6115", "2", "SETUP", "FAIL"),
        ("SETUP", "6175", "1,2,4,8", "FULL", "FAIL"),
        ("FULL", "6115", "1,2", "QUIT", "FAIL"),
    ] {
        text.push_str(
            &row.replace("OFDM6=", &format!("{name}="))
                .replace("FREQ=6115", &format!("FREQ={freq}"))
                .replace("ANT=1,2,4,8", &format!("ANT={ant}"))
                .replace("|QUIT|FAIL", &format!("|{pass}|{fail}")),
        );
        text.push('\n');
    }
    args["bundle"]["files"][0]["text"] = json!(text);
    let report = plan_report(args).await?;
    assert_eq!(report["validation"]["status"], "valid", "{report}");
    assert_eq!(report["coverage"][1]["status"], "matched", "{report}");
    assert_eq!(report["coverage"][0]["status"], "conflicting");
    assert_eq!(report["ready_for_review"], false);
    assert_eq!(
        report["coverage"][0]["reasons"],
        json!([
            "SETUP: A reachable measurement/procedure can occur before successful completion of its prerequisite."
        ])
    );
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn plan_requires_all_individual_chains_on_one_path() -> Result<()> {
    use serde_json::json;
    let arguments = tx_plan_arguments();
    let row = arguments["bundle"]["files"][0]["text"]
        .as_str()
        .and_then(|text| text.lines().last())
        .unwrap_or_default();
    let first = row
        .replace("OFDM6=", "CHAIN1=")
        .replace("ANT=1,2,4,8", "ANT=1");
    let second = row
        .replace("OFDM6=", "CHAIN2=")
        .replace("ANT=1,2,4,8", "ANT=2");
    for (selector_fail, first_pass, reachability, validation, status, coverage) in [
        ("CHAIN1", "CHAIN2", "reachable", "valid", "valid", "matched"),
        (
            "CHAIN1",
            "QUIT",
            "unreachable",
            "valid",
            "invalid",
            "conflicting",
        ),
        (
            "CHAIN2",
            "QUIT",
            "reachable",
            "valid",
            "invalid",
            "conflicting",
        ),
        (
            "CHAIN2",
            "*E:Routes-After#",
            "reachable",
            "incomplete",
            "incomplete",
            "unknown",
        ),
    ] {
        let mut request = arguments.clone();
        request["plan"]["requirements"][0]["test"]["chains"]["value"] = json!([1, 2]);
        let selector = row
            .replace("OFDM6=", "SELECT=")
            .replace("FREQ=6115", "FREQ=6175")
            .replace("|QUIT|FAIL", &format!("|CHAIN1|{selector_fail}"));
        let first = first.replace("|QUIT|FAIL", &format!("|{first_pass}|FAIL"));
        request["bundle"]["files"][0]["text"] = json!(format!(
            "[TEST FLOW:Normal]\nRUN=\"RUN\"\n[RUN]\n{selector}\n{first}\n{second}\n"
        ));
        let report = plan_report(request).await?;
        assert_eq!(report["validation"]["status"], validation, "{report}");
        assert_eq!(
            report["validation"]["execution"][2]["reachability"],
            reachability
        );
        assert_eq!(
            report["status"], status,
            "selector fail={selector_fail}, first pass={first_pass}"
        );
        assert_eq!(report["coverage"][0]["status"], coverage, "{report}");
        assert_eq!(report["ready_for_review"], status == "valid");
        assert_eq!(
            report["mandatory"]["matched"],
            u32::from(coverage == "matched")
        );
        if (selector_fail, first_pass) == ("CHAIN2", "QUIT") {
            assert_eq!(
                report["coverage"][0]["reasons"],
                json!(["No single usable execution path covers all required antenna chains."])
            );
            let execution_ids = |rows: &serde_json::Value| {
                rows.as_array()
                    .into_iter()
                    .flatten()
                    .map(|row| row["execution_id"].clone())
                    .collect::<Vec<_>>()
            };
            assert_eq!(
                execution_ids(&report["coverage"][0]["evidence"]),
                vec![json!("row:1"), json!("row:2")]
            );
            assert_eq!(execution_ids(&report["additional"]), vec![json!("row:0")]);
        }
    }
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn plan_review_unresolved_row_can_complete_split_chain_coverage() -> Result<()> {
    use serde_json::json;
    let mut args = tx_plan_arguments();
    args["plan"]["requirements"][0]["test"]["chains"]["value"] = json!([1, 2]);
    let row = args["bundle"]["files"][0]["text"]
        .as_str()
        .and_then(|text| text.lines().last())
        .unwrap_or_default();
    let mut text = "[TEST FLOW:Normal]\nRUN=\"RUN\"\n[RUN]\n".to_string();
    for (name, freq, ant, pass, fail, evm) in [
        ("SELECT", "6175", "1", "CHAIN1", "CHAIN2", "<-35"),
        ("CHAIN1", "6115", "1", "MAYBE", "FAIL", "<-35"),
        ("CHAIN2", "6115", "2", "QUIT", "FAIL", "<-35"),
        ("MAYBE", "6115", "2", "QUIT", "FAIL", "-35"),
    ] {
        text.push_str(
            &row.replace("OFDM6=", &format!("{name}="))
                .replace("FREQ=6115", &format!("FREQ={freq}"))
                .replace("ANT=1,2,4,8", &format!("ANT={ant}"))
                .replace("|QUIT|FAIL", &format!("|{pass}|{fail}"))
                .replace("EVM=<-35dB", &format!("EVM={evm}dB")),
        );
        text.push('\n');
    }
    args["bundle"]["files"][0]["text"] = json!(text);
    let report = plan_report(args.clone()).await?;
    assert_eq!(report["validation"]["status"], "valid", "{report}");
    assert_eq!(report["coverage"][0]["status"], "unknown");
    assert_eq!(report["status"], "incomplete");
    assert_eq!(report["ready_for_review"], false);
    let execution_ids = |rows: &serde_json::Value| {
        rows.as_array()
            .into_iter()
            .flatten()
            .filter_map(|row| row["execution_id"].as_str().map(str::to_owned))
            .collect::<std::collections::BTreeSet<_>>()
    };
    assert_eq!(
        execution_ids(&report["coverage"][0]["evidence"]),
        ["row:1", "row:2", "row:3"]
            .into_iter()
            .map(str::to_owned)
            .collect()
    );
    assert_eq!(
        execution_ids(&report["additional"]),
        ["row:0"].into_iter().map(str::to_owned).collect()
    );
    let mut rx_bridge = args.clone();
    let maybe = text
        .lines()
        .find(|line| line.starts_with("MAYBE="))
        .unwrap_or_default();
    replace_plan_script(
        &mut rx_bridge,
        maybe,
        "MAYBE=\"DLLWIFI_TEST|RX_VERIFY_PER|BAND=6G&ANT=2&STANDARD=11AG&FREQ=6115&BW=20&DATA_RATE=OFDM6&RX_TARGET_POWER=-80dBm&FRAME_COUNT=500|PER=<10%|1|QUIT|FAIL\"",
    );
    let report = plan_report(rx_bridge).await?;
    assert_eq!(report["validation"]["status"], "valid", "{report}");
    assert_eq!(
        report["validation"]["execution"][3]["function"],
        "RX_VERIFY_PER"
    );
    assert_eq!(report["coverage"][0]["status"], "conflicting");
    assert_eq!(report["status"], "invalid");
    let mut literal_rate = args.clone();
    replace_plan_script(
        &mut literal_rate,
        maybe,
        &maybe.replace("DATA_RATE=OFDM6", "DATA_RATE=MCS7"),
    );
    let report = plan_report(literal_rate).await?;
    assert_eq!(report["validation"]["status"], "valid", "{report}");
    assert!(
        report["validation"]["execution"][3]["parameters"]
            .as_str()
            .is_some_and(|parameters| parameters.contains("DATA_RATE=MCS7"))
    );
    assert_eq!(report["coverage"][0]["status"], "conflicting");
    assert_eq!(report["status"], "invalid");
    for (frequency, different_rate, expected) in [
        ("6.115GHz", false, "unknown"),
        ("6175", true, "conflicting"),
    ] {
        let mut alternate = args.clone();
        let mut alternate_row = maybe
            .replace("FREQ=6115", &format!("FREQ={frequency}"))
            .replace("EVM=-35dB", "EVM=<-35dB");
        if different_rate {
            alternate_row = alternate_row.replace("DATA_RATE=OFDM6", "DATA_RATE=MCS7");
        }
        replace_plan_script(&mut alternate, maybe, &alternate_row);
        let report = plan_report(alternate).await?;
        assert_eq!(report["validation"]["status"], "valid", "{report}");
        assert_eq!(report["coverage"][0]["status"], expected, "{report}");
    }
    for (frequency, expected) in [("6115", "unknown"), ("6175", "conflicting")] {
        let mut unaudited_bridge = args.clone();
        replace_plan_script(
            &mut unaudited_bridge,
            maybe,
            &maybe
                .replace("FREQ=6115", &format!("FREQ={frequency}"))
                .replace("FRAME_COUNT=500", "FRAME_COUNT=*E:Input-Count#")
                .replace("EVM=-35dB", "EVM=<-35dB"),
        );
        let report = plan_report(unaudited_bridge).await?;
        assert!(
            report["validation"]["diagnostics"]
                .as_array()
                .is_some_and(|diagnostics| diagnostics.iter().any(|issue| {
                    issue["code"] == "RUNTIME_REFERENCE_UNCHECKED"
                        && issue["line"] == 7
                        && issue["severity"] == "unsupported"
                })),
            "{report}"
        );
        assert_eq!(report["coverage"][0]["status"], expected, "{report}");
    }
    replace_plan_script(
        &mut args,
        "MAYBE=\"DLLWIFI_TEST|TX_MULTI_VERIFICATION|BAND=6G&ANT=2",
        "MAYBE=\"DLLWIFI_TEST|TX_MULTI_VERIFICATION|BAND=6G&ANT=1",
    );
    let report = plan_report(args).await?;
    assert_eq!(report["coverage"][0]["status"], "conflicting");
    assert_eq!(report["status"], "invalid");
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn plan_individual_chain_coverage_follows_macro_returns() -> Result<()> {
    use serde_json::json;

    let mut arguments = tx_plan_arguments();
    arguments["plan"]["requirements"][0]["test"]["chains"]["value"] = json!([1, 2]);
    let row = arguments["bundle"]["files"][0]["text"]
        .as_str()
        .and_then(|text| text.lines().last())
        .unwrap_or_default();
    let selector = row
        .replace("OFDM6=", "SELECT=")
        .replace("FREQ=6115", "FREQ=6175")
        .replace("|QUIT|FAIL", "|CALL|CHAIN2");
    let chain1 = row
        .replace("OFDM6=", "CHAIN1=")
        .replace("ANT=1,2,4,8", "ANT=1");
    let chain2 = row
        .replace("OFDM6=", "CHAIN2=")
        .replace("ANT=1,2,4,8", "ANT=2");

    for (return_target, expected) in [("CHAIN2", "matched"), ("QUIT", "conflicting")] {
        arguments["bundle"]["files"] = json!([
            {"name": "MAIN_FLOW.ini", "text": format!(
                "[TEST FLOW:Normal]\nRUN=\"RUN\"\n[RUN]\n{selector}\nCALL=\"MACRO|MEASURE|NULL|NULL|1|{return_target}|FAIL\"\n{chain2}\n"
            )},
            {"name": "MACRO_LIST.ini", "text": format!("[MEASURE]\n{chain1}\n")}
        ]);
        let report = plan_report(arguments.clone()).await?;
        let validation = &report["validation"];
        assert_eq!(validation["status"], "valid", "{validation}");
        let row_id = |name: &str| {
            validation["execution"]
                .as_array()
                .into_iter()
                .flatten()
                .find(|row| row["row"] == name)
                .map(|row| row["id"].clone())
                .ok_or_else(|| script_audit_mcp::Error::Knowledge(format!("missing row {name}")))
        };
        let has_edge = |kind, source, target| {
            validation["execution_edges"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|edge| {
                    edge["kind"] == kind
                        && edge["source"] == source
                        && edge["target"] == target
                        && edge["certainty"] == "supported"
                })
        };
        assert!(has_edge("macro_call", row_id("CALL")?, row_id("CHAIN1")?));
        let return_id = if return_target == "CHAIN2" {
            row_id("CHAIN2")?
        } else {
            json!("terminal:QUIT")
        };
        assert!(has_edge("macro_success", row_id("CHAIN1")?, return_id));
        assert_eq!(report["coverage"][0]["status"], expected, "{report}");
        assert_eq!(report["ready_for_review"], expected == "matched");
    }
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn plan_chain_path_budget_does_not_depend_on_requirement_order() -> Result<()> {
    use serde_json::json;

    let mut arguments = tx_plan_arguments();
    let row = arguments["bundle"]["files"][0]["text"]
        .as_str()
        .and_then(|text| text.lines().last())
        .unwrap_or_default();
    let mut text = "[TEST FLOW:Normal]\nRUN=\"RUN\"\n[RUN]\n".to_string();
    let mut append = |name: &str, mask: u32, pass: &str, fail: &str| {
        let mut row = row
            .replace("OFDM6=", &format!("{name}="))
            .replace("ANT=1,2,4,8", &format!("ANT={mask}"))
            .replace("|QUIT|FAIL", &format!("|{pass}|{fail}"));
        if mask == 8 {
            row = row
                .replace("FREQ=6115", "FREQ=6175")
                .replace("DATA_RATE=OFDM6", "DATA_RATE=OFDM9");
        }
        text.push_str(&row);
        text.push('\n');
    };
    append("SELECT", 8, "CHAIN1", "PADDING0");
    append("CHAIN1", 1, "CHAIN2", "FAIL");
    append("CHAIN2", 2, "PADDING0", "FAIL");
    for index in 0..600 {
        append(&format!("PADDING{index}"), 8, "NEXT", "NEXT");
    }
    append("CHAIN4", 4, "QUIT", "FAIL");
    arguments["bundle"]["files"][0]["text"] = json!(text);

    let mut quick = arguments["plan"]["requirements"][0].clone();
    quick["test"]["chains"]["value"] = json!([1, 2]);
    let mut requirements = (0..75)
        .map(|index| {
            let mut long = quick.clone();
            long["id"] = json!(format!("LONG-{index}"));
            long["test"]["chains"]["value"] = json!([1, 2, 4]);
            long
        })
        .collect::<Vec<_>>();
    requirements.insert(0, quick);
    arguments["plan"]["requirements"] = json!(requirements);
    let first = plan_report(arguments.clone()).await?;
    assert_eq!(first["validation"]["status"], "valid");
    assert_eq!(first["coverage"][0]["status"], "matched", "quick first");

    requirements.rotate_left(1);
    arguments["plan"]["requirements"] = json!(requirements);
    let last = plan_report(arguments).await?;
    assert_eq!(last["coverage"][75]["status"], "matched", "quick last");
    for report in [first, last] {
        assert_eq!(report["mandatory"]["matched"], 76);
        assert_eq!(report["ready_for_review"], true);
    }
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn plan_comparison_budget_never_reports_partial_analysis_as_ready() -> Result<()> {
    use serde_json::json;
    let mut arguments = tx_plan_arguments();
    let source = arguments["bundle"]["files"][0]["text"]
        .as_str()
        .unwrap_or_default();
    let row = source.lines().last().unwrap_or_default();
    let mut text = "[TEST FLOW:Normal]\nRUN=\"RUN\"\n[RUN]\n".to_string();
    for index in 0..257 {
        text.push_str(&row.replace("OFDM6=", &format!("TX{index}=")).replace(
            "|QUIT|FAIL",
            if index == 256 {
                "|QUIT|FAIL"
            } else {
                "|NEXT|FAIL"
            },
        ));
        text.push('\n');
    }
    let original = arguments["plan"]["requirements"][0].clone();
    arguments["plan"]["requirements"] = json!(
        (0..256)
            .map(|index| {
                let mut requirement = original.clone();
                requirement["id"] = json!(format!("TX-{index}"));
                requirement
            })
            .collect::<Vec<_>>()
    );
    arguments["bundle"]["files"][0]["text"] = json!(text);
    let report = plan_report(arguments).await?;
    assert_eq!(
        report["status"], "incomplete",
        "budget exhaustion was hidden"
    );
    assert_eq!(report["ready_for_review"], false);
    assert_eq!(report["coverage"][255]["status"], "unknown");
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn plan_accepts_source_locations_or_prompt_excerpts_and_rejects_neither() -> Result<()> {
    use serde_json::json;
    let mut arguments = tx_plan_arguments();
    arguments["plan"]["requirements"][0]["provenance"][0]["excerpt"] = json!("");
    assert_eq!(
        plan_report(arguments.clone()).await?["coverage"][0]["status"],
        "matched"
    );
    arguments["plan"]["sources"][0]["kind"] = json!("prompt");
    arguments["plan"]["requirements"][0]["provenance"][0]["location"] = json!("");
    arguments["plan"]["requirements"][0]["provenance"][0]["excerpt"] =
        json!("Reviewed prompt: measure this TX case.");
    assert_eq!(
        plan_report(arguments.clone()).await?["coverage"][0]["status"],
        "matched"
    );
    arguments["plan"]["requirements"][0]["provenance"][0]["excerpt"] = json!("");
    assert_eq!(
        plan_report(arguments).await?["coverage"][0]["status"],
        "unknown"
    );
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn plan_uses_macro_call_evidence_without_borrowing_another_calls_values() -> Result<()> {
    use serde_json::json;
    let mut arguments = tx_plan_arguments();
    let macro_row = arguments["bundle"]["files"][0]["text"]
        .as_str()
        .unwrap_or_default()
        .lines()
        .last()
        .unwrap_or_default()
        .replace("FREQ=6115", "FREQ=*V:Macro-Param_FREQ#");
    arguments["bundle"]["files"] = json!([
        {"name":"MAIN_FLOW.ini","text":"[TEST FLOW:Normal]\nRUN=\"RUN\"\n[RUN]\nA=\"MACRO|MEASURE|FREQ=6115|NULL|1|NEXT|FAIL\"\nB=\"MACRO|MEASURE|FREQ=6175|NULL|1|QUIT|FAIL\"\n"},
        {"name":"MACRO_LIST.ini","text":format!("[MEASURE]\n{macro_row}\n")}
    ]);
    let report = plan_report(arguments.clone()).await?;
    assert_eq!(report["coverage"][0]["status"], "matched", "{report}");
    assert_eq!(
        report["coverage"][0]["evidence"][0]["file"],
        "MACRO_LIST.ini"
    );
    assert_eq!(report["coverage"][0]["evidence"][0]["line"], 2);
    assert_eq!(report["coverage"][0]["evidence"][0]["call_site"], "row:0");
    assert_eq!(report["additional"][0]["call_site"], "row:1");
    arguments["plan"]["requirements"][0]["test"]["frequency"]["value"] = json!(6335);
    let report = plan_report(arguments).await?;
    assert_eq!(report["coverage"][0]["status"], "conflicting");
    assert_eq!(report["mandatory"]["matched"], 0);
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn plan_bounds_and_source_authority_never_turn_into_success() -> Result<()> {
    use serde_json::json;
    for invalid in 0..5 {
        let mut arguments = tx_plan_arguments();
        let requirement = arguments["plan"]["requirements"][0].clone();
        match invalid {
            0 => arguments["plan"]["requirements"] = json!([requirement.clone(), requirement]),
            1 => {
                arguments["plan"]["requirements"] = json!(
                    (0..257)
                        .map(|index| {
                            let mut next = requirement.clone();
                            next["id"] = json!(format!("TX-{index}"));
                            next
                        })
                        .collect::<Vec<_>>()
                )
            }
            2 => {
                arguments["plan"]["requirements"][0]["test"]["chains"] =
                    json!({"kind":"per_chain","value":vec![1;17]})
            }
            3 => arguments["plan"]["unresolved_questions"] = json!(["x".repeat(1_048_576)]),
            _ => arguments["bundle"]["files"][0]["name"] = json!("../MAIN_FLOW.ini"),
        }
        let result = call_plan(arguments).await?;
        assert_eq!(result.is_error, Some(true), "{invalid}: {result:?}");
        assert_eq!(
            result
                .structured_content
                .as_ref()
                .map(|value| &value["error"]["code"]),
            Some(&json!("invalid_input"))
        );
    }
    for field in ["approved", "revision", "kind"] {
        let mut arguments = tx_plan_arguments();
        arguments["plan"]["sources"][0][field] = match field {
            "approved" => json!(false),
            "revision" => json!("old"),
            _ => json!("example"),
        };
        let report = plan_report(arguments).await?;
        assert_eq!(report["ready_for_review"], false);
        assert_eq!(report["coverage"][0]["status"], "unknown");
    }
    let mut arguments = tx_plan_arguments();
    arguments["plan"]["unresolved_questions"] = json!(["Which approved station routing applies?"]);
    let report = plan_report(arguments).await?;
    assert_eq!(report["ready_for_review"], false);
    assert_eq!(
        report["blockers"][0],
        "Which approved station routing applies?"
    );
    let engine = Engine::new(tx_plan_snapshot());
    assert!(!engine.list_functions(Some("DLLWIFI_TEST"))?[0].composition_supported);
    Ok(())
}

#[cfg(feature = "mcp")]
async fn call_bundle(arguments: serde_json::Value) -> Result<rmcp::model::CallToolResult> {
    let request = serde_json::from_value(arguments)
        .map_err(|error| script_audit_mcp::Error::Knowledge(error.to_string()))?;
    script_audit_mcp::mcp::McpServer::new(std::sync::Arc::new(MemoryCatalog))
        .validate_ini_bundle(rmcp::handler::server::wrapper::Parameters(request))
        .await
        .map_err(|error| script_audit_mcp::Error::Knowledge(error.to_string()))
}

#[cfg(feature = "mcp")]
async fn bundle_report(arguments: serde_json::Value) -> Result<serde_json::Value> {
    let result = call_bundle(arguments).await?;
    assert_ne!(result.is_error, Some(true), "{result:?}");
    result
        .structured_content
        .ok_or_else(|| script_audit_mcp::Error::Knowledge("missing bundle result".into()))
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn bundle_diagnostics_include_exact_unredacted_source_lines_on_request() -> Result<()> {
    let flow_row = "CALL = \"MACRO|CHECK|NULL|NULL|100|QUIT|FAIL\"";
    let macro_row =
        "  OPEN = \"SSH|OPEN|password=fixture-value|NULL|100|ABSENT|FAIL|ERRCODE:EXAMPLE\"  ";
    let malformed_row = "  BROKEN = \"SSH|OPEN|host|NULL|100|QUIT|FAIL";
    let text =
        format!("[TEST FLOW:Normal]\r\nRUN=\"RUN\"\r\n[RUN]\r\n{flow_row}\r\n{malformed_row}\r\n");
    let macro_text = format!("[CHECK]\r\n{macro_row}\r\n");
    let mut arguments = bundle_arguments(&text);
    arguments["files"]
        .as_array_mut()
        .ok_or_else(|| script_audit_mcp::Error::Knowledge("fixture files missing".into()))?
        .push(serde_json::json!({"name": "MACRO_LIST.ini", "text": macro_text}));
    arguments["runtime_bindings"] = serde_json::json!([
        {"reference": "*E:Label-ISN#", "value": "fixture-value"}
    ]);

    let default_report = bundle_report(arguments.clone()).await?;
    assert!(
        default_report["diagnostics"]
            .as_array()
            .is_some_and(|issues| {
                !issues.is_empty()
                    && issues
                        .iter()
                        .all(|issue| issue.get("source_excerpt").is_none())
            })
    );

    arguments["include_source_excerpt"] = true.into();
    let report = bundle_report(arguments).await?;
    let issues = report["diagnostics"]
        .as_array()
        .ok_or_else(|| script_audit_mcp::Error::Knowledge("diagnostics missing".into()))?;
    for (code, severity, file, line, excerpt) in [
        (
            "BRANCH_TARGET_MISSING",
            "error",
            "MACRO_LIST.ini",
            2,
            macro_row,
        ),
        (
            "ERROR_CODE_OPAQUE",
            "warning",
            "MACRO_LIST.ini",
            2,
            macro_row,
        ),
        (
            "UNTERMINATED_QUOTE",
            "error",
            "MAIN_FLOW.ini",
            5,
            malformed_row,
        ),
    ] {
        let issue = issues
            .iter()
            .find(|issue| issue["code"] == code)
            .unwrap_or_else(|| panic!("missing diagnostic {code}"));
        assert_eq!(issue["severity"], severity);
        assert_eq!(issue["file"], file);
        assert_eq!(issue["line"], line);
        assert_eq!(issue["source_excerpt"], excerpt);
    }
    let unlocated = issues
        .iter()
        .find(|issue| issue["code"] == "RUNTIME_BINDINGS_UNCHECKED")
        .ok_or_else(|| script_audit_mcp::Error::Knowledge("missing runtime diagnostic".into()))?;
    assert!(unlocated["file"].is_null() && unlocated["line"].is_null());
    assert!(unlocated.get("source_excerpt").is_none());
    assert_eq!(report["source_files"][0]["text"], text);
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn bundle_catalog_reports_the_input_field_to_fix() -> Result<()> {
    for (device, function, scope, code, field) in [
        ("SSH#QUICK", "OPEN", None, "invalid_input", "device"),
        ("SSH", "OPEN", Some(" SSH"), "invalid_input", "device_scope"),
        ("SSH", "MISSING", None, "unknown_function", "function"),
    ] {
        let text = format!(
            "[TEST FLOW:Normal]\nRUN=\"RUN\"\n[RUN]\nA=\"{device}|{function}|host|NULL|100|QUIT|FAIL\"\n"
        );
        let mut request = typed_bundle(bundle_arguments(&text))?;
        request.device_scope = scope.map(str::to_owned);
        let report = typed_bundle_report(request, fixture_snapshot()).await?;
        assert_eq!(report["status"], "invalid", "{report}");
        let issue = report["diagnostics"]
            .as_array()
            .and_then(|issues| {
                issues
                    .iter()
                    .find(|issue| issue["layer"] == "catalog" && issue["code"] == code)
            })
            .unwrap_or_else(|| panic!("missing {code} catalog diagnostic: {report}"));
        assert_eq!(issue["field"], field, "{issue}");
        assert_eq!(issue["severity"], "error");
        assert_eq!(issue["file"], "MAIN_FLOW.ini");
        assert_eq!(issue["line"], 4);
        assert_eq!(issue["section"], "RUN");
        assert_eq!(issue["row"], "A");
    }
    Ok(())
}

#[cfg(feature = "mcp")]
async fn bundle_report_with_snapshot(
    arguments: serde_json::Value,
    snapshot: Snapshot,
) -> Result<serde_json::Value> {
    typed_bundle_report(typed_bundle(arguments)?, snapshot).await
}

#[cfg(feature = "mcp")]
fn typed_bundle(
    arguments: serde_json::Value,
) -> Result<script_audit_mcp::bundle::ValidateBundleRequest> {
    serde_json::from_value(arguments)
        .map_err(|error| script_audit_mcp::Error::Knowledge(error.to_string()))
}

#[cfg(feature = "mcp")]
async fn typed_bundle_report(
    request: script_audit_mcp::bundle::ValidateBundleRequest,
    snapshot: Snapshot,
) -> Result<serde_json::Value> {
    struct SnapshotCatalog(Snapshot);
    impl script_audit_mcp::Catalog for SnapshotCatalog {
        fn snapshot(&self) -> Result<Snapshot> {
            Ok(self.0.clone())
        }
    }
    let result =
        script_audit_mcp::mcp::McpServer::new(std::sync::Arc::new(SnapshotCatalog(snapshot)))
            .validate_ini_bundle(rmcp::handler::server::wrapper::Parameters(request))
            .await
            .map_err(|error| script_audit_mcp::Error::Knowledge(error.to_string()))?;
    assert_ne!(result.is_error, Some(true), "{result:?}");
    result
        .structured_content
        .ok_or_else(|| script_audit_mcp::Error::Knowledge("missing bundle result".into()))
}

fn context_macro_arguments() -> Result<serde_json::Value> {
    serde_json::from_str(include_str!("fixtures/context-aware-macro-bundle.json"))
        .map_err(|error| script_audit_mcp::Error::Knowledge(error.to_string()))
}

fn context_macro_snapshot() -> Snapshot {
    let mut snapshot = tx_plan_snapshot();
    for link in &mut snapshot.parameter_links {
        if matches!(link.name.as_str(), "BAND" | "FRAME_COUNT") {
            link.required = false;
        }
    }
    for name in ["MASK", "FREQ_ERROR", "LO_LEAKAGE"] {
        snapshot.criteria_definitions.push(Definition {
            name: name.into(),
            device_name: "WIFI_TEST".into(),
            kind: "string".into(),
            cardinality: "SINGLE".into(),
            value_pattern: "<value>".into(),
            ..Definition::default()
        });
        snapshot.criteria_links.push(Link {
            name: name.into(),
            function_source: "DLL".into(),
            function_name: "TX_MULTI_VERIFICATION".into(),
            device_name: "WIFI_TEST".into(),
            position: None,
            required: true,
        });
    }
    snapshot.examples.push(Example {
        function_source: "DLL".into(),
        device_name: "WIFI_TEST".into(),
        function_name: "TX_MULTI_VERIFICATION".into(),
        script: "DLLWIFI_TEST|TX_MULTI_VERIFICATION|ANT=1,2,4,8&STANDARD=11AG&FREQ=6115&BW=20&DATA_RATE=OFDM6&TX_TARGET_POWER=18dBm|POWER=1.5dB|400000|QUIT|FAIL".into(),
        meaning: "Synthetic OFDM6 TX verification context".into(),
    });
    snapshot
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn analyze_contextual_macro_row_end_to_end() -> Result<()> {
    use script_audit_mcp::model::DispatchKind;

    let snapshot = context_macro_snapshot();
    let engine = Engine::new(snapshot.clone());
    let parsed = engine.parse_line(WRAPPED_TX_FRAGMENT, None)?;
    assert_eq!(parsed.dispatch_kind, DispatchKind::MacroInvocation);
    assert!(
        parsed
            .diagnostics
            .iter()
            .any(|issue| issue.code == "wrapped_input")
    );
    assert_eq!(parsed.parameters.fields[0].name, "BAND");
    assert_eq!(parsed.criteria.fields[0].name, "Criteria");
    let validation = engine.validate_line(WRAPPED_TX_FRAGMENT, None)?;
    assert_eq!(validation.status, ValidationStatus::Incomplete);

    let report = bundle_report_with_snapshot(context_macro_arguments()?, snapshot.clone()).await?;
    let execution = report["execution"]
        .as_array()
        .ok_or_else(|| script_audit_mcp::Error::Knowledge("missing execution rows".into()))?;
    let outer = execution
        .iter()
        .find(|row| row["device"] == "MACRO" && row["function"] == "TX_MULTI_VERIFICATION")
        .ok_or_else(|| script_audit_mcp::Error::Knowledge("missing outer MACRO row".into()))?;
    let child = execution
        .iter()
        .find(|row| {
            row["call_kind"] == "macro"
                && row["function"] == "TX_MULTI_VERIFICATION"
                && row["file"] == "MACRO_LIST.ini"
        })
        .ok_or_else(|| script_audit_mcp::Error::Knowledge("missing expanded TX row".into()))?;
    assert_eq!(outer["timeout"], "500000");
    assert_eq!(outer["pass_path"], "QUIT");
    assert_eq!(outer["fail_path"], "FAIL");
    assert_eq!(child["timeout"], "400000");
    assert_eq!(child["pass_path"], "QUIT");
    assert_eq!(child["fail_path"], "DUT_REMOVE_TX1");

    let schema = engine.get_function("DLLWIFI_TEST", "TX_MULTI_VERIFICATION", None)?;
    let parameters: Vec<_> = schema
        .parameters
        .iter()
        .map(|field| field.name.as_str())
        .collect();
    for required in [
        "ANT",
        "STANDARD",
        "FREQ",
        "BW",
        "DATA_RATE",
        "TX_TARGET_POWER",
    ] {
        assert!(
            parameters.contains(&required),
            "missing {required}: {parameters:?}"
        );
    }
    assert!(!schema.examples.is_empty());
    assert!(
        parsed
            .criteria
            .fields
            .iter()
            .all(|field| field.name == "Criteria")
    );

    let expanded = format!(
        "{}|{}|{}|{}|{}|{}|{}",
        child["device"].as_str().unwrap_or_default(),
        child["function"].as_str().unwrap_or_default(),
        child["parameters"].as_str().unwrap_or_default(),
        child["criteria"].as_str().unwrap_or_default(),
        child["timeout"].as_str().unwrap_or_default(),
        child["pass_path"].as_str().unwrap_or_default(),
        child["fail_path"].as_str().unwrap_or_default(),
    );
    let expanded = engine.validate_line(&expanded, None)?;
    assert_ne!(
        expanded.status,
        ValidationStatus::Invalid,
        "{:?}",
        expanded.diagnostics
    );
    Ok(())
}

#[derive(serde::Deserialize)]
struct WebValidationFixture {
    cases: Vec<WebValidationCase>,
}

#[derive(serde::Deserialize)]
struct WebValidationCase {
    id: String,
    requires_bundle: bool,
    function: WebValidationFunction,
    #[serde(default)]
    parameters: Vec<WebValidationField>,
    #[serde(default)]
    criteria: Vec<WebValidationField>,
    line: String,
    expected: WebValidationExpected,
}

#[derive(serde::Deserialize)]
struct WebValidationFunction {
    source: String,
    interface: String,
    name: String,
    convention: Option<i64>,
}

#[derive(serde::Deserialize)]
struct WebValidationField {
    name: String,
    #[serde(default)]
    position: Option<i64>,
    #[serde(default)]
    required: bool,
    #[serde(default)]
    description: String,
    #[serde(rename = "type", default)]
    kind: String,
    #[serde(default)]
    unit: String,
    #[serde(default)]
    default_value: Option<String>,
    #[serde(default)]
    allowed_values: String,
    #[serde(default = "default_single")]
    cardinality: String,
    #[serde(default)]
    value_pattern: String,
}

fn default_single() -> String {
    "SINGLE".into()
}

#[derive(serde::Deserialize)]
struct WebValidationExpected {
    status: String,
    #[serde(default)]
    diagnostics: Vec<WebValidationDiagnostic>,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, serde::Deserialize)]
struct WebValidationDiagnostic {
    field: String,
    code: String,
    #[serde(default)]
    expected: Option<String>,
    #[serde(default)]
    actual: Option<String>,
}

fn web_validation_snapshot(case: &WebValidationCase) -> Snapshot {
    use script_audit_mcp::model::{AuditedGrammar, ScriptKeyAudit};

    let mut snapshot = Snapshot::default();
    let mut script_keys = case
        .parameters
        .iter()
        .map(|field| ScriptKeyAudit {
            criterion: false,
            name: field.name.clone(),
            scope: "line".into(),
        })
        .collect::<Vec<_>>();
    script_keys.extend(case.criteria.iter().map(|field| ScriptKeyAudit {
        criterion: true,
        name: field.name.clone(),
        scope: "line".into(),
    }));
    snapshot.functions.push(Function {
        source: case.function.source.clone(),
        interface: case.function.interface.clone(),
        name: case.function.name.clone(),
        convention: case.function.convention,
        audited_grammar: Some(AuditedGrammar {
            encoding: if case.function.convention == Some(1) {
                "raw"
            } else {
                "named"
            }
            .into(),
            scope: "line".into(),
            script_keys,
        }),
        ..Function::default()
    });
    for (criterion, fields) in [(false, &case.parameters), (true, &case.criteria)] {
        for field in fields {
            let definition = Definition {
                name: field.name.clone(),
                device_name: case.function.interface.clone(),
                description: field.description.clone(),
                kind: field.kind.clone(),
                unit: field.unit.clone(),
                default_value: field.default_value.clone(),
                allowed_values: field.allowed_values.clone(),
                cardinality: field.cardinality.clone(),
                value_pattern: field.value_pattern.clone(),
                required: field.required,
            };
            let link = Link {
                name: field.name.clone(),
                function_source: case.function.source.clone(),
                function_name: case.function.name.clone(),
                device_name: case.function.interface.clone(),
                position: field.position,
                required: field.required,
            };
            if criterion {
                snapshot.criteria_definitions.push(definition);
                snapshot.criteria_links.push(link);
            } else {
                snapshot.parameter_definitions.push(definition);
                snapshot.parameter_links.push(link);
            }
        }
    }
    snapshot
}

#[test]
fn web_validation_fixture_matches_mcp_line_validator() -> Result<()> {
    let Ok(path) = std::env::var("WEB_MCP_VALIDATION_FIXTURE") else {
        return Ok(());
    };
    let source = std::fs::read_to_string(&path)
        .map_err(|error| script_audit_mcp::Error::Knowledge(error.to_string()))?;
    let fixture: WebValidationFixture = serde_json::from_str(&source)
        .map_err(|error| script_audit_mcp::Error::Knowledge(error.to_string()))?;
    for case in fixture.cases.iter().filter(|case| !case.requires_bundle) {
        let report = Engine::new(web_validation_snapshot(case)).validate_line(&case.line, None)?;
        let actual_status = match report.status {
            ValidationStatus::Valid => "valid",
            ValidationStatus::Invalid => "invalid",
            ValidationStatus::Incomplete => "incomplete",
        };
        assert_eq!(actual_status, case.expected.status, "{}", case.id);
        let mut actual: Vec<_> = report
            .diagnostics
            .iter()
            .map(|issue| WebValidationDiagnostic {
                field: issue.field.clone(),
                code: issue.code.clone(),
                expected: issue.expected.clone(),
                actual: issue.actual.clone(),
            })
            .collect();
        let mut expected = case.expected.diagnostics.clone();
        actual.sort();
        expected.sort();
        assert_eq!(actual, expected, "{}", case.id);
    }
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn bundle_macro_expansion_reports_parent_child_and_resolved_fields() -> Result<()> {
    let report =
        bundle_report_with_snapshot(context_macro_arguments()?, fixture_snapshot()).await?;
    let execution = report["execution"]
        .as_array()
        .ok_or_else(|| script_audit_mcp::Error::Knowledge("missing execution rows".into()))?;
    let outer = execution
        .iter()
        .find(|row| row["device"] == "MACRO" && row["function"] == "TX_MULTI_VERIFICATION")
        .ok_or_else(|| script_audit_mcp::Error::Knowledge("missing outer MACRO row".into()))?;
    let child = execution
        .iter()
        .find(|row| {
            row["function"] == "TX_MULTI_VERIFICATION"
                && row["call_site"] == outer["id"]
                && row["file"] == "MACRO_LIST.ini"
        })
        .ok_or_else(|| script_audit_mcp::Error::Knowledge("missing expanded TX row".into()))?;

    assert_eq!(outer["timeout"], "500000");
    assert_eq!(child["timeout"], "400000");
    assert_eq!(child["parent_execution_id"], outer["id"]);
    assert_eq!(child["call_kind"], "macro");
    assert_eq!(child["macro_name"], "TX_MULTI_VERIFICATION");
    assert_eq!(
        child["parameters"],
        "ANT=1,2,4,8&STANDARD=11AG&FREQ=6115&BW=20&DATA_RATE=OFDM6&TX_TARGET_POWER=18dBm"
    );
    assert_eq!(
        child["criteria"],
        "POWER=1.5dB&MASK=0&EVM=-5dB&FREQ_ERROR=20PPM&LO_LEAKAGE=-90~-20PPM"
    );
    for source in [
        "literal",
        "macro_parameter",
        "macro_criterion",
        "bundle_reference",
    ] {
        assert!(
            child["field_traces"]
                .as_array()
                .is_some_and(|traces| traces.iter().any(|trace| trace["source"] == source)),
            "missing {source} trace: {}",
            child["field_traces"]
        );
    }
    assert!(
        child["field_traces"]
            .as_array()
            .is_some_and(|traces| traces.iter().any(|trace| {
                trace["field"] == "parameters"
                    && trace["source"] == "literal"
                    && trace["original"] == "ANT=1,2,4,8&STANDARD="
                    && trace["resolved"] == "ANT=1,2,4,8&STANDARD="
                    && trace["complete"] == true
            })),
        "missing resolver-emitted literal trace: {}",
        child["field_traces"]
    );
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn bundle_provenance_tracks_incomplete_reference() -> Result<()> {
    let mut arguments = context_macro_arguments()?;
    let text = arguments["files"][0]["text"]
        .as_str()
        .ok_or_else(|| script_audit_mcp::Error::Knowledge("missing MAIN_FLOW.ini text".into()))?
        .replace(
            "*V:6G_TX_TARGET-11AG_BW20_OFDM6_POWER#",
            "*V:6G_TX_TARGET-MISSING_POWER#",
        );
    arguments["files"][0]["text"] = serde_json::json!(text);
    let report = bundle_report_with_snapshot(arguments, fixture_snapshot()).await?;
    let child = report["execution"]
        .as_array()
        .and_then(|rows| {
            rows.iter().find(|row| {
                row["function"] == "TX_MULTI_VERIFICATION"
                    && row["file"] == "MACRO_LIST.ini"
                    && row["call_kind"] == "macro"
            })
        })
        .ok_or_else(|| script_audit_mcp::Error::Knowledge("missing expanded TX row".into()))?;
    assert!(
        child["field_traces"]
            .as_array()
            .is_some_and(
                |traces| traces.iter().any(|trace| trace["field"] == "parameters"
                    && trace["source"] == "macro_parameter"
                    && trace["complete"] == false)
            ),
        "{}",
        child["field_traces"]
    );
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn bundle_provenance_preserves_supplied_and_resolved_values() -> Result<()> {
    let report =
        bundle_report_with_snapshot(context_macro_arguments()?, fixture_snapshot()).await?;
    let execution = serde_json::to_string(&report["execution"])
        .map_err(|error| script_audit_mcp::Error::Knowledge(error.to_string()))?;
    assert!(!execution.contains("[REDACTED]"), "{execution}");
    assert!(
        report["execution"]
            .as_array()
            .is_some_and(|rows| rows.iter().any(|row| {
                row["call_kind"] == "macro"
                    && row["function"] == "TX_MULTI_VERIFICATION"
                    && row["redacted"] == false
                    && row["field_traces"].as_array().is_some_and(|traces| {
                        traces.iter().any(|trace| trace["resolved"] == "18dBm")
                    })
            })),
        "{}",
        report["execution"]
    );
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn bundle_catalog_keeps_function_identity_scope_overrides_and_global_fallback() -> Result<()>
{
    let mut snapshot = fixture_snapshot();
    for (source, interface) in [("BUILT-IN", "WIFI_TEST"), ("DLL", "OTHER")] {
        let mut function = snapshot.functions[1].clone();
        function.source = source.into();
        function.interface = interface.into();
        snapshot.functions.push(function);
    }
    snapshot.parameter_definitions[0].device_name.clear();
    snapshot.parameter_links[0].device_name.clear();
    for (scope, allowed) in [("STATION_A", "{7}"), ("UNRELATED", "{99}")] {
        let mut definition = snapshot.parameter_definitions[0].clone();
        definition.device_name = scope.into();
        definition.allowed_values = allowed.into();
        snapshot.parameter_definitions.push(definition);
        let mut link = snapshot.parameter_links[0].clone();
        link.device_name = scope.into();
        snapshot.parameter_links.push(link);
    }
    snapshot.criteria_links[0].device_name.clear();
    let mut criterion = snapshot.criteria_links[0].clone();
    criterion.device_name = "STATION_A".into();
    snapshot.criteria_links.push(criterion);
    for (device, scope, ant, expected) in [
        ("DLLWIFI_TEST#PROXY", Some("STATION_A"), "7", "valid"),
        ("DLLWIFI_TEST#PROXY", Some("STATION_A"), "15", "invalid"),
        ("DLLWIFI_TEST", None, "15,2", "valid"),
        ("DLLWIFI_TEST", Some("UNLISTED"), "15,2", "valid"),
        ("DLLWIFI_TEST", Some("UNLISTED"), "99", "invalid"),
        ("WIFI_TEST", None, "15", "incomplete"),
        ("DLLOTHER", None, "15", "incomplete"),
        ("DLLABSENT", None, "15", "invalid"),
    ] {
        let text = format!(
            "[TEST FLOW:Normal]\nRUN=\"RUN\"\n[RUN]\nA=\"{device}|TX_MULTI_VERIFICATION|ANT={ant}|POWER=5dB|0|QUIT|FAIL\"\n"
        );
        let mut request = typed_bundle(bundle_arguments(&text))?;
        request.device_scope = scope.map(str::to_owned);
        let report = typed_bundle_report(request, snapshot.clone()).await?;
        assert_eq!(report["layers"]["catalog"], expected, "{report}");
        assert_eq!(report["script_sections"][0]["rows"][0]["device"], device);
    }
    let mut ambiguous = snapshot;
    ambiguous.functions.push(ambiguous.functions[1].clone());
    let report = bundle_report_with_snapshot(
        bundle_arguments(concat!(
            "[TEST FLOW:Normal]\nRUN=\"RUN\"\n[RUN]\n",
            "A=\"DLLWIFI_TEST|TX_MULTI_VERIFICATION|ANT=15|NULL|1|QUIT|FAIL\"\n"
        )),
        ambiguous,
    )
    .await?;
    assert_eq!(report["layers"]["catalog"], "invalid", "{report}");
    assert!(report["diagnostics"].as_array().is_some_and(|issues| {
        issues
            .iter()
            .any(|issue| issue["code"] == "ambiguous_function")
    }));
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn bundle_catalog_reports_duplicate_literal_key_once() -> Result<()> {
    assert_bundle_duplicate_key_once("ANT=15&ANT=2").await
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn bundle_catalog_reports_duplicate_runtime_key_once() -> Result<()> {
    assert_bundle_duplicate_key_once("ANT=15&ANT=*E:Station-Ant#").await?;
    assert_bundle_duplicate_key_once("ANT=15&ANT=2,*E:Station-Ant#").await
}

#[cfg(feature = "mcp")]
async fn assert_bundle_duplicate_key_once(parameters: &str) -> Result<()> {
    let text = format!(
        "[TEST FLOW:Normal]\nRUN=\"RUN\"\n[RUN]\nA=\"DLLWIFI_TEST|TX_MULTI_VERIFICATION|{parameters}|NULL|1|QUIT|FAIL\"\n"
    );
    let report = bundle_report(bundle_arguments(&text)).await?;
    assert_eq!(report["status"], "invalid", "{report}");
    let diagnostics = report["diagnostics"]
        .as_array()
        .ok_or_else(|| script_audit_mcp::Error::Knowledge("missing diagnostics".into()))?;
    let duplicates: Vec<_> = diagnostics
        .iter()
        .filter(|issue| issue["code"] == "duplicate_key")
        .collect();
    assert_eq!(duplicates.len(), 1, "{parameters}: {duplicates:?}");
    assert_eq!(duplicates[0]["field"], "params.ANT");
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn bundle_catalog_requiredness_constraints_and_unknown_criteria_are_explicit() -> Result<()> {
    for (parameters, criteria, expected, code) in [
        ("NULL", "NULL", "invalid", "required"),
        ("ANT=15", "POWER=11dB", "invalid", "allowed_values"),
        ("ANT=x", "POWER=5dB", "invalid", "type_violation"),
        ("ANT=15,", "NULL", "invalid", "invalid_value"),
        ("ANT=15", "POWER=5", "invalid", "pattern_violation"),
        ("ANT=15&ANT=2", "NULL", "invalid", "duplicate_key"),
        ("ANT=15&", "NULL", "invalid", "invalid_assignment"),
        ("ANT=15", "UNKNOWN=5", "incomplete", "unknown_criteria_key"),
    ] {
        let text = format!(
            "[TEST FLOW:Normal]\nRUN=\"RUN\"\n[RUN]\nA=\"DLLWIFI_TEST|TX_MULTI_VERIFICATION|{parameters}|{criteria}|1|QUIT|FAIL\"\n"
        );
        let report = bundle_report(bundle_arguments(&text)).await?;
        assert_eq!(report["layers"]["catalog"], expected, "{report}");
        assert_eq!(report["source_files"][0]["text"], text);
        assert!(
            report["diagnostics"]
                .as_array()
                .is_some_and(
                    |issues| issues.iter().any(|issue| issue["layer"] == "catalog"
                        && issue["code"] == code
                        && issue["line"] == 4)
                ),
            "{report}"
        );
    }
    let mut snapshot = fixture_snapshot();
    snapshot.parameter_links[0].required = false;
    snapshot.parameter_definitions[0].required = true;
    let text = "[TEST FLOW:Normal]\nRUN=\"RUN\"\n[RUN]\nA=\"DLLWIFI_TEST|TX_MULTI_VERIFICATION|NULL|NULL|1|QUIT|FAIL\"\n";
    let report = bundle_report_with_snapshot(bundle_arguments(text), snapshot.clone()).await?;
    assert_eq!(report["layers"]["catalog"], "valid", "{report}");
    assert_eq!(report["execution"][0]["parameters"], "NULL");
    snapshot.criteria_links[0].required = true;
    let report = bundle_report_with_snapshot(bundle_arguments(text), snapshot).await?;
    assert_eq!(report["layers"]["catalog"], "invalid", "{report}");
    assert!(report["diagnostics"].as_array().is_some_and(|issues| {
        issues
            .iter()
            .any(|issue| issue["code"] == "required" && issue["field"] == "criteria.POWER")
    }));
    Ok(())
}

#[cfg(feature = "mcp")]
fn reference_wifi_initialization_snapshot() -> Snapshot {
    let mut snapshot = tx_plan_snapshot();
    snapshot
        .parameter_links
        .retain(|link| !matches!(link.name.as_str(), "BAND" | "FRAME_COUNT"));
    snapshot.functions.push(Function {
        source: "DLL".into(),
        interface: "WIFI_TEST".into(),
        name: "DUT_INITIALIZE".into(),
        convention: Some(2),
        ..Function::default()
    });
    for (name, pattern) in [
        ("BAND", "<band>"),
        ("PROJECT", "<project>"),
        ("WL_INTERFACE", "<interface>"),
    ] {
        if let Some(definition) = snapshot
            .parameter_definitions
            .iter_mut()
            .find(|definition| definition.name == name)
        {
            definition.value_pattern = pattern.into();
        } else {
            snapshot.parameter_definitions.push(Definition {
                name: name.into(),
                device_name: "WIFI_TEST".into(),
                kind: "string".into(),
                cardinality: "SINGLE".into(),
                value_pattern: pattern.into(),
                ..Definition::default()
            });
        }
        snapshot.parameter_links.push(Link {
            name: name.into(),
            function_source: "DLL".into(),
            function_name: "DUT_INITIALIZE".into(),
            device_name: "WIFI_TEST".into(),
            required: true,
            position: None,
        });
    }
    snapshot
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn reference_wifi_tx_criteria_keys_use_scoped_catalog_constraints() -> Result<()> {
    let mut snapshot = tx_plan_snapshot();
    for (name, kind, unit, pattern) in [
        ("MASK", "int", "", "<mask>"),
        ("FREQ_ERROR", "int", "PPM", "<limit>PPM"),
        (
            "LO_LEAKAGE",
            "string",
            "PPM",
            "<lower_limit>~<upper_limit>PPM",
        ),
        ("CSV_TAG", "string", "", "<tag>"),
    ] {
        snapshot.criteria_definitions.push(Definition {
            name: name.into(),
            device_name: "WIFI_TEST".into(),
            kind: kind.into(),
            unit: unit.into(),
            cardinality: "SINGLE".into(),
            value_pattern: pattern.into(),
            ..Definition::default()
        });
        snapshot.criteria_links.push(Link {
            name: name.into(),
            device_name: "WIFI_TEST".into(),
            function_source: "DLL".into(),
            function_name: "TX_MULTI_VERIFICATION".into(),
            required: false,
            position: None,
        });
    }
    let mut arguments = tx_plan_arguments()["bundle"].clone();
    let text = arguments["files"][0]["text"]
        .as_str()
        .ok_or_else(|| script_audit_mcp::Error::Knowledge("fixture text is missing".into()))?
        .replace(
            "EVM=<-35dB",
            "EVM=<-35dB&MASK=0&FREQ_ERROR=20PPM&LO_LEAKAGE=-90~-20PPM&CSV_TAG=_FIXTURE",
        );
    arguments["files"][0]["text"] = text.clone().into();
    let report = bundle_report_with_snapshot(arguments.clone(), snapshot.clone()).await?;
    assert_eq!(report["status"], "valid", "{report}");
    arguments["files"][0]["text"] = text.replace("MASK=0", "MASK=bad").into();
    let report = bundle_report_with_snapshot(arguments, snapshot).await?;
    assert_eq!(report["status"], "invalid", "{report}");
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn reference_wifi_band_requires_successful_validated_initialization() -> Result<()> {
    let snapshot = reference_wifi_initialization_snapshot();
    let measurement = "TX=\"DLLWIFI_TEST|TX_MULTI_VERIFICATION|ANT=1,2,4,8&STANDARD=11AG&FREQ=6115&BW=20&DATA_RATE=OFDM6&TX_TARGET_POWER=15.5dBm|POWER=-1~2dB&EVM=<-35dB|1|QUIT|FAIL\"\n";
    for (setup, matched) in [
        (
            "INIT=\"DLLWIFI_TEST|DUT_INITIALIZE|PROJECT=HH5K&BAND=6G&WL_INTERFACE=wl2|NULL|10000|NEXT|FAIL\"\n",
            true,
        ),
        (
            "INIT=\"DLLWIFI_TEST|DUT_INITIALIZE|PROJECT=HH5K&BAND=6G&WL_INTERFACE=wl2|NULL|10000|NEXT|NEXT\"\n",
            false,
        ),
        (
            "INIT=\"DLLWIFI_TEST|DUT_INITIALIZE|PROJECT=HH5K&BAND=5G&WL_INTERFACE=wl0|NULL|10000|NEXT|FAIL\"\n",
            false,
        ),
        (
            "INIT=\"DLLWIFI_TEST|DUT_INITIALIZE|PROJECT=HH5K&BAND=6G&WL_INTERFACE=wl2|NULL|10000|NEXT|FAIL\"\nRESELECT=\"DLLWIFI_TEST|DUT_INITIALIZE|PROJECT=HH5K&BAND=5G&WL_INTERFACE=wl0|NULL|10000|NEXT|FAIL\"\n",
            false,
        ),
        (
            "INIT=\"DLLWIFI_TEST|DUT_INITIALIZE|PROJECT=HH5K&BAND=6G&WL_INTERFACE=wl2|NULL|10000|NEXT|FAIL\"\nREMOVE=\"DLLWIFI_TEST|DUT_REMOVE|NULL|NULL|5000|NEXT|FAIL\"\n",
            false,
        ),
    ] {
        let mut arguments = tx_plan_arguments();
        arguments["plan"]["requirements"][0]["test"]["packet_count"] = serde_json::Value::Null;
        arguments["bundle"]["files"][0]["text"] =
            format!("[TEST FLOW:Normal]\nRUN=\"RUN\"\n[RUN]\n{setup}{measurement}").into();
        let request = serde_json::from_value(arguments)
            .map_err(|error| script_audit_mcp::Error::Knowledge(error.to_string()))?;
        let result = script_audit_mcp::mcp::McpServer::new(std::sync::Arc::new(
            CompositionCatalog(snapshot.clone()),
        ))
        .compare_plan_to_bundle(rmcp::handler::server::wrapper::Parameters(request))
        .await
        .map_err(|error| script_audit_mcp::Error::Knowledge(error.to_string()))?;
        let report = result.structured_content.ok_or_else(|| {
            script_audit_mcp::Error::Knowledge("comparison report is missing".into())
        })?;
        assert_eq!(
            report["coverage"][0]["status"] == "matched",
            matched,
            "{report}"
        );
    }
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn reference_tx_draft_does_not_invent_unlinked_band_or_unspecified_frame_count() -> Result<()>
{
    let snapshot = reference_wifi_initialization_snapshot();
    let mut arguments = reviewed_composition_arguments().await?;
    arguments["comparison"]["plan"]["requirements"][0]["test"]["packet_count"] =
        serde_json::Value::Null;
    arguments["review"] = serde_json::Value::Null;
    arguments["template_pack"]["approval"] = serde_json::Value::Null;
    let initial = compose_report_with_snapshot(arguments.clone(), snapshot.clone()).await?;
    for role in ["plan", "base", "settings"] {
        arguments["review"][role] = serde_json::json!({
            "kind":"synthetic_fixture", "approver":"reference regression",
            "evidence":"Synthetic test only; no operational approval",
            "subject_identity": initial["input_identities"][role]
        });
    }
    arguments["template_pack"]["approval"] = serde_json::json!({
        "kind":"synthetic_fixture", "approver":"reference regression",
        "evidence":"Synthetic test only; no operational approval",
        "subject_identity":initial["input_identities"]["template_pack"]
    });
    let draft = compose_report_with_snapshot(arguments.clone(), snapshot.clone()).await?;
    let main = draft["draft_files"][0]["text"]
        .as_str()
        .ok_or_else(|| script_audit_mcp::Error::Knowledge("draft text is missing".into()))?;
    let measurement = main
        .lines()
        .find(|line| line.starts_with("MEASURE="))
        .ok_or_else(|| {
            script_audit_mcp::Error::Knowledge(format!(
                "reference-shaped TX draft was not generated: {draft}"
            ))
        })?;
    assert!(!measurement.contains("BAND="), "{measurement}");
    assert!(!measurement.contains("FRAME_COUNT="), "{measurement}");
    assert!(
        measurement.contains("ANT=1,2,4,8&STANDARD=11AG"),
        "{measurement}"
    );
    assert_eq!(draft["ready_for_review"], false);
    assert_eq!(
        draft["comparison"]["coverage"][0]["status"], "unknown",
        "{draft}"
    );

    let mut initialized = arguments;
    let base = initialized["comparison"]["bundle"]["files"][0]["text"]
        .as_str()
        .ok_or_else(|| script_audit_mcp::Error::Knowledge("base text is missing".into()))?;
    initialized["comparison"]["bundle"]["files"][0]["text"] = format!("{}\r\n[INIT]\r\nSETUP=\"DLLWIFI_TEST|DUT_INITIALIZE|PROJECT=HH5K&BAND=6G&WL_INTERFACE=wl2|NULL|10000|NEXT|FAIL\"\r\n", base.replace("[TEST FLOW:Normal]\r\n", "[TEST FLOW:Normal]\r\nINIT=\"INIT\"\r\n")).into();
    let probe = compose_report_with_snapshot(initialized.clone(), snapshot.clone()).await?;
    for role in ["base", "settings"] {
        initialized["review"][role]["subject_identity"] = probe["input_identities"][role].clone();
    }
    let draft = compose_report_with_snapshot(initialized, snapshot).await?;
    assert_eq!(draft["comparison"]["mandatory"]["matched"], 1, "{draft}");
    assert_eq!(
        draft["comparison"]["validation"]["status"], "valid",
        "{draft}"
    );
    assert_eq!(draft["ready_for_review"], false);
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn live_catalog_wifi_patterns_preserve_explicit_catalog_requirements() -> Result<()> {
    let mut snapshot = tx_plan_snapshot();
    for definition in &mut snapshot.parameter_definitions {
        match definition.name.as_str() {
            "ANT" => {
                definition.kind = "int".into();
                definition.cardinality = "MULTIPLE".into();
                definition.value_pattern = "<ant1>,<ant2>,\u{2026}".into();
                definition.allowed_values = "{1,2,3,4,7,8,15}".into();
            }
            "STANDARD" => {
                definition.value_pattern = "11<generation>".into();
                definition.allowed_values = "[A-Z0-9]".into();
            }
            "DATA_RATE" => {
                definition.kind = "int".into();
                definition.value_pattern = "MCS<index>\nOFDM<index>\nCCK<index>".into();
                definition.allowed_values = "[0..99]".into();
            }
            "TX_TARGET_POWER" => {
                definition.kind = "double".into();
                definition.unit = "dBm".into();
                definition.value_pattern = "<value>dBm".into();
                definition.allowed_values = "[0..24]".into();
            }
            _ => {}
        }
    }
    let arguments = tx_plan_arguments();
    let report = bundle_report_with_snapshot(arguments["bundle"].clone(), snapshot.clone()).await?;
    assert_eq!(report["status"], "valid", "{report}");
    let draft =
        compose_report_with_snapshot(reviewed_composition_arguments().await?, snapshot.clone())
            .await?;
    assert_eq!(draft["comparison"]["mandatory"]["matched"], 1, "{draft}");
    assert_eq!(draft["diffs"].as_array().map(Vec::len), Some(2), "{draft}");

    for name in ["BAND", "FRAME_COUNT", "TX_TARGET_POWER"] {
        let mut incomplete = snapshot.clone();
        if name == "TX_TARGET_POWER" {
            for definition in &mut incomplete.parameter_definitions {
                if definition.name == name {
                    definition.kind = "int".into();
                }
            }
        } else {
            incomplete.parameter_links.retain(|link| link.name != name);
        }
        let report = bundle_report_with_snapshot(arguments["bundle"].clone(), incomplete).await?;
        assert_eq!(report["status"], "invalid", "{report}");
        assert!(
            report["diagnostics"]
                .as_array()
                .is_some_and(|issues| issues.iter().any(|issue| {
                    issue["field"] == format!("params.{name}") && issue["severity"] == "error"
                })),
            "{report}"
        );
    }
    for (before, after) in [
        ("OFDM6", "OFDM100"),
        ("ANT=1,2,4,8", "ANT=99"),
        ("11AG", "11ag"),
    ] {
        let mut invalid = arguments["bundle"].clone();
        let text = invalid["files"][0]["text"]
            .as_str()
            .ok_or_else(|| script_audit_mcp::Error::Knowledge("fixture text is missing".into()))?
            .replace(before, after);
        invalid["files"][0]["text"] = text.into();
        let report = bundle_report_with_snapshot(invalid, snapshot.clone()).await?;
        assert_eq!(report["status"], "invalid", "{report}");
        assert!(
            report["diagnostics"]
                .as_array()
                .is_some_and(|issues| issues.iter().any(|issue| {
                    issue["code"] == "allowed_values" && issue["severity"] == "error"
                })),
            "{report}"
        );
    }
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn live_catalog_unused_optional_fields_do_not_block_bundle_or_draft() -> Result<()> {
    let mut snapshot = tx_plan_snapshot();
    snapshot.criteria_definitions.push(Definition {
        name: "MASK".into(),
        device_name: "WIFI_TEST".into(),
        kind: "int".into(),
        cardinality: "SINGLE".into(),
        ..Definition::default()
    });
    snapshot.criteria_links.push(Link {
        name: "MASK".into(),
        function_source: "DLL".into(),
        function_name: "TX_MULTI_VERIFICATION".into(),
        device_name: "WIFI_TEST".into(),
        required: false,
        position: None,
    });
    let arguments = tx_plan_arguments();
    let report = bundle_report_with_snapshot(arguments["bundle"].clone(), snapshot.clone()).await?;
    assert_eq!(report["status"], "valid", "{report}");
    let draft =
        compose_report_with_snapshot(reviewed_composition_arguments().await?, snapshot.clone())
            .await?;
    assert_eq!(draft["comparison"]["mandatory"]["matched"], 1, "{draft}");
    assert_eq!(draft["diffs"].as_array().map(Vec::len), Some(2), "{draft}");

    let mut supplied = arguments["bundle"].clone();
    let text = supplied["files"][0]["text"]
        .as_str()
        .ok_or_else(|| script_audit_mcp::Error::Knowledge("fixture text is missing".into()))?
        .replace("POWER=-1~2dB", "MASK=1&POWER=-1~2dB");
    supplied["files"][0]["text"] = text.into();
    let report = bundle_report_with_snapshot(supplied, snapshot).await?;
    assert_eq!(report["status"], "incomplete", "{report}");
    assert!(
        report["diagnostics"]
            .as_array()
            .is_some_and(|issues| issues.iter().any(|issue| {
                issue["field"] == "criteria.MASK" && issue["severity"] == "unsupported"
            })),
        "{report}"
    );
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn bundle_catalog_orphans_and_unsupported_knowledge_never_pass_or_fill_defaults() -> Result<()>
{
    let text = "[TEST FLOW:Normal]\nRUN=\"RUN\"\n[RUN]\nA=\"DLLWIFI_TEST|TX_MULTI_VERIFICATION|ANT=15|NULL|1|QUIT|FAIL\"\n";
    for (change, code) in [
        ("orphan", "missing_definition"),
        ("wrong_scope", "missing_definition"),
        ("type", "unsupported_type"),
        ("cardinality", "unsupported_cardinality"),
        ("pattern", "unsupported_pattern"),
        ("constraint", "unsupported_constraint"),
        ("profile", "unsupported_grammar"),
    ] {
        let mut snapshot = fixture_snapshot();
        match change {
            "orphan" => {
                snapshot.parameter_definitions.remove(0);
            }
            "wrong_scope" => snapshot.parameter_definitions[0].device_name = "UNRELATED".into(),
            "type" => snapshot.parameter_definitions[0].kind = "opaque".into(),
            "cardinality" => snapshot.parameter_definitions[0].cardinality = "UNKNOWN".into(),
            "pattern" => snapshot.parameter_definitions[0].value_pattern = "[<optional>]".into(),
            "constraint" => {
                snapshot.parameter_definitions[0].allowed_values = "unreviewed prose".into()
            }
            "profile" => snapshot.functions[1].convention = None,
            _ => unreachable!(),
        }
        let report = bundle_report_with_snapshot(bundle_arguments(text), snapshot.clone()).await?;
        assert_eq!(
            report["layers"]["catalog"], "incomplete",
            "{change}: {report}"
        );
        assert_eq!(report["status"], "incomplete", "{change}: {report}");
        assert!(
            report["diagnostics"]
                .as_array()
                .is_some_and(|issues| issues.iter().any(|issue| issue["code"] == code
                    && issue["severity"] == "unsupported"
                    && issue["file"] == "MAIN_FLOW.ini"
                    && issue["line"] == 4)),
            "{report}"
        );
        let missing = text.replace("ANT=15", "NULL");
        let report = bundle_report_with_snapshot(bundle_arguments(&missing), snapshot).await?;
        assert_eq!(report["status"], "invalid", "{change}: {report}");
        assert_eq!(report["execution"][0]["parameters"], "NULL");
    }
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn bundle_catalog_reused_schema_keeps_diagnostics_row_specific() -> Result<()> {
    let mut snapshot = fixture_snapshot();
    snapshot.criteria_definitions[0].value_pattern = "[<optional>]".into();
    let text = concat!(
        "[TEST FLOW:Normal]\nRUN=\"RUN\"\n[RUN]\n",
        "A=\"DLLWIFI_TEST|TX_MULTI_VERIFICATION|ANT=15|NULL|1|NEXT|FAIL\"\n",
        "B=\"DLLwifi_test#QUICK|tx_multi_verification|ANT=999|NULL|1|NEXT|FAIL\"\n",
        "C=\"DLLWIFI_TEST|TX_MULTI_VERIFICATION|ANT=2|POWER=5dB|1|NEXT|FAIL\"\n",
        "D=\"DLLWIFI_TEST|TX_MULTI_VERIFICATION|ANT=15|NULL|1|QUIT|FAIL\"\n",
    );
    let report = bundle_report_with_snapshot(bundle_arguments(text), snapshot).await?;
    let issues: Vec<_> = report["diagnostics"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|issue| issue["layer"] == "catalog")
        .map(|issue| {
            (
                issue["row"].as_str(),
                issue["field"].as_str(),
                issue["code"].as_str(),
            )
        })
        .collect();
    assert_eq!(
        issues,
        [
            (Some("B"), Some("params.ANT"), Some("allowed_values")),
            (
                Some("C"),
                Some("criteria.POWER"),
                Some("unsupported_pattern"),
            ),
        ],
        "{report}"
    );
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn bundle_catalog_schema_uncertainty_preserves_assignment_errors() -> Result<()> {
    let mut snapshot = fixture_snapshot();
    snapshot
        .parameter_links
        .push(snapshot.parameter_links[0].clone());
    for (parameters, criteria) in [
        ("ANT=15&ANT=2", "NULL"),
        ("ANT=15&ANT=*E:Station-Ant#", "NULL"),
        ("ANT=*E:Station-Ant#&ANT=15", "NULL"),
        ("ANT=15", "POWER=5dB&POWER=*E:Station-Power#"),
    ] {
        let text = format!(
            "[TEST FLOW:Normal]\nRUN=\"RUN\"\n[RUN]\nA=\"DLLWIFI_TEST|TX_MULTI_VERIFICATION|{parameters}|{criteria}|1|QUIT|FAIL\"\n"
        );
        let report = bundle_report_with_snapshot(bundle_arguments(&text), snapshot.clone()).await?;
        assert_eq!(report["status"], "invalid", "{report}");
        for code in ["knowledge_error", "duplicate_key"] {
            assert!(
                report["diagnostics"].as_array().is_some_and(|issues| issues
                    .iter()
                    .any(|issue| issue["layer"] == "catalog" && issue["code"] == code)),
                "{report}"
            );
        }
    }
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn bundle_catalog_cached_schema_error_keeps_second_row_diagnostics() -> Result<()> {
    let mut snapshot = fixture_snapshot();
    snapshot
        .parameter_links
        .push(snapshot.parameter_links[0].clone());
    let text = concat!(
        "[TEST FLOW:Normal]\nRUN=\"RUN\"\n[RUN]\n",
        "A=\"DLLWIFI_TEST|TX_MULTI_VERIFICATION|ANT=15|NULL|1|NEXT|FAIL\"\n",
        "B=\"DLLWIFI_TEST|TX_MULTI_VERIFICATION|ANT=15&ANT=2|NULL|1|QUIT|FAIL\"\n",
    );
    let report = bundle_report_with_snapshot(bundle_arguments(text), snapshot).await?;
    assert_eq!(report["status"], "invalid", "{report}");
    let diagnostics = || {
        report["diagnostics"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|issue| issue["layer"] == "catalog")
    };
    for (row, line, code, field) in [
        ("A", 4, "knowledge_error", "function"),
        ("B", 5, "knowledge_error", "function"),
        ("B", 5, "duplicate_key", "params.ANT"),
    ] {
        assert!(
            diagnostics().any(|issue| issue["row"] == row
                && issue["line"] == line
                && issue["file"] == "MAIN_FLOW.ini"
                && issue["section"] == "RUN"
                && issue["code"] == code
                && issue["field"] == field),
            "missing {code} at RUN/{row}:{line}: {report}"
        );
    }
    assert_eq!(
        diagnostics()
            .filter(|issue| issue["code"] == "duplicate_key")
            .count(),
        1,
        "{report}"
    );
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn bundle_catalog_checks_resolved_macro_contexts_static_values_and_raw_payloads() -> Result<()>
{
    let main = concat!(
        "[TEST FLOW:Normal]\nRUN=\"RUN\"\n[RUN]\n",
        "A=\"MACRO|MEASURE|ANTS=15,2|LIMIT=5dB|1|NEXT|FAIL\"\n",
        "B=\"MACRO|MEASURE|ANTS=999|LIMIT=5dB|1|QUIT|FAIL\"\n"
    );
    let mut arguments = bundle_arguments(main);
    arguments["files"].as_array_mut().ok_or_else(|| script_audit_mcp::Error::Knowledge("fixture files missing".into()))?
        .push(serde_json::json!({"name":"MACRO_LIST.ini", "text":concat!(
            "[MEASURE]\n",
            "TX=\"DLLWIFI_TEST#QUICK|TX_MULTI_VERIFICATION|ANT=*V:Macro-Param_ANTS#|POWER=*V:Macro-Criteria_LIMIT#|0|PASS|FAIL\"\n"
        )}));
    let report = bundle_report(arguments).await?;
    assert_eq!(report["layers"]["references"], "valid", "{report}");
    assert_eq!(report["layers"]["catalog"], "invalid", "{report}");
    let errors = report["diagnostics"]
        .as_array()
        .ok_or_else(|| script_audit_mcp::Error::Knowledge("missing diagnostics".into()))?
        .iter()
        .filter(|issue| issue["layer"] == "catalog" && issue["severity"] == "error")
        .collect::<Vec<_>>();
    assert_eq!(errors.len(), 1, "{report}");
    assert_eq!(errors[0]["code"], "allowed_values");
    assert_eq!(errors[0]["file"], "MACRO_LIST.ini");
    assert_eq!(errors[0]["line"], 2);
    assert_eq!(errors[0]["row"], "TX");
    assert!(
        errors[0]["evidence"]
            .as_str()
            .is_some_and(|evidence| evidence.contains("call_site=row:1")),
        "{report}"
    );
    let text = "[TEST FLOW:Normal]\nRUN=\"RUN\"\n[RUN]\nA=\"DLLWIFI_TEST|TX_MULTI_VERIFICATION|*V:Settings#|POWER=5dB|NULL|QUIT|FAIL\"\n";
    let mut arguments = bundle_arguments(text);
    arguments["files"]
        .as_array_mut()
        .ok_or_else(|| script_audit_mcp::Error::Knowledge("fixture files missing".into()))?
        .push(serde_json::json!({"name":"SETTINGS.ini", "text":"[Settings]\nANT=15,2\n"}));
    let report = bundle_report(arguments).await?;
    assert_eq!(report["status"], "valid", "{report}");
    assert_eq!(
        report["script_sections"][0]["rows"][0]["parameters"],
        "*V:Settings#"
    );
    let raw = "[TEST FLOW:Normal]\nRUN=\"RUN\"\n[RUN]\nA=\"SSH|OPEN|DUT@echo a=b&next|root#|NULL|QUIT|FAIL\"\n";
    let report = bundle_report(bundle_arguments(raw)).await?;
    assert_eq!(report["status"], "valid", "{report}");
    assert_eq!(report["source_files"][0]["text"], raw);
    assert_eq!(
        fixture()
            .validate_line("SSH|OPEN|DUT@echo a=b&next|root#|5000|NEXT|FAIL", None)?
            .status,
        ValidationStatus::Valid
    );
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn bundle_catalog_checks_raw_ping_parameters_and_named_criteria() -> Result<()> {
    let mut snapshot = fixture_snapshot();
    snapshot.functions.push(Function {
        source: "BUILT-IN".into(),
        interface: "TEST PROGRAM".into(),
        name: "CMD_PING".into(),
        convention: Some(1),
        ..Function::default()
    });
    let field = |name: &str, kind: &str| Definition {
        name: name.into(),
        device_name: "TEST PROGRAM".into(),
        kind: kind.into(),
        cardinality: "SINGLE".into(),
        value_pattern: "<value>".into(),
        ..Definition::default()
    };
    let link = |name: &str| Link {
        name: name.into(),
        function_source: "BUILT-IN".into(),
        function_name: "CMD_PING".into(),
        device_name: "TEST PROGRAM".into(),
        position: None,
        required: true,
    };
    snapshot
        .parameter_definitions
        .push(field("COMMAND", "string"));
    snapshot.parameter_links.push(link("COMMAND"));
    for (name, kind) in [("PassN", "int"), ("TTL", "int"), ("Connect", "string")] {
        snapshot.criteria_definitions.push(field(name, kind));
        snapshot.criteria_links.push(link(name));
    }
    let command = "ping 192.0.2.1 -n 3 & echo a=b,ok";
    for (criteria, expected, issue_code) in [
        ("PassN=3&TTL=64&Connect=TRUE", "valid", None),
        (
            "PassN=3&TTL=64&TTL=65&Connect=TRUE",
            "invalid",
            Some("duplicate_key"),
        ),
        (
            "PassN=3&TTL=bad&Connect=TRUE",
            "invalid",
            Some("type_violation"),
        ),
        (
            "PassN=3&TTL&Connect=TRUE",
            "invalid",
            Some("invalid_assignment"),
        ),
    ] {
        let line = format!("Test Program|CMD_PING|{command}|{criteria}|20000|QUIT|FAIL");
        let text = format!("[TEST FLOW:Normal]\nRUN=\"RUN\"\n[RUN]\nA=\"{line}\"\n");
        let report = bundle_report_with_snapshot(bundle_arguments(&text), snapshot.clone()).await?;
        assert_eq!(report["layers"]["catalog"], expected, "{report}");
        assert_eq!(report["execution"][0]["parameters"], command);
        if let Some(code) = issue_code {
            assert!(
                report["diagnostics"]
                    .as_array()
                    .is_some_and(
                        |issues| issues.iter().any(|issue| issue["layer"] == "catalog"
                            && issue["line"] == 4
                            && issue["code"] == code)
                    ),
                "{report}"
            );
        } else {
            assert_eq!(
                Engine::new(snapshot.clone())
                    .validate_line(&line, None)?
                    .status,
                ValidationStatus::Incomplete
            );
        }
    }
    for (params, expected) in [
        ("*V:Settings-Command#", "valid"),
        ("*V:Settings#", "incomplete"),
    ] {
        let text = format!(
            "[TEST FLOW:Normal]\nRUN=\"RUN\"\n[RUN]\nA=\"Test Program|CMD_PING|{params}|PassN=3&TTL=64&Connect=TRUE|20000|QUIT|FAIL\"\n"
        );
        let mut arguments = bundle_arguments(&text);
        arguments["files"].as_array_mut()
            .ok_or_else(|| script_audit_mcp::Error::Knowledge("fixture files missing".into()))?
            .push(serde_json::json!({"name":"RD_SETTING.ini", "text":format!("[Settings]\nCommand={command}\n")}));
        let report = bundle_report_with_snapshot(arguments, snapshot.clone()).await?;
        assert_eq!(report["layers"]["catalog"], expected, "{report}");
        assert_eq!(report["layers"]["references"], "valid", "{report}");
        assert_eq!(report["source_files"][0]["text"], text);
        assert_eq!(
            report["diagnostics"]
                .as_array()
                .is_some_and(|issues| issues.iter().any(|issue| issue["code"]
                    == "CATALOG_SECTION_EXPANSION_UNCHECKED"
                    && issue["field"] == "params")),
            expected == "incomplete",
            "{report}"
        );
    }
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn bundle_catalog_selects_iplas_write_data_shape_per_row() -> Result<()> {
    let mut snapshot = fixture_snapshot();
    snapshot.functions.push(Function {
        source: "BUILT-IN".into(),
        interface: "IPLAS".into(),
        name: "WRITE_DATA".into(),
        convention: Some(1),
        ..Function::default()
    });
    for name in ["Project", "TSP"] {
        snapshot.parameter_definitions.push(Definition {
            name: name.into(),
            device_name: "IPLAS".into(),
            kind: "string".into(),
            cardinality: "SINGLE".into(),
            value_pattern: "<value>".into(),
            ..Definition::default()
        });
        snapshot.parameter_links.push(Link {
            name: name.into(),
            function_source: "BUILT-IN".into(),
            function_name: "WRITE_DATA".into(),
            device_name: "IPLAS".into(),
            position: None,
            required: true,
        });
    }
    let named = "Project=HH5K&TSP=Wireless_Test_2_5G|NULL|NULL";
    let raw = "Type|Offline|5000";
    for (first, second, expected, code) in [
        (named, raw, "valid", None),
        (raw, named, "valid", None),
        (
            "Project=HH5K&Project=HH5K&TSP=Wireless_Test_2_5G|NULL|NULL",
            raw,
            "invalid",
            Some("duplicate_key"),
        ),
        (
            named,
            "Type|Offline|NULL",
            "incomplete",
            Some("CATALOG_VARIANT_UNCHECKED"),
        ),
        (
            raw,
            "Project=HH5K&TSP=Wireless_Test_2_5G|Offline|5000",
            "incomplete",
            Some("CATALOG_VARIANT_UNCHECKED"),
        ),
    ] {
        let text = format!(
            "[TEST FLOW:Normal]\nRUN=\"RUN\"\n[RUN]\nA=\"IPLAS|WRITE_DATA|{first}|NEXT|FAIL\"\nB=\"IPLAS|WRITE_DATA|{second}|QUIT|FAIL\"\n"
        );
        let report = bundle_report_with_snapshot(bundle_arguments(&text), snapshot.clone()).await?;
        assert_eq!(report["layers"]["catalog"], expected, "{report}");
        assert_eq!(report["source_files"][0]["text"], text);
        if let Some(code) = code {
            assert!(
                report["diagnostics"].as_array().is_some_and(|issues| issues
                    .iter()
                    .any(|issue| issue["layer"] == "catalog" && issue["code"] == code)),
                "{report}"
            );
        }
    }
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn bundle_catalog_keeps_osp_proxy_payloads_mode_specific() -> Result<()> {
    let mut snapshot = fixture_snapshot();
    snapshot.functions.push(Function {
        source: "DLL".into(),
        interface: "OSP".into(),
        name: "VERIFICATION_TX_POWER".into(),
        convention: Some(2),
        ..Function::default()
    });
    for (criteria, name, kind) in [
        (false, "FREQ", "string"),
        (false, "ANT", "string"),
        (true, "POWER_SPEC", "string"),
        (true, "RETRY", "int"),
    ] {
        let (definitions, links) = if criteria {
            (
                &mut snapshot.criteria_definitions,
                &mut snapshot.criteria_links,
            )
        } else {
            (
                &mut snapshot.parameter_definitions,
                &mut snapshot.parameter_links,
            )
        };
        definitions.push(Definition {
            name: name.into(),
            device_name: "OSP".into(),
            kind: kind.into(),
            cardinality: "SINGLE".into(),
            value_pattern: "<value>".into(),
            ..Definition::default()
        });
        links.push(Link {
            name: name.into(),
            function_source: "DLL".into(),
            function_name: "VERIFICATION_TX_POWER".into(),
            device_name: "OSP".into(),
            position: None,
            required: true,
        });
    }
    let text = concat!(
        "[TEST FLOW:Normal]\nRUN=\"RUN\"\n[RUN]\n",
        "A=\"DLLOSP#PROXY|VERIFICATION_TX_POWER|FREQ=2442MHZ&*V:ProxySetup#|POWER_SPEC=5&RETRY=3|20000|NEXT|FAIL\"\n",
        "B=\"DLLOSP|VERIFICATION_TX_POWER|FREQ=2442MHZ&ANT=ANT_1|POWER_SPEC=5&RETRY=3|20000|NEXT|FAIL\"\n",
        "C=\"DLLOSP#QUICK|VERIFICATION_TX_POWER|FREQ=2442MHZ&ANT=ANT_1|POWER_SPEC=5&RETRY=3|20000|QUIT|FAIL\"\n",
    );
    for (setup, expected, duplicate) in [
        ("[ProxySetup]\nANT=ANT_1\n", "incomplete", false),
        ("[ProxySetup]\nANT=ANT_1\nFREQ=2442MHZ\n", "invalid", true),
    ] {
        let mut arguments = bundle_arguments(text);
        arguments["files"]
            .as_array_mut()
            .ok_or_else(|| script_audit_mcp::Error::Knowledge("fixture files missing".into()))?
            .push(serde_json::json!({"name":"RD_SETTING.ini", "text":setup}));
        let report = bundle_report_with_snapshot(arguments, snapshot.clone()).await?;
        assert_eq!(report["layers"]["catalog"], expected, "{report}");
        let catalog = report["diagnostics"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|issue| issue["layer"] == "catalog")
            .collect::<Vec<_>>();
        assert_eq!(
            catalog.iter().filter(|issue| issue["row"] == "A").count(),
            usize::from(duplicate),
            "{report}"
        );
        assert_eq!(
            catalog.iter().any(|issue| issue["row"] == "A"
                && issue["code"] == "duplicate_key"
                && issue["field"] == "params.FREQ"),
            duplicate,
            "{report}"
        );
        for row in ["B", "C"] {
            assert!(
                catalog
                    .iter()
                    .any(|issue| issue["row"] == row && issue["code"] == "unsupported_grammar"),
                "{report}"
            );
        }
        assert_eq!(report["execution"][0]["device"], "DLLOSP#PROXY");
    }
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn bundle_catalog_keeps_unaudited_dispatch_suffixes_incomplete() -> Result<()> {
    for (mode, ant, expected) in [
        ("UNPROVEN", "15", "incomplete"),
        ("UNPROVEN", "999", "invalid"),
        ("*E:Station-Mode#", "999", "invalid"),
    ] {
        let text = format!(
            "[TEST FLOW:Normal]\nRUN=\"RUN\"\n[RUN]\nA=\"DLLWIFI_TEST#{mode}|TX_MULTI_VERIFICATION|ANT={ant}|NULL|1|QUIT|FAIL\"\n"
        );
        let report = bundle_report(bundle_arguments(&text)).await?;
        assert_eq!(report["layers"]["structure"], "incomplete", "{report}");
        assert_eq!(report["layers"]["catalog"], expected, "{report}");
        assert_eq!(report["status"], expected, "{report}");
        assert_eq!(report["source_files"][0]["text"], text);
        assert_eq!(
            report["execution"][0]["device"],
            format!("DLLWIFI_TEST#{mode}")
        );
    }
    assert!(
        fixture()
            .get_function("DLLWIFI_TEST#UNPROVEN", "TX_MULTI_VERIFICATION", None)
            .is_err()
    );
    // The lowercase dll prefix strips the suffix the same way: an unaudited
    // mode degrades the row to `incomplete` instead of failing `invalid_input`.
    let text = "[TEST FLOW:Normal]\nRUN=\"RUN\"\n[RUN]\nA=\"dllwifi_test#UNPROVEN|TX_MULTI_VERIFICATION|ANT=15|NULL|1|QUIT|FAIL\"\n";
    let report = bundle_report(bundle_arguments(text)).await?;
    assert_eq!(report["layers"]["catalog"], "incomplete", "{report}");
    assert_eq!(report["status"], "incomplete", "{report}");
    assert_eq!(report["execution"][0]["device"], "dllwifi_test#UNPROVEN");
    let text = "[TEST FLOW:Normal]\nRUN=\"RUN\"\n[RUN]\nA=\"dllwifi_test#QUICK|TX_MULTI_VERIFICATION|ANT=15,2|POWER=5dB|20000|QUIT|FAIL\"\n";
    let report = bundle_report(bundle_arguments(text)).await?;
    assert_eq!(report["layers"]["catalog"], "valid", "{report}");
    assert_eq!(report["status"], "valid", "{report}");
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn bundle_catalog_rejects_literal_assignment_syntax_around_unknown_values() -> Result<()> {
    for (parameters, criteria) in [
        ("ANT=15", "POWER=*E:Station-Power#=5dB"),
        ("ANT=*E:Station-Ant#=15", "NULL"),
        ("ANT =*E:Station-Ant#", "NULL"),
        ("ANT=15", "*E:Station-Key#=5=bad"),
    ] {
        let text = format!(
            "[TEST FLOW:Normal]\nRUN=\"RUN\"\n[RUN]\nA=\"DLLWIFI_TEST|TX_MULTI_VERIFICATION|{parameters}|{criteria}|1|QUIT|FAIL\"\n"
        );
        let report = bundle_report(bundle_arguments(&text)).await?;
        assert_eq!(report["layers"]["catalog"], "invalid", "{report}");
        assert_eq!(report["status"], "invalid", "{report}");
        assert!(
            report["diagnostics"].as_array().is_some_and(|issues| {
                issues.iter().any(|issue| {
                    issue["code"] == "invalid_assignment" && issue["severity"] == "error"
                })
            }),
            "{report}"
        );
    }
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn bundle_catalog_checks_real_parameter_and_criteria_positions() -> Result<()> {
    let text = concat!(
        "[TEST FLOW:Normal]\nRUN = \"RUN\"\n[RUN]\n",
        "A = \"DLLWIFI_TEST#QUICK|TX_MULTI_VERIFICATION|ANT=15,2|POWER=5dB|20000|QUIT|FAIL|ERRCODE:opaque\"\n"
    );
    let report = bundle_report(bundle_arguments(text)).await?;
    assert_eq!(report["layers"]["catalog"], "valid", "{report}");
    assert_eq!(report["status"], "valid", "{report}");
    assert_eq!(report["source_files"][0]["text"], text);
    assert_eq!(
        report["script_sections"][0]["rows"][0]["parameters"],
        "ANT=15,2"
    );
    assert_eq!(
        report["script_sections"][0]["rows"][0]["criteria"],
        "POWER=5dB"
    );
    assert_eq!(report["execution"][0]["device"], "DLLWIFI_TEST#QUICK");
    let swapped = text.replace("ANT=15,2|POWER=5dB", "POWER=5dB|ANT=15,2");
    let report = bundle_report(bundle_arguments(&swapped)).await?;
    assert_eq!(report["layers"]["catalog"], "invalid", "{report}");
    assert!(
        report["diagnostics"]
            .as_array()
            .is_some_and(
                |issues| issues.iter().any(|issue| issue["layer"] == "catalog"
                    && issue["code"] == "unknown_parameter"
                    && issue["file"] == "MAIN_FLOW.ini"
                    && issue["line"] == 4
                    && issue["section"] == "RUN"
                    && issue["row"] == "A")
            )
    );
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn bundle_catalog_defers_dynamic_values_without_hiding_literal_errors() -> Result<()> {
    for (parameters, criteria, expected) in [
        ("ANT=*E:Station-Ant#", "POWER=5dB", "incomplete"),
        ("ANT=*V:Absent-Ant#", "POWER=5dB", "incomplete"),
        ("*E:Station-Parameters#", "POWER=5dB", "incomplete"),
        ("ANT=999,*E:Station-Ant#", "POWER=5dB", "invalid"),
        ("ANT=*E:Station-Ant#", "POWER=11dB", "invalid"),
    ] {
        let text = format!(
            "[TEST FLOW:Normal]\nRUN=\"RUN\"\n[RUN]\nA=\"DLLWIFI_TEST|TX_MULTI_VERIFICATION|{parameters}|{criteria}|NULL|QUIT|FAIL\"\n"
        );
        let report = bundle_report(bundle_arguments(&text)).await?;
        assert_eq!(report["layers"]["catalog"], expected, "{report}");
        assert!(
            report["diagnostics"]
                .as_array()
                .is_some_and(
                    |issues| issues.iter().any(|issue| issue["layer"] == "catalog"
                        && issue["code"] == "CATALOG_VALUE_UNCHECKED"
                        && issue["severity"] == "unsupported"
                        && issue["line"] == 4)
                ),
            "{report}"
        );
        if expected == "invalid" {
            assert_eq!(report["status"], "invalid", "{report}");
            assert!(
                report["diagnostics"].as_array().is_some_and(|issues| issues
                    .iter()
                    .any(|issue| issue["layer"] == "catalog" && issue["code"] == "allowed_values")),
                "{report}"
            );
        }
    }
    let report = bundle_report(bundle_arguments(concat!(
        "[TEST FLOW:Normal]\nRUN=\"RUN\"\n[RUN]\n",
        "A=\"*E:Station-Device#|TX_MULTI_VERIFICATION|ANT=15|NULL|1|QUIT|FAIL\"\n"
    )))
    .await?;
    assert_eq!(report["layers"]["catalog"], "incomplete", "{report}");
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn bundle_resolves_supplied_static_references_and_locates_missing_keys() -> Result<()> {
    let text = "[TEST FLOW:Normal]\nRUN = \"RUN\"\n[RUN]\nA = \"DLL|F|*V:Settings-Channel#|NULL|1|QUIT|FAIL\"\n";
    let mut arguments = bundle_arguments(text);
    arguments["files"]
        .as_array_mut()
        .ok_or_else(|| script_audit_mcp::Error::Knowledge("fixture files missing".into()))?
        .push(serde_json::json!({"name":"SETTINGS.ini","text":"[Settings]\nChannel = \"6115\"\n"}));
    let report = bundle_report(arguments.clone()).await?;
    assert_eq!(report["layers"]["references"], "valid", "{report}");
    assert_eq!(report["execution"][0]["parameters"], "6115");
    assert_eq!(report["execution"][0]["reachability"], "reachable");
    assert_eq!(report["source_files"][0]["text"], text);
    arguments["files"][1]["text"] = "[Settings]\nOther = \"0\"\n".into();
    let report = bundle_report(arguments).await?;
    assert_eq!(report["layers"]["references"], "invalid", "{report}");
    assert!(
        report["diagnostics"]
            .as_array()
            .is_some_and(|issues| issues.iter().any(|issue| issue["code"]
                == "REFERENCE_KEY_MISSING"
                && issue["file"] == "MAIN_FLOW.ini"
                && issue["line"] == 4
                && issue["section"] == "RUN"
                && issue["row"] == "A"
                && issue["field"] == "parameters"))
    );
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn bundle_dut_slot_resolves_only_the_selected_settings() -> Result<()> {
    let text = concat!(
        "[TEST FLOW:Normal]\nRUN = \"RUN\"\n[RUN]\n",
        "A = \"DLL|F|*V:Setting-Channel#|*V:Setting#|1|QUIT|FAIL\"\n",
    );
    let mut arguments = bundle_arguments(text);
    arguments["files"]
        .as_array_mut()
        .ok_or_else(|| script_audit_mcp::Error::Knowledge("fixture files missing".into()))?
        .push(serde_json::json!({"name":"FACTORY_SETTING.ini","text":
            "[Setting:1]\nChannel=6115\n[Setting:2]\nChannel=6275\n[Setting:3]\nOther=0\n"
        }));

    let report = bundle_report(arguments.clone()).await?;
    assert_eq!(report["layers"]["references"], "incomplete", "{report}");
    assert_eq!(report["execution"][0]["parameters"], "*V:Setting-Channel#");
    assert_eq!(report["execution"][0]["criteria"], "*V:Setting#");
    assert!(
        report["diagnostics"]
            .as_array()
            .is_some_and(|issues| issues
                .iter()
                .any(|issue| issue["code"] == "DUT_SLOT_REQUIRED"
                    && issue["severity"] == "unsupported"
                    && issue["line"] == 4
                    && issue["field"] == "parameters"))
    );

    for (key, value) in [
        ("dut_slot", serde_json::json!(1)),
        ("device_scope", serde_json::json!("SSH")),
        ("sensitive_values", serde_json::json!([])),
    ] {
        let mut legacy = arguments.clone();
        legacy[key] = value;
        assert!(typed_bundle(legacy).is_err(), "accepted legacy {key}");
    }
    let mut request = typed_bundle(arguments.clone())?;
    for (slot, channel, criteria) in [(1, "6115", "Channel=6115"), (2, "6275", "Channel=6275")] {
        request.dut_slot = Some(slot);
        let report = typed_bundle_report(request.clone(), fixture_snapshot()).await?;
        assert_eq!(report["layers"]["references"], "valid", "{report}");
        assert_eq!(report["execution"][0]["parameters"], channel);
        assert_eq!(report["execution"][0]["criteria"], criteria);
        assert_eq!(report["source_files"][0]["text"], text);
    }

    for (slot, code) in [
        (3, "REFERENCE_KEY_MISSING"),
        (4, "REFERENCE_SECTION_MISSING"),
    ] {
        request.dut_slot = Some(slot);
        let report = typed_bundle_report(request.clone(), fixture_snapshot()).await?;
        assert_eq!(report["layers"]["references"], "invalid", "{report}");
        assert!(report["diagnostics"].as_array().is_some_and(|issues| {
            issues
                .iter()
                .any(|issue| issue["code"] == code && issue["field"] == "parameters")
        }));
    }

    arguments["files"][1]["text"] = "[Setting]\nChannel=2412\n".into();
    let report = bundle_report(arguments).await?;
    assert_eq!(report["layers"]["references"], "valid", "{report}");
    assert_eq!(report["execution"][0]["parameters"], "2412");

    request.dut_slot = Some(0);
    assert!(matches!(request.check_bounds(),
        Err(script_audit_mcp::Error::InvalidInput { field, .. }) if field == "dut_slot"
    ));
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn bundle_macro_calls_keep_arguments_returns_and_reachability_separate() -> Result<()> {
    let mut arguments = bundle_arguments(concat!(
        "[TEST FLOW:Normal]\nRUN = \"RUN\"\nAFTER = \"AFTER\"\n[RUN]\n",
        "FIRST = \"MACRO|MEASURE|CHANNEL=6115|LIMIT=-35|1|SECOND|FIRST_FAIL\"\n",
        "SECOND = \"MACRO|MEASURE|CHANNEL=6275|LIMIT=-32|1|NEXT|SECOND_FAIL\"\n",
        "FIRST_FAIL = \"DLL|CLEAN_FIRST|NULL|NULL|1|FAIL|FAIL\"\n",
        "SECOND_FAIL = \"DLL|CLEAN_SECOND|NULL|NULL|1|FAIL|FAIL\"\n",
        "DEAD = \"DLL|NOT_COVERAGE|NULL|NULL|1|PASS|FAIL\"\n",
        "; COMMENTED = \"DLL|NOT_COVERAGE|NULL|NULL|1|PASS|FAIL\"\n",
        "[AFTER]\nDONE = \"DLL|SAVE|NULL|NULL|1|NEXT|FAIL\"\n",
    ));
    arguments["files"].as_array_mut().ok_or_else(||
        script_audit_mcp::Error::Knowledge("fixture files missing".into()))?
        .push(serde_json::json!({"name":"MACRO_LIST.ini","text":
            "[MEASURE]\nREAD = \"DLL|MEASURE|*V:Macro-Param_CHANNEL#|POWER=*V:Macro-Criteria_LIMIT#|1|QUIT|FAIL\"\n"
        }));
    let report = bundle_report(arguments).await?;
    assert_eq!(report["layers"]["references"], "valid", "{report}");
    assert_eq!(report["layers"]["control_flow"], "valid", "{report}");
    let rows = report["execution"]
        .as_array()
        .ok_or_else(|| script_audit_mcp::Error::Knowledge("execution evidence missing".into()))?;
    let reads: Vec<_> = rows
        .iter()
        .filter(|row| row["function"] == "MEASURE" && row["device"] == "DLL")
        .collect();
    assert_eq!(reads.len(), 2);
    assert_eq!(reads[0]["parameters"], "6115");
    assert_eq!(reads[1]["parameters"], "6275");
    assert_eq!(reads[0]["criteria"], "POWER=-35");
    assert_eq!(reads[1]["criteria"], "POWER=-32");
    assert_ne!(reads[0]["call_site"], reads[1]["call_site"]);
    assert!(reads.iter().all(|row| row["reachability"] == "reachable"));
    assert!(
        rows.iter()
            .any(|row| row["row"] == "DEAD" && row["reachability"] == "unreachable")
    );
    assert!(!rows.iter().any(|row| row["row"] == "COMMENTED"));
    let edges = report["execution_edges"]
        .as_array()
        .ok_or_else(|| script_audit_mcp::Error::Knowledge("execution edges missing".into()))?;
    let first_fail = rows
        .iter()
        .find(|row| row["row"] == "FIRST_FAIL")
        .ok_or_else(|| script_audit_mcp::Error::Knowledge("first failure row missing".into()))?;
    let second_fail = rows
        .iter()
        .find(|row| row["row"] == "SECOND_FAIL")
        .ok_or_else(|| script_audit_mcp::Error::Knowledge("second failure row missing".into()))?;
    assert!(edges.iter().any(|edge| edge["source"] == reads[0]["id"]
        && edge["kind"] == "macro_failure"
        && edge["target"] == first_fail["id"]));
    assert!(edges.iter().any(|edge| edge["source"] == reads[1]["id"]
        && edge["kind"] == "macro_failure"
        && edge["target"] == second_fail["id"]));
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn bundle_reference_uncertainty_is_located_bounded_and_never_borrows_runtime_values()
-> Result<()> {
    for (value, settings, status, code) in [
        (
            "*#:",
            "[Settings]\nChannel=6115\n",
            "invalid",
            "REFERENCE_MALFORMED",
        ),
        (
            "*V:Missing-Key#",
            "[Settings]\nChannel=6115\n",
            "invalid",
            "REFERENCE_SECTION_MISSING",
        ),
        (
            "*V:Settings-#",
            "[Settings]\nChannel=6115\n",
            "invalid",
            "REFERENCE_MALFORMED",
        ),
        (
            "*V:Settings-Channel",
            "[Settings]\nChannel=6115\n",
            "invalid",
            "REFERENCE_MALFORMED",
        ),
        (
            "*V:Settings-Channel#",
            "[Settings]\nChannel=6115\nChannel=6275\n",
            "invalid",
            "REFERENCE_AMBIGUOUS",
        ),
        (
            "*V:Settings#",
            "[Settings]\nChannel=6115\nchannel=6275\n",
            "invalid",
            "REFERENCE_AMBIGUOUS",
        ),
        (
            "*V:Settings-*V:Macro-Param_KEY##",
            "[Settings]\nChannel=6115\n",
            "incomplete",
            "MACRO_ARGUMENT_UNBOUND",
        ),
        (
            "*E:Settings-Channel#",
            "[Settings]\nChannel=6115\n",
            "incomplete",
            "RUNTIME_REFERENCE_UNCHECKED",
        ),
        (
            "*I:Settings-Channel#",
            "[Settings]\nChannel=6115\n",
            "incomplete",
            "RUNTIME_REFERENCE_UNCHECKED",
        ),
        (
            "*T:Settings-Channel#",
            "[Settings]\nChannel=6115\n",
            "incomplete",
            "RUNTIME_REFERENCE_UNCHECKED",
        ),
    ] {
        let text = format!(
            "[TEST FLOW:Normal]\nRUN=\"RUN\"\n[RUN]\nA=\"DLL|F|{value}|NULL|1|QUIT|FAIL\"\n"
        );
        let mut arguments = bundle_arguments(&text);
        arguments["runtime_bindings"] =
            serde_json::json!([{"reference":"*E:Settings-Channel#","value":"6115"}]);
        arguments["files"]
            .as_array_mut()
            .ok_or_else(|| script_audit_mcp::Error::Knowledge("files missing".into()))?
            .push(serde_json::json!({"name":"SETTINGS.ini","text":settings}));
        let report = bundle_report(arguments).await?;
        assert_eq!(report["layers"]["references"], status, "{value}: {report}");
        assert!(
            report["diagnostics"]
                .as_array()
                .is_some_and(|issues| issues.iter().any(|issue| issue["code"] == code
                    && issue["line"] == 4
                    && issue["field"] == "parameters")),
            "{value}: {report}"
        );
        assert_eq!(report["execution"][0]["references"], "unknown");
        assert_eq!(report["runtime_verification"], "unchecked");
        assert_eq!(report["source_files"][0]["text"], text);
    }
    let mut arguments = bundle_arguments(
        "[TEST FLOW:Normal]\nRUN=\"RUN\"\n[RUN]\nA=\"DLL|F|literal*text *V:Settings-Channel#|NULL|1|QUIT|FAIL\"\n",
    );
    arguments["files"]
        .as_array_mut()
        .ok_or_else(|| script_audit_mcp::Error::Knowledge("files missing".into()))?
        .push(serde_json::json!({"name":"SETTINGS.ini","text":"[Settings]\nChannel=6115\n"}));
    let report = bundle_report(arguments).await?;
    assert_eq!(report["execution"][0]["parameters"], "literal*text 6115");
    let report = bundle_report(bundle_arguments(concat!(
        "[TEST FLOW:Normal]\nRUN=\"RUN\"\n[RUN]\n",
        "WRITE=\"Test Program|SFIS_TO_VAR|GOLDEN|NULL|1|NEXT|FAIL\"\n",
        "READ=\"DLL|F|*V:GOLDEN#|NULL|1|QUIT|FAIL\"\n",
        "[GOLDEN]\nVALUE=stale\n"
    )))
    .await?;
    assert_eq!(report["layers"]["references"], "incomplete", "{report}");
    assert_eq!(report["execution"][1]["references"], "unknown");
    for (device, function, parameters, reference) in [
        (
            "DLLGoldenKV",
            "RECORD_TESTRESULT",
            "RECORD_TIMES=1",
            "*V:DLL_GoldenKV#",
        ),
        (
            "DLLGoldenKV",
            "RECORD_TESTRESULT",
            "RECORD_TIMES=1",
            "*V:DLL_GoldenKV-RECORD_TIMES#",
        ),
        (
            "DLLGoldenKV",
            "*V:Settings-Function#",
            "RECORD_TIMES=1",
            "*V:DLL_GoldenKV#",
        ),
        (
            "*V:Settings-Device#",
            "RECORD_TESTRESULT",
            "RECORD_TIMES=1",
            "*V:DLL_GoldenKV#",
        ),
        (
            "DLLGoldenKV",
            "RECORD_TESTRESULT",
            "*V:Settings-Parameters#",
            "*V:DLL_GoldenKV#",
        ),
    ] {
        let text = format!(
            "[TEST FLOW:Normal]\nRUN=\"RUN\"\n[RUN]\nWRITE=\"{device}|{function}|{parameters}|NULL|1|NEXT|FAIL\"\nREAD=\"DLL|F|{reference}|NULL|1|QUIT|FAIL\"\n[DLL_GoldenKV]\nRECORD_TIMES=stale\n[Settings]\nFunction=RECORD_TESTRESULT\nDevice=DLLGoldenKV\nParameters=RECORD_TIMES=1\n"
        );
        let report = bundle_report(bundle_arguments(&text)).await?;
        assert_eq!(report["layers"]["references"], "incomplete", "{report}");
        assert_eq!(report["execution"][1]["references"], "unknown");
        assert_ne!(report["execution"][1]["parameters"], "RECORD_TIMES=stale");
    }
    let early = "EARLY=\"DLLGoldenKV|*V:Control-Function#|RECORD_TIMES=1|NULL|1|NEXT|FAIL\"\n";
    let writer = "WRITE=\"Test Program|*V:Settings-Function#|Control|NULL|1|NEXT|FAIL\"\n";
    for rows in [format!("{early}{writer}"), format!("{writer}{early}")] {
        let text = format!(
            "[TEST FLOW:Normal]\nRUN=\"RUN\"\n[RUN]\n{rows}READ=\"DLL|F|*V:DLL_GoldenKV#|NULL|1|QUIT|FAIL\"\n[Control]\nFunction=F\n[Settings]\nFunction=SFIS_TO_VAR\n[DLL_GoldenKV]\nRECORD_TIMES=stale\n"
        );
        let report = bundle_report(bundle_arguments(&text)).await?;
        assert_eq!(report["execution"][2]["references"], "unknown", "{report}");
        assert!(report["diagnostics"].as_array().is_some_and(|issues| {
            issues
                .iter()
                .any(|issue| issue["code"] == "RUNTIME_WRITER_UNCHECKED")
        }));
    }
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn bundle_nested_and_indirect_references_resolve_within_limits() -> Result<()> {
    let base = "[Settings]\nChannel=*V:Other-Channel#\nBand=2G\n[Other]\nChannel=6115\n[2G_LIMIT]\nPOWER=18\n[Gold]\nName=GOLDEN\n[GOLDEN]\nX=1\n";
    for (value, extra, status, resolved, code) in [
        ("*V:Settings-Channel#", "", "valid", Some("6115"), None),
        (
            "*V:*V:Settings-Band#_LIMIT-POWER#",
            "",
            "valid",
            Some("18"),
            None,
        ),
        (
            "*V:Loop-A#",
            "[Loop]\nA=*V:Loop-B#\nB=*V:Loop-A#\n",
            "incomplete",
            None,
            Some("REFERENCE_LIMIT"),
        ),
        (
            "*V:*V:Settings-Band#_MISSING-POWER#",
            "",
            "invalid",
            None,
            Some("REFERENCE_SECTION_MISSING"),
        ),
        (
            "*V:*V:Gold-Name#-X#",
            "",
            "incomplete",
            None,
            Some("RUNTIME_VALUE_UNCHECKED"),
        ),
    ] {
        let text = format!(
            "[TEST FLOW:Normal]\nRUN=\"RUN\"\n[RUN]\nWRITE=\"Test Program|SFIS_TO_VAR|GOLDEN|NULL|1|NEXT|FAIL\"\nA=\"DLL|F|{value}|NULL|1|QUIT|FAIL\"\n{base}{extra}"
        );
        let report = bundle_report(bundle_arguments(&text)).await?;
        assert_eq!(report["layers"]["references"], status, "{value}: {report}");
        let rows = report["execution"]
            .as_array()
            .ok_or_else(|| script_audit_mcp::Error::Knowledge("execution missing".into()))?;
        let row = rows
            .iter()
            .find(|row| row["row"] == "A")
            .ok_or_else(|| script_audit_mcp::Error::Knowledge("row A missing".into()))?;
        if let Some(resolved) = resolved {
            assert_eq!(row["parameters"], resolved, "{value}: {report}");
            assert_ne!(row["references"], "unknown", "{value}: {report}");
        }
        if let Some(code) = code {
            assert!(
                report["diagnostics"]
                    .as_array()
                    .is_some_and(|issues| issues.iter().any(|issue| issue["code"] == code)),
                "{value}: {report}"
            );
        }
    }
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn bundle_record_writer_with_unresolved_parameters_masks_only_its_target() -> Result<()> {
    let text = concat!(
        "[TEST FLOW:Normal]\nRUN=\"RUN\"\n[RUN]\n",
        "WRITE=\"DLLGoldenKV|RECORD_TESTRESULT|RECORD_TIMES=*E:Run-Count#|NULL|1|NEXT|FAIL\"\n",
        "READ=\"DLL|F|*V:Other-Channel#|NULL|1|NEXT|FAIL\"\n",
        "COUNT=\"DLL|F|*V:DLL_GoldenKV-RECORD_TIMES#|NULL|1|QUIT|FAIL\"\n",
        "[Other]\nChannel=6115\n[DLL_GoldenKV]\nRECORD_TIMES=stale\n"
    );
    let report = bundle_report(bundle_arguments(text)).await?;
    let rows = report["execution"]
        .as_array()
        .ok_or_else(|| script_audit_mcp::Error::Knowledge("execution missing".into()))?;
    let find = |name: &str| rows.iter().find(|row| row["row"] == name).cloned();
    let read =
        find("READ").ok_or_else(|| script_audit_mcp::Error::Knowledge("READ missing".into()))?;
    assert_eq!(read["parameters"], "6115", "{report}");
    assert_ne!(read["references"], "unknown", "{report}");
    let count =
        find("COUNT").ok_or_else(|| script_audit_mcp::Error::Knowledge("COUNT missing".into()))?;
    assert_eq!(count["references"], "unknown", "{report}");
    assert_ne!(count["parameters"], "stale");
    assert!(!report["diagnostics"].as_array().is_some_and(|issues| {
        issues
            .iter()
            .any(|issue| issue["code"] == "RUNTIME_WRITER_UNCHECKED")
    }));
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn bundle_budgets_fallthrough_and_unsupported_macros_keep_honest_execution_evidence()
-> Result<()> {
    let finite = concat!(
        "[TEST FLOW:Normal]\nRUN=\"RUN\"\nAFTER=\"AFTER\"\n[RUN#Retry:2]\n",
        "BODY#Retry:3=\"DLL|F|NULL|NULL|1|LOOP_ROW|FAIL\"\n",
        "LOOP_ROW=\"Test Program|LOOP|TEST_COUNT,5|NULL|1|BODY|NEXT\"\n",
        "[AFTER]\nDONE=\"DLL|SAVE|NULL|NULL|1|NEXT|FAIL\"\n"
    );
    let report = bundle_report(bundle_arguments(finite)).await?;
    assert_eq!(report["layers"]["control_flow"], "valid", "{report}");
    assert_eq!(report["execution"][0]["row_retry"], 3);
    assert_eq!(report["execution"][0]["item_retry"], 2);
    assert_eq!(report["execution"][1]["loop_budget"], 5);
    assert_eq!(report["execution"][2]["reachability"], "reachable");
    assert!(
        report["execution_edges"]
            .as_array()
            .is_some_and(|edges| edges.iter().any(|edge| edge["source"] == "row:1"
                && edge["target"] == "row:2"
                && edge["kind"] == "fail"))
    );
    assert!(!report["diagnostics"].to_string().contains("infinite"));
    for (header, label) in [("RUN", "A#Retry:4294967296"), ("RUN#Retry:4294967296", "A")] {
        let text = format!(
            "[TEST FLOW:Normal]\nRUN=\"RUN\"\n[{header}]\n{label}=\"DLL|F|NULL|NULL|1|NEXT|FAIL\"\n"
        );
        let report = bundle_report(bundle_arguments(&text)).await?;
        assert_eq!(report["layers"]["control_flow"], "incomplete", "{report}");
        assert!(report["diagnostics"].as_array().is_some_and(|issues| {
            issues
                .iter()
                .any(|issue| issue["code"] == "RETRY_BUDGET_UNSUPPORTED")
        }));
    }
    for (body, code) in [
        (
            "NESTED=\"MACRO|CHILD|NULL|NULL|1|QUIT|FAIL\"",
            "MACRO_EXPANSION_UNSUPPORTED",
        ),
        (
            "NESTED=\"MACRO|OUTER|NULL|NULL|1|QUIT|FAIL\"",
            "MACRO_RECURSION_UNSUPPORTED",
        ),
        (
            "LAST=\"DLL|F|NULL|NULL|1|NEXT|NEXT\"",
            "MACRO_FALLTHROUGH_UNSUPPORTED",
        ),
    ] {
        let mut arguments = bundle_arguments(concat!(
            "[TEST FLOW:Normal]\nRUN=\"RUN\"\n[RUN]\n",
            "CALL=\"MACRO|OUTER|NULL|NULL|1|AFTER|FAIL\"\n",
            "AFTER=\"DLL|SAVE|NULL|NULL|1|QUIT|FAIL\"\n"
        ));
        arguments["files"].as_array_mut().ok_or_else(|| script_audit_mcp::Error::Knowledge("files missing".into()))?
            .push(serde_json::json!({"name":"MACRO_LIST.ini","text":format!("[OUTER]\n{body}\n[CHILD]\nLEAF=\"DLL|CHILD_WORK|NULL|NULL|1|QUIT|FAIL\"\n")}));
        let report = bundle_report(arguments).await?;
        assert_eq!(report["layers"]["control_flow"], "incomplete", "{report}");
        assert!(
            report["diagnostics"]
                .as_array()
                .is_some_and(|issues| issues.iter().any(|issue| issue["code"] == code)),
            "{report}"
        );
        assert_eq!(
            report["execution"][1]["reachability"], "unknown",
            "{report}"
        );
        if code == "MACRO_EXPANSION_UNSUPPORTED" {
            assert!(
                report["execution"].as_array().is_some_and(|rows| {
                    rows.iter().any(|row| {
                        row["function"] == "CHILD_WORK" && row["reachability"] == "unknown"
                    })
                }),
                "{report}"
            );
        }
    }
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn bundle_reports_resolved_branch_label_ambiguity_like_literal() -> Result<()> {
    use serde_json::json;

    for (pass_path, destination, status, code) in [
        ("B", "B", "incomplete", "BRANCH_LABEL_AMBIGUOUS"),
        (
            "*V:Routes-After#",
            "B",
            "incomplete",
            "BRANCH_LABEL_AMBIGUOUS",
        ),
        (
            "*V:Routes-After#",
            "ABSENT",
            "invalid",
            "BRANCH_TARGET_MISSING",
        ),
    ] {
        let text = format!(
            concat!(
                "[TEST FLOW:Normal]\nRUN=\"RUN\"\n[RUN]\n",
                "A=\"DLLWIFI_TEST|TX_MULTI_VERIFICATION|ANT=15|NULL|1|{}|FAIL\"\n",
                "B=\"DLLWIFI_TEST|TX_MULTI_VERIFICATION|ANT=15|NULL|1|PASS|FAIL\"\n",
                "B=\"DLLWIFI_TEST|TX_MULTI_VERIFICATION|ANT=15|NULL|1|PASS|FAIL\"\n",
            ),
            pass_path
        );
        let mut arguments = bundle_arguments(&text);
        arguments["files"]
            .as_array_mut()
            .ok_or_else(|| script_audit_mcp::Error::Knowledge("fixture files missing".into()))?
            .push(json!({"name":"SETTINGS.ini","text":format!("[Routes]\nAfter={destination}\n")}));
        let report = bundle_report(arguments).await?;
        let case = format!("{pass_path} -> {destination}");
        assert_eq!(report["execution"][0]["pass_path"], destination, "{case}");
        let diagnostics = report["diagnostics"].as_array().ok_or_else(|| {
            script_audit_mcp::Error::Knowledge("missing bundle diagnostics".into())
        })?;
        let codes: Vec<_> = diagnostics.iter().map(|issue| &issue["code"]).collect();
        assert_eq!(codes, [code], "{case}");
        assert_eq!(report["layers"]["control_flow"], status, "{case}");
        assert_eq!(report["status"], status, "{case}");
    }
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn bundle_resolved_control_fields_and_missing_call_arguments_are_not_confused() -> Result<()>
{
    let text = concat!(
        "[TEST FLOW:Normal]\nRUN=\"RUN\"\n[RUN]\n",
        "CALL=\"MACRO|*V:Routes-Procedure#|CHANNEL=6115|LIMIT=-35|*V:Routes-Timeout#|*V:Routes-After#|FAIL\"\n",
        "AFTER=\"DLL|SAVE|NULL|NULL|1|NEXT|FAIL\"\n",
    );
    let mut arguments = bundle_arguments(text);
    arguments["files"].as_array_mut().ok_or_else(|| script_audit_mcp::Error::Knowledge("files missing".into()))?
        .extend([
            serde_json::json!({"name":"SETTINGS.ini","text":"[Routes]\nProcedure=MEASURE\nTimeout=1\nAfter=AFTER\n"}),
            serde_json::json!({"name":"MACRO_LIST.ini","text":"[MEASURE]\nREAD=\"DLL|F|*V:Macro-Param_CHANNEL#|*V:Macro-Criteria_LIMIT#|1|QUIT|FAIL\"\n"}),
        ]);
    let report = bundle_report(arguments.clone()).await?;
    assert_eq!(report["layers"]["structure"], "valid", "{report}");
    assert_eq!(report["layers"]["control_flow"], "valid", "{report}");
    assert_eq!(report["layers"]["references"], "valid", "{report}");
    for (params, status, code) in [
        ("NULL", "invalid", "MACRO_ARGUMENT_MISSING"),
        (
            "CHANNEL=6115&CHANNEL=6275",
            "invalid",
            "MACRO_ARGUMENT_AMBIGUOUS",
        ),
        (
            "unaudited-positional",
            "incomplete",
            "MACRO_ARGUMENT_CONTRACT_UNSUPPORTED",
        ),
    ] {
        let mut request = arguments.clone();
        request["files"][0]["text"] = text.replace("CHANNEL=6115", params).into();
        let report = bundle_report(request).await?;
        assert_eq!(report["layers"]["references"], status, "{params}: {report}");
        assert!(
            report["diagnostics"]
                .as_array()
                .is_some_and(|issues| issues.iter().any(|issue| issue["code"] == code
                    && issue["file"] == "MACRO_LIST.ini"
                    && issue["line"] == 2
                    && issue["field"] == "parameters")),
            "{report}"
        );
    }
    let report = bundle_report(bundle_arguments(concat!(
        "[TEST FLOW:Normal]\nRUN=\"RUN\"\n[RUN]\n",
        "SELECT=\"DLL|F|NULL|NULL|1|*E:Routes-After#|FAIL\"\n",
        "MAYBE=\"DLL|MEASURE|NULL|NULL|1|QUIT|FAIL\"\n"
    )))
    .await?;
    assert_eq!(report["layers"]["control_flow"], "incomplete", "{report}");
    assert_eq!(report["status"], "invalid", "{report}");
    assert_eq!(report["execution"][1]["reachability"], "unknown");
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn bundle_reference_and_graph_work_limits_are_explicit_and_request_local() -> Result<()> {
    for (token_count, value) in [
        (32, "1".to_string()),
        (1, "x".repeat(2048)),
        (40, "x".repeat(1024)),
    ] {
        let calls = (0..80)
            .map(|index| format!("CALL{index}=\"MACRO|READ|NULL|NULL|1|NEXT|FAIL\"\n"))
            .collect::<String>();
        let rows = (0..30)
            .map(|index| {
                format!(
                    "ROW{index}=\"DLL|F|{}|NULL|1|{}|FAIL\"\n",
                    "*V:Settings-Value#".repeat(token_count),
                    if index == 29 { "QUIT" } else { "NEXT" }
                )
            })
            .collect::<String>();
        let mut arguments =
            bundle_arguments(&format!("[TEST FLOW:Normal]\nRUN=\"RUN\"\n[RUN]\n{calls}"));
        arguments["files"].as_array_mut().ok_or_else(|| script_audit_mcp::Error::Knowledge("files missing".into()))?
            .extend([
                serde_json::json!({"name":"MACRO_LIST.ini","text":format!("[READ]\n{rows}")}),
                serde_json::json!({"name":"SETTINGS.ini","text":format!("[Settings]\nValue={value}\n")}),
            ]);
        let report = bundle_report(arguments).await?;
        assert_eq!(report["layers"]["references"], "incomplete");
        assert!(report["diagnostics"].as_array().is_some_and(|issues| {
            issues
                .iter()
                .any(|issue| issue["code"] == "REFERENCE_LIMIT")
        }));
        assert!(
            report["execution"]
                .as_array()
                .is_some_and(|rows| rows.iter().any(|row| row["references"] == "unknown"))
        );
    }
    let rows = (0..300)
        .map(|index| format!("ROW{index}=\"DLL|F|NULL|NULL|1|*E:Routing-Next#|FAIL\"\n"))
        .collect::<String>();
    let report = bundle_report(bundle_arguments(&format!(
        "[TEST FLOW:Normal]\nRUN=\"RUN\"\n[RUN]\n{rows}"
    )))
    .await?;
    assert!(
        report["execution_edges"]
            .as_array()
            .is_some_and(|edges| edges.len() <= 65_536)
    );
    assert!(report["diagnostics"].as_array().is_some_and(|issues| {
        issues
            .iter()
            .any(|issue| issue["code"] == "EXECUTION_EDGE_LIMIT")
    }));
    assert!(
        report["execution"]
            .as_array()
            .is_some_and(|rows| rows.iter().all(|row| row["reachability"] == "unknown"))
    );
    let rows = (0..400)
        .map(|index| format!("LOOP{index}=\"Test Program|LOOP|TEST_COUNT,5|NULL|1|QUIT|NEXT\"\n"))
        .collect::<String>();
    let report = bundle_report(bundle_arguments(&format!(
        "[TEST FLOW:Normal]\nRUN=\"RUN\"\n[RUN]\n{rows}"
    )))
    .await?;
    assert_eq!(report["layers"]["control_flow"], "incomplete", "{report}");
    assert!(report["diagnostics"].as_array().is_some_and(|issues| {
        issues
            .iter()
            .any(|issue| issue["code"] == "LOOP_ANALYSIS_LIMIT")
    }));
    let report = bundle_report(bundle_arguments(
        "[TEST FLOW:Normal]\nRUN=\"RUN\"\n[RUN]\nA=\"DLL|F|NULL|NULL|1|NEXT|FAIL\"\n",
    ))
    .await?;
    assert_eq!(report["layers"]["references"], "valid");
    assert_eq!(report["layers"]["control_flow"], "valid");
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn bundle_macro_terminal_outcomes_and_exhausted_loop_paths_are_explicit() -> Result<()> {
    for terminal in ["PASS", "END", "FAIL", "QUIT"] {
        let mut arguments = bundle_arguments(concat!(
            "[TEST FLOW:Normal]\nRUN=\"RUN\"\n[RUN]\n",
            "CALL=\"MACRO|WORK|NULL|NULL|1|SUCCESS|FAILURE\"\n",
            "SUCCESS=\"DLL|SUCCESS_WORK|NULL|NULL|1|PASS|FAIL\"\n",
            "FAILURE=\"DLL|FAILURE_WORK|NULL|NULL|1|FAIL|FAIL\"\n"
        ));
        arguments["files"].as_array_mut().ok_or_else(|| script_audit_mcp::Error::Knowledge("files missing".into()))?
            .push(serde_json::json!({"name":"MACRO_LIST.ini","text":format!("[WORK]\nSTEP=\"DLL|F|NULL|NULL|1|{terminal}|{terminal}\"\n")}));
        let report = bundle_report(arguments).await?;
        assert_eq!(report["layers"]["control_flow"], "valid", "{report}");
        assert_eq!(
            report["execution"][1]["reachability"],
            if terminal == "FAIL" {
                "unreachable"
            } else {
                "reachable"
            }
        );
        assert_eq!(
            report["execution"][2]["reachability"],
            if ["PASS", "END"].contains(&terminal) {
                "unreachable"
            } else {
                "reachable"
            }
        );
    }
    for failure in ["BODY", "*V:Routes-Reenter#"] {
        let text = format!(
            "[TEST FLOW:Normal]\nRUN=\"RUN\"\n[RUN#Retry:2]\nBODY#Retry:3=\"DLL|F|NULL|NULL|1|LOOP_ROW|FAIL\"\nLOOP_ROW=\"Test Program|LOOP|TEST_COUNT,5|NULL|1|BODY|{failure}\"\n[Routes]\nReenter=BODY\n"
        );
        let report = bundle_report(bundle_arguments(&text)).await?;
        assert_eq!(report["layers"]["control_flow"], "incomplete", "{report}");
        assert!(report["diagnostics"].as_array().is_some_and(|issues| {
            issues
                .iter()
                .any(|issue| issue["code"] == "LOOP_EXHAUSTION_UNCHECKED")
        }));
    }
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn bundle_auxiliary_references_and_dynamic_dispatch_remain_inspectable() -> Result<()> {
    let mut arguments = bundle_arguments(
        "[TEST FLOW:Normal]\nRUN=\"RUN\"\n[RUN]\nA=\"DLL|F|NULL|NULL|1|NEXT|FAIL\"\n",
    );
    arguments["files"]
        .as_array_mut()
        .ok_or_else(|| script_audit_mcp::Error::Knowledge("files missing".into()))?
        .push(
            serde_json::json!({"name":"SETTINGS.ini","text":"[Settings]\nAlias=*V:Missing-Key#\n"}),
        );
    let report = bundle_report(arguments).await?;
    assert_eq!(report["layers"]["references"], "invalid", "{report}");
    assert!(
        report["diagnostics"]
            .as_array()
            .is_some_and(|issues| issues.iter().any(|issue| issue["code"]
                == "REFERENCE_SECTION_MISSING"
                && issue["file"] == "SETTINGS.ini"
                && issue["line"] == 2
                && issue["section"] == "Settings"
                && issue["row"] == "Alias"
                && issue["field"] == "value"))
    );
    let report = bundle_report(bundle_arguments(concat!(
        "[TEST FLOW:Normal]\nRUN=\"RUN\"\n[RUN]\n",
        "A=\"*E:Dispatch-Device#|F|NULL|NULL|1|NEXT|FAIL\"\n",
        "B=\"DLL|MEASURE|NULL|NULL|1|NEXT|FAIL\"\n"
    )))
    .await?;
    assert_eq!(report["layers"]["control_flow"], "incomplete", "{report}");
    assert_eq!(report["execution"][1]["reachability"], "unknown");
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn bundle_dialect_preserves_rows_and_reports_compatibility() -> Result<()> {
    let prefix = "[TEST FLOW:Normal]\nRUN = \"RUN\"\n[RUN]\n";
    for (payload, expected, code) in [
        (
            "DLLQSPR#QUICK|FUNC|ANT=1|POWER=5dB|NULL|QUIT|FAIL",
            "valid",
            None,
        ),
        (
            "DLLOSP#PROXY|FUNC|NULL|NULL|0|QUIT|FAIL|ErrCode:opaque",
            "valid",
            None,
        ),
        (
            "DLLQSPR|FUNC|NULL|NULL|100|QUIT|FAIL|ErrCODE:alias: with spaces",
            "valid",
            None,
        ),
        (
            "DLLQSPR|FUNC|NULL|NULL|100|QUIT|FAIL|ERRCODE:opaque",
            "valid",
            None,
        ),
        (
            "DLLQSPR|FUNC|NULL|NULL|100|QUIT|FAIL|ErrorCode:opaque",
            "invalid",
            Some("ERROR_CODE_FORMAT"),
        ),
        (
            "DLLQSPR|FUNC|NULL|NULL|100|QUIT|FAIL|errcode:opaque",
            "invalid",
            Some("ERROR_CODE_FORMAT"),
        ),
        (
            "DLLQSPR|FUNC|NULL|NULL|100|QUIT|FAIL|ERRCODE:   ",
            "invalid",
            Some("ERROR_CODE_FORMAT"),
        ),
        (
            "DLLQSPR|FUNC|NULL|NULL|100|QUIT|FAIL|",
            "invalid",
            Some("ERROR_CODE_FORMAT"),
        ),
        (
            "DLLQSPR|FUNC|NULL|NULL|1",
            "invalid",
            Some("FUNCTION_FIELD_COUNT"),
        ),
        (
            "DLLQSPR|FUNC|NULL|NULL|1|QUIT|FAIL||description",
            "invalid",
            Some("FUNCTION_EXTRA_FIELDS"),
        ),
        (
            "DLLQSPR|FUNC|NULL|NULL|-1|QUIT|FAIL",
            "invalid",
            Some("WAIT_TIME_NOT_INTEGER"),
        ),
        (
            "DLLQSPR|FUNC|NULL|NULL|1.5|QUIT|FAIL",
            "invalid",
            Some("WAIT_TIME_NOT_INTEGER"),
        ),
        (
            "DLLQSPR|FUNC|NULL|NULL|1|QUIT|FAIL|opaque",
            "invalid",
            Some("ERROR_CODE_FORMAT"),
        ),
        (
            "DLLQSPR#UNPROVEN|FUNC|NULL|NULL|1|QUIT|FAIL",
            "incomplete",
            Some("DISPATCH_SUFFIX_UNCHECKED"),
        ),
    ] {
        let text = format!("{prefix}A = \"{payload}\"\n");
        let report = bundle_report(bundle_arguments(&text)).await?;
        assert_eq!(
            report["layers"]["structure"], expected,
            "{payload}: {report}"
        );
        assert_eq!(report["source_files"][0]["text"], text);
        if let Some(code) = code {
            assert!(
                report["diagnostics"]
                    .as_array()
                    .is_some_and(|issues| issues.iter().any(|issue| issue["code"] == code)),
                "{report}"
            );
        }
        assert_ne!(report["status"], "valid");
    }
    let text = format!("{prefix}A = \"DLL|F|NULL|NULL|1|next|fail||historical\"\n");
    let mut arguments = bundle_arguments(&text);
    arguments["dialect"] = "checker_legacy".into();
    let report = bundle_report(arguments).await?;
    assert_eq!(report["status"], "invalid", "{report}");
    assert_eq!(report["layers"]["structure"], "incomplete");
    assert_eq!(report["layers"]["control_flow"], "incomplete");
    assert_eq!(
        report["script_sections"][0]["rows"][0]["segments"][8],
        "historical"
    );
    for (dialect, expected) in [("checker_legacy", "incomplete"), ("standard", "invalid")] {
        let mut arguments = bundle_arguments(&format!(
            "{prefix}A=\"DLL|F|NULL|NULL|1|*V:Routes-After#|FAIL\"\n[Routes]\nAfter=next\n"
        ));
        arguments["dialect"] = dialect.into();
        let report = bundle_report(arguments).await?;
        assert_eq!(report["layers"]["control_flow"], expected, "{report}");
        assert!(report["diagnostics"].as_array().is_some_and(|issues| {
            issues
                .iter()
                .any(|issue| issue["code"] == "DIALECT_TOKEN_CASE")
        }));
    }
    let report = bundle_report(bundle_arguments(&format!(
        "{prefix}A = \"DLL|F|NULL|NULL|1|QUIT|FAIL|ERRCODE:opaque\"\n"
    )))
    .await?;
    assert!(report["diagnostics"].as_array().is_some_and(|issues| {
        issues
            .iter()
            .any(|issue| issue["code"] == "ERROR_CODE_OPAQUE" && issue["severity"] == "warning")
    }));
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn bundle_review_regression_exposes_deferred_checks_and_rejected_row_locations() -> Result<()>
{
    let text = "[TEST FLOW:Normal]\nRUN = \"RUN\"\n[RUN]\nA = \"DLL|F|NULL|NULL|1\"\n";
    let report = bundle_report(bundle_arguments(text)).await?;
    assert!(
        report["diagnostics"]
            .as_array()
            .is_some_and(|issues| issues.iter().any(|issue| issue["code"]
                == "FUNCTION_FIELD_COUNT"
                && issue["file"] == "MAIN_FLOW.ini"
                && issue["line"] == 4
                && issue["section"] == "RUN"
                && issue["row"] == "A"
                && issue["field"] == "row"
                && issue["evidence"]
                    .as_str()
                    .is_some_and(|text| text.contains("fields=5"))))
    );
    let clean =
        "[TEST FLOW:Normal]\nRUN = \"RUN\"\n[RUN]\nA = \"DLLQSPR|MISSING|NULL|NULL|1|QUIT|FAIL\"\n";
    let report = bundle_report(bundle_arguments(clean)).await?;
    assert_eq!(report["layers"]["control_flow"], "valid");
    assert!(report["diagnostics"].as_array().is_some_and(|issues| {
        issues
            .iter()
            .any(|issue| issue["code"] == "unknown_function" && issue["severity"] == "error")
    }));
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn bundle_rejects_script_rows_missing_an_equals_sign() -> Result<()> {
    let prefix =
        "[TEST FLOW:Normal]\nRUN = \"RUN\"\n[RUN]\nA = \"SSH|OPEN|test@host|NULL|10|NEXT|FAIL\"\n";
    let row = "B \"SSH|OPEN|test@host|NULL|10|QUIT|FAIL\"\n";
    let report = bundle_report(bundle_arguments(&format!("{prefix}{row}"))).await?;
    assert_eq!(report["status"], "invalid", "{report}");
    assert_eq!(report["layers"]["structure"], "invalid");
    assert!(report["diagnostics"].as_array().is_some_and(|issues| {
        issues.iter().any(|issue| {
            issue["code"] == "FUNCTION_ROW_INVALID"
                && issue["severity"] == "error"
                && issue["file"] == "MAIN_FLOW.ini"
                && issue["line"] == 5
                && issue["section"] == "RUN"
                && issue["field"] == "row"
        })
    }));

    let corrected = format!("{prefix}{}", row.replacen("B ", "B = ", 1));
    let report = bundle_report(bundle_arguments(&corrected)).await?;
    assert_eq!(report["status"], "valid", "{report}");
    assert_eq!(report["execution"][1]["row"], "B");

    let commented = format!("{prefix}; {row}");
    let report = bundle_report(bundle_arguments(&commented)).await?;
    assert_eq!(report["status"], "valid", "{report}");
    assert_eq!(report["execution"].as_array().map(Vec::len), Some(1));
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn program2_hh5k_outer_quotes_preserve_embedded_sfis_payload() -> Result<()> {
    let text = concat!(
        "[TEST FLOW:Normal]\nRUN=\"RUN\"\n[RUN]\n",
        "PASS_Stop=\"SFIS|WRITE_DATA_TO_SFIS|\"TSP_CheckRoute\",1,TSP_CheckRoute PASS|TRUE|NULL|QUIT|FAIL\"\n"
    );
    let report = bundle_report(bundle_arguments(text)).await?;
    assert_eq!(report["layers"]["structure"], "valid", "{report}");
    assert_eq!(report["source_files"][0]["text"], text);
    assert_eq!(
        report["script_sections"][0]["rows"][0]["parameters"],
        "\"TSP_CheckRoute\",1,TSP_CheckRoute PASS"
    );
    let mut legacy = bundle_arguments(text);
    legacy["dialect"] = "checker_legacy".into();
    assert_eq!(
        bundle_report(legacy).await?["layers"]["structure"],
        "invalid"
    );
    for malformed in [
        text.replace("|QUIT|FAIL\"", "|QUIT|FAIL"),
        text.replace("TSP_CheckRoute\",1", "TSP|Check|Route\",1"),
    ] {
        let report = bundle_report(bundle_arguments(&malformed)).await?;
        assert_eq!(report["layers"]["structure"], "invalid", "{report}");
    }
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn bundle_checks_selected_flow_local_labels_and_exact_tokens() -> Result<()> {
    let text = concat!(
        "; retained alternative\n[TEST FLOW:Normal]\nRUN = \"RUN\"\n",
        "[TEST FLOW:Sampling]\nSAMPLE = \"ABSENT\"\n[RUN]\n",
        "; INACTIVE = \"DLL|F|NULL|NULL|1|MISSING|FAIL\"\n",
        "A = \"DLL|F|NULL|NULL|1|BYPASS_END|FAIL\"\n",
        "BYPASS_END = \"DLL|F|NULL|NULL|1|NEXT|FAIL\"\n",
        "BYPASS_END = \"DLL|F|NULL|NULL|1|QUIT|FAIL\"\n",
        "[OTHER]\nELSEWHERE = \"DLL|F|NULL|NULL|1|QUIT|FAIL\"\n",
    );
    let report = bundle_report(bundle_arguments(text)).await?;
    assert_eq!(report["status"], "invalid", "{report}");
    assert_eq!(report["layers"]["control_flow"], "incomplete");
    assert_eq!(
        report["script_sections"][0]["rows"]
            .as_array()
            .map(Vec::len),
        Some(3)
    );
    for target in ["ELSEWHERE", "INACTIVE", "MISSING_END", "next", "fail"] {
        let altered = text.replace("1|BYPASS_END|FAIL", &format!("1|{target}|FAIL"));
        let report = bundle_report(bundle_arguments(&altered)).await?;
        assert_eq!(
            report["layers"]["control_flow"], "invalid",
            "{target}: {report}"
        );
    }
    let mut sampling = bundle_arguments(text);
    sampling["selected_flow"] = "[TEST FLOW:Sampling]".into();
    assert_eq!(bundle_report(sampling).await?["status"], "invalid");
    let mut missing = bundle_arguments(text);
    missing["selected_flow"] = "[TEST FLOW:Unknown]".into();
    assert_eq!(bundle_report(missing).await?["status"], "invalid");
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn bundle_reports_single_slash_rows_as_invalid_comments() -> Result<()> {
    let text = concat!(
        "[TEST FLOW:Normal]\nRUN = \"RUN\"\n/OLD = \"RUN\"\n[RUN]\n",
        "// SKIP = \"DLL|F|NULL|NULL|1|QUIT|FAIL\"\n",
        "/DEAD = \"DLL|F|NULL|NULL|1|QUIT|FAIL\"\n",
        "A = \"DLL|F|NULL|NULL|1|QUIT|FAIL\"\n"
    );
    let report = bundle_report(bundle_arguments(text)).await?;
    assert_eq!(report["layers"]["structure"], "invalid", "{report}");
    let issues = report["diagnostics"]
        .as_array()
        .ok_or_else(|| script_audit_mcp::Error::Knowledge("missing diagnostics".into()))?;
    let prefixes: Vec<_> = issues
        .iter()
        .filter(|issue| issue["code"] == "INVALID_COMMENT_PREFIX")
        .collect();
    assert_eq!(prefixes.len(), 1, "{report}");
    assert_eq!(prefixes[0]["line"], 6);
    assert_eq!(prefixes[0]["section"], "RUN");
    assert_eq!(prefixes[0]["row"], "/DEAD");
    assert!(
        issues
            .iter()
            .any(|issue| issue["code"] == "FLOW_ROW_INVALID" && issue["line"] == 3),
        "{report}"
    );
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn compose_flow_anchor_accepts_case_only_header_variant() -> Result<()> {
    let mut arguments = reviewed_composition_arguments().await?;
    let main = arguments["comparison"]["bundle"]["files"][0]["text"]
        .as_str()
        .unwrap_or("")
        .replace("[TEST FLOW:Normal]", "[test flow:NORMAL]");
    arguments["comparison"]["bundle"]["files"][0]["text"] = main.into();
    let arguments = bind_composition_review(arguments).await?;
    let report = compose_report(arguments).await?;
    assert!(
        report["draft_files"][0]["text"]
            .as_str()
            .is_some_and(|text| text.contains(
                "[test flow:NORMAL]\r\n; INSERT TX HERE\r\nTX_DRAFT_0=\"TX_DRAFT_0\"\r\n"
            )),
        "composition blockers: {}",
        report["blockers"]
    );
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn compose_flow_anchor_rejects_a_different_flow_header() -> Result<()> {
    let mut arguments = reviewed_composition_arguments().await?;
    let main = arguments["comparison"]["bundle"]["files"][0]["text"]
        .as_str()
        .unwrap_or("")
        .replace(
            "; INSERT TX HERE",
            "[TEST FLOW:Sampling]\r\n; INSERT TX HERE",
        );
    arguments["comparison"]["bundle"]["files"][0]["text"] = main.into();
    let arguments = bind_composition_review(arguments).await?;
    let report = compose_report(arguments).await?;
    assert_eq!(report["diffs"], serde_json::json!([]), "{report}");
    assert!(
        report["blockers"]
            .as_array()
            .is_some_and(
                |blockers| blockers
                    .iter()
                    .any(|blocker| blocker.as_str().is_some_and(|message| {
                        message.contains("composition needs a unique selected-flow comment anchor")
                    }))
            ),
        "{report}"
    );
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn compose_accepts_double_slash_flow_anchor() -> Result<()> {
    let mut arguments = reviewed_composition_arguments().await?;
    let main = arguments["comparison"]["bundle"]["files"][0]["text"]
        .as_str()
        .unwrap_or("")
        .replace("; INSERT TX HERE", "// INSERT TX HERE");
    arguments["comparison"]["bundle"]["files"][0]["text"] = main.into();
    arguments["flow_anchor"] = "// INSERT TX HERE\r\n".into();
    let arguments = bind_composition_review(arguments).await?;
    let report = compose_report(arguments).await?;
    assert_ne!(report["diffs"], serde_json::json!([]), "{report}");
    assert!(
        report["draft_files"][0]["text"]
            .as_str()
            .is_some_and(|text| text.contains("// INSERT TX HERE\r\nTX_DRAFT_0")),
        "{report}"
    );
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn bundle_detects_ambiguous_sections_and_missing_macros() -> Result<()> {
    let mut auxiliary = bundle_arguments(
        "[TEST FLOW:Normal]\nRUN = \"RUN\"\n[RUN]\nA = \"DLL|F|NULL|NULL|1|QUIT|FAIL\"\n",
    );
    auxiliary["files"].as_array_mut().ok_or_else(||
        script_audit_mcp::Error::Knowledge("fixture files missing".into()))?
        .push(serde_json::json!({"name":"SETTINGS.ini","text":"[Settings]\nPassword = \"sanitized-secret\n"}));
    let report = bundle_report(auxiliary).await?;
    assert_eq!(report["layers"]["structure"], "invalid");
    assert!(
        report["diagnostics"]
            .as_array()
            .is_some_and(|issues| issues
                .iter()
                .any(|issue| issue["code"] == "UNTERMINATED_QUOTE"
                    && issue["file"] == "SETTINGS.ini"
                    && issue["line"] == 2
                    && issue["section"] == "Settings"
                    && issue["row"] == "Password"))
    );
    for text in [
        "[TEST FLOW:Normal]\nRUN = \"RUN\"\n[TEST FLOW:Normal]\nRUN = \"RUN\"\n[RUN]\nA = \"DLL|F|NULL|NULL|1|QUIT|FAIL\"\n",
        "[TEST FLOW:Normal]\nRUN = \"RUN\"\n[RUN]\nA = \"DLL|F|NULL|NULL|1|QUIT|FAIL\"\n[run#Retry:2]\nB = \"DLL|F|NULL|NULL|1|QUIT|FAIL\"\n",
        "[TEST FLOW:Normal]\nRUN = \"RUN\"\n[RUN]\nA = DLL|F|NULL|NULL|1|QUIT|FAIL\n",
        "[TEST FLOW:Normal]\nRUN = \"RUN\"\n[RUN]\nA = \"DLL|F|bad\"quote|NULL|1|QUIT|FAIL\"\n",
        "[TEST FLOW:Normal]\nRUN = \"RUN\"\n[RUN\nA = \"DLL|F|NULL|NULL|1|QUIT|FAIL\"\n",
        "[TEST FLOW:Normal]\nRUN = \"RUN\"\n[RUN]\n; no executable implementation\n",
    ] {
        let report = bundle_report(bundle_arguments(text)).await?;
        assert_eq!(report["status"], "invalid", "{report}");
    }
    let text =
        "[TEST FLOW:Normal]\nRUN = \"RUN\"\n[RUN]\nA = \"MACRO|MISSING|NULL|NULL|1|QUIT|FAIL\"\n";
    let report = bundle_report(bundle_arguments(text)).await?;
    assert_eq!(report["layers"]["control_flow"], "incomplete", "{report}");
    let mut arguments = bundle_arguments(text);
    arguments["files"].as_array_mut().ok_or_else(||
        script_audit_mcp::Error::Knowledge("fixture files missing".into()))?
        .push(serde_json::json!({"name":"MACRO_LIST.ini","text":"[OTHER]\nA = \"MACRO|ALSO_MISSING|NULL|NULL|1|PASS|FAIL\"\n"}));
    let report = bundle_report(arguments).await?;
    assert_eq!(report["layers"]["control_flow"], "invalid", "{report}");
    assert_eq!(
        report["diagnostics"].as_array().map(|issues| issues
            .iter()
            .filter(|issue| issue["code"] == "MACRO_TARGET_MISSING")
            .count()),
        Some(2)
    );
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn bundle_preserves_diagnostics_and_never_resolves_ambient_inputs() -> Result<()> {
    let text = concat!(
        "[TEST FLOW:Normal]\nRUN = \"RUN\"\n[RUN]\n",
        "A = \"DLL|F|*V:/not/supplied.ini-Key#|NULL|1|station-secret|FAIL\"\n",
        "B = \"DLL|F|URL=https://operator:url-secret@example.invalid/config|NULL|1|url-secret|FAIL\"\n",
        "C = \"DLL|F|*E:Label-ISN#|NULL|1|binding-secret|FAIL\"\n",
        "[Settings]\nPASSWORD = \"station-secret\"\n",
    );
    let mut arguments = bundle_arguments(text);
    arguments["runtime_bindings"] = serde_json::json!([
        {"reference":"*E:Label-ISN#","value":"binding-secret"}
    ]);
    let report = bundle_report(arguments).await?;
    let diagnostics = report["diagnostics"].to_string();
    let execution = report["execution"].to_string();
    for value in ["station-secret", "url-secret", "binding-secret"] {
        assert!(diagnostics.contains(value), "{diagnostics}");
        assert!(execution.contains(value), "{execution}");
    }
    assert_eq!(report["source_files"][0]["text"], text);
    assert_eq!(report["layers"]["references"], "invalid");
    assert_eq!(report["runtime_verification"], "unchecked");
    assert!(!diagnostics.contains("[REDACTED]"));
    assert!(!execution.contains("[REDACTED]"));
    for payload in [
        "PASSWORD=*V:Settings-Key#",
        "*V:Settings-Key#",
        "*V:Settings#",
    ] {
        let text = format!(
            "[TEST FLOW:Normal]\nRUN=\"RUN\"\n[RUN]\nA=\"DLL|F|{payload}|NULL|1|*V:Settings-Key#|FAIL\"\n[Settings]\nKey=resolved-secret\nPASSWORD=*V:Settings-Key#\n"
        );
        let report = bundle_report(bundle_arguments(&text)).await?;
        for field in ["diagnostics", "execution"] {
            assert!(
                report[field].to_string().contains("resolved-secret"),
                "{field}: {}",
                report[field]
            );
        }
        assert_eq!(report["source_files"][0]["text"], text);
        assert_eq!(report["execution"][0]["redacted"], false);
    }
    let clean = "[TEST FLOW:Normal]\nRUN = \"RUN\"\n[RUN]\nA = \"DLL|F|NULL|NULL|1|QUIT|FAIL\"\n";
    assert_eq!(
        bundle_report(bundle_arguments(clean)).await?["layers"]["structure"],
        "valid"
    );
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn bundle_returns_structured_errors_for_unanalyzable_requests() -> Result<()> {
    let base = bundle_arguments("[TEST FLOW:Normal]\nRUN = \"RUN\"\n[RUN]\n");
    let mut requests = Vec::new();
    for files in [
        serde_json::json!([]),
        serde_json::json!([
            {"name":"MAIN_FLOW.ini","text":""}, {"name":"main_flow.INI","text":""}
        ]),
        serde_json::json!([{"name":"https://example.invalid/file.ini","text":""}]),
        serde_json::json!([{"name":"SETTINGS.ini","text":""}]),
    ] {
        let mut request = base.clone();
        request["files"] = files;
        requests.push(request);
    }
    let mut too_large = base.clone();
    too_large["files"][0]["text"] = "x"
        .repeat(script_audit_mcp::bundle::MAX_TEXT_BYTES + 1)
        .into();
    requests.push(too_large);
    let mut too_many = base.clone();
    too_many["files"][0]["text"] = "x\n"
        .repeat(script_audit_mcp::bundle::MAX_RECORDS + 1)
        .into();
    requests.push(too_many);
    let mut blank = base.clone();
    blank["selected_flow"] = "".into();
    requests.push(blank);
    let mut not_a_flow = base.clone();
    not_a_flow["selected_flow"] = "RUN".into();
    requests.push(not_a_flow);
    let mut malformed_binding = base.clone();
    malformed_binding["runtime_bindings"] =
        serde_json::json!([{"reference":"https://example.invalid","value":null}]);
    requests.push(malformed_binding);
    let mut long_line = base.clone();
    long_line["files"][0]["text"] = "x".repeat(8193).into();
    requests.push(long_line);
    let mut large_total = base.clone();
    large_total["files"][0]["text"] = format!("{}\n", "x".repeat(8192)).repeat(129).into();
    requests.push(large_total);
    let mut too_many_files = base.clone();
    too_many_files["files"] = (0..17)
        .map(|index| serde_json::json!({"name":format!("file{index}.ini"),"text":""}))
        .collect();
    requests.push(too_many_files);
    let mut too_many_bindings = base.clone();
    too_many_bindings["runtime_bindings"] =
        vec![serde_json::json!({"reference":"*E:Label-ISN#","value":null}); 129].into();
    requests.push(too_many_bindings);
    let mut expansion = base.clone();
    expansion["files"][0]["text"] = format!(
        "[TEST FLOW:Normal]\n{}[RUN]\n{}",
        "RUN = \"RUN\"\n".repeat(200),
        "A = \"DLL|F|NULL|NULL|1|QUIT|FAIL\"\n".repeat(100)
    )
    .into();
    requests.push(expansion);
    for arguments in requests {
        let result = call_bundle(arguments).await?;
        assert_eq!(result.is_error, Some(true));
        assert!(
            result
                .structured_content
                .is_some_and(|value| value["error"]["code"] == "invalid_input")
        );
    }
    assert_eq!(bundle_report(base).await?["status"], "invalid");
    let items = (0..200)
        .map(|index| format!("ITEM{index} = \"ITEM{index}\"\n"))
        .collect::<String>();
    let sections = (0..200)
        .map(|index| format!("[ITEM{index}]\nA = \"DLL|F|NULL|NULL|1|QUIT|FAIL\"\n"))
        .collect::<String>();
    let many_sections = format!("[TEST FLOW:Normal]\n{items}{sections}");
    let report = bundle_report(bundle_arguments(&many_sections)).await?;
    assert_eq!(report["layers"]["structure"], "valid");
    assert_eq!(report["layers"]["control_flow"], "valid");
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn bundle_tools_reject_macro_expansion_before_reading_catalog() -> Result<()> {
    struct UnreadCatalog;
    impl script_audit_mcp::Catalog for UnreadCatalog {
        fn snapshot(&self) -> Result<Snapshot> {
            panic!("an over-budget bundle must not read the catalog");
        }
    }
    let server = script_audit_mcp::mcp::McpServer::new(std::sync::Arc::new(UnreadCatalog));
    let mut arguments = bundle_arguments(&format!(
        "[TEST FLOW:Normal]\n{}[RUN]\nCALL = \"MACRO|READ|NULL|NULL|1|QUIT|FAIL\"\n",
        "RUN = \"RUN\"\n".repeat(200)
    ));
    let macro_rows = (0..100)
        .map(|index| format!("A{index} = \"DLL|F|NULL|NULL|1|QUIT|FAIL\"\n"))
        .collect::<String>();
    arguments["files"] = serde_json::json!([
        arguments["files"][0].take(),
        {
            "name": "macro_list.INI",
            "text": format!("[READ]\n{macro_rows}"),
        }
    ]);
    let validate = serde_json::from_value(arguments.clone())
        .map_err(|error| script_audit_mcp::Error::Knowledge(error.to_string()))?;
    let mut comparison = tx_plan_arguments();
    comparison["bundle"] = arguments;
    let mut composition = compose_bundle_arguments();
    composition["comparison"] = comparison.clone();
    let compare = serde_json::from_value(comparison)
        .map_err(|error| script_audit_mcp::Error::Knowledge(error.to_string()))?;
    let compose = serde_json::from_value(composition)
        .map_err(|error| script_audit_mcp::Error::Knowledge(error.to_string()))?;
    let (validation, comparison, composition) = tokio::join!(
        server.validate_ini_bundle(rmcp::handler::server::wrapper::Parameters(validate)),
        server.compare_plan_to_bundle(rmcp::handler::server::wrapper::Parameters(compare)),
        server.compose_ini_bundle(rmcp::handler::server::wrapper::Parameters(compose)),
    );
    for outcome in [validation, comparison, composition] {
        let outcome =
            outcome.map_err(|error| script_audit_mcp::Error::Knowledge(error.to_string()))?;
        assert_eq!(outcome.is_error, Some(true));
        assert!(outcome.structured_content.is_some_and(|body| {
            body["error"]["code"] == "invalid_input"
                && body["error"]["message"].as_str().is_some_and(|message| {
                    message.contains("checker expansion estimate exceeds 16384 rows")
                })
        }));
    }
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn bundle_uses_one_snapshot_and_keeps_concurrent_requests_isolated() -> Result<()> {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    struct CountingCatalog(Arc<AtomicUsize>);
    impl script_audit_mcp::Catalog for CountingCatalog {
        fn snapshot(&self) -> Result<Snapshot> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(fixture_snapshot())
        }
    }
    let count = Arc::new(AtomicUsize::new(0));
    let server =
        script_audit_mcp::mcp::McpServer::new(Arc::new(CountingCatalog(Arc::clone(&count))));
    let empty = serde_json::from_value(bundle_arguments("[TEST FLOW:Normal]\n"))
        .map_err(|error| script_audit_mcp::Error::Knowledge(error.to_string()))?;
    let empty = server
        .validate_ini_bundle(rmcp::handler::server::wrapper::Parameters(empty))
        .await
        .map_err(|error| script_audit_mcp::Error::Knowledge(error.to_string()))?;
    assert!(empty.structured_content.is_some_and(|report| {
        report["diagnostics"][0]["code"] == "FLOW_EMPTY"
            && report["execution"].as_array().is_some_and(Vec::is_empty)
    }));
    assert_eq!(count.load(Ordering::SeqCst), 0);

    let invalid =
        serde_json::from_value(bundle_arguments("[TEST FLOW:Normal]\nRUN = \"MISSING\"\n"))
            .map_err(|error| script_audit_mcp::Error::Knowledge(error.to_string()))?;
    let clean = serde_json::from_value(bundle_arguments(
        "[TEST FLOW:Normal]\nRUN = \"RUN\"\n[RUN]\nA = \"DLLWIFI_TEST|TX_MULTI_VERIFICATION|ANT=15,2|POWER=5dB|1|QUIT|FAIL\"\n",
    ))
    .map_err(|error| script_audit_mcp::Error::Knowledge(error.to_string()))?;
    let (bad, good) = tokio::join!(
        server.validate_ini_bundle(rmcp::handler::server::wrapper::Parameters(invalid)),
        server.validate_ini_bundle(rmcp::handler::server::wrapper::Parameters(clean)),
    );
    assert_eq!(count.load(Ordering::SeqCst), 1);
    let bad = bad.map_err(|error| script_audit_mcp::Error::Knowledge(error.to_string()))?;
    let good = good.map_err(|error| script_audit_mcp::Error::Knowledge(error.to_string()))?;
    assert!(
        bad.structured_content
            .is_some_and(|report| report["status"] == "invalid")
    );
    assert!(good.structured_content.is_some_and(
        |report| report["status"] == "valid" && report["layers"]["control_flow"] == "valid"
    ));

    let unselected = serde_json::from_value(bundle_arguments(
        "[TEST FLOW:Normal]\n[RUN]\nA = \"DLLWIFI_TEST|TX_MULTI_VERIFICATION|ANT=15,2|POWER=5dB|1|QUIT|FAIL\"\n",
    ))
    .map_err(|error| script_audit_mcp::Error::Knowledge(error.to_string()))?;
    let unselected = server
        .validate_ini_bundle(rmcp::handler::server::wrapper::Parameters(unselected))
        .await
        .map_err(|error| script_audit_mcp::Error::Knowledge(error.to_string()))?;
    assert!(unselected.structured_content.is_some_and(|report| {
        report["diagnostics"][0]["code"] == "FLOW_EMPTY"
            && report["execution"][0]["section"] == "RUN"
            && report["layers"]["catalog"] == "valid"
    }));
    assert_eq!(count.load(Ordering::SeqCst), 2);
    Ok(())
}

#[test]
fn review_regression_known_errors_outrank_unresolved_schema() -> Result<()> {
    let mut snapshot = fixture_snapshot();
    snapshot
        .parameter_links
        .push(snapshot.parameter_links[0].clone());
    let engine = Engine::new(snapshot);
    for (timeout, pass, fail, expected) in [
        ("20000", "NEXT", "FAIL", ValidationStatus::Incomplete),
        ("0", "NEXT", "FAIL", ValidationStatus::Invalid),
        ("invalid", "NEXT", "FAIL", ValidationStatus::Invalid),
        ("20000", "", "FAIL", ValidationStatus::Invalid),
    ] {
        let line =
            format!("DLLWIFI_TEST|TX_MULTI_VERIFICATION|ANT=15,2|NULL|{timeout}|{pass}|{fail}");
        assert_eq!(engine.validate_line(&line, None)?.status, expected);
    }
    for parameters in ["ANT=15&ANT=2", "ANT", "ANT="] {
        let line = format!("DLLWIFI_TEST|TX_MULTI_VERIFICATION|{parameters}|NULL|20000|NEXT|FAIL");
        assert_eq!(
            engine.validate_line(&line, None)?.status,
            ValidationStatus::Invalid
        );
    }
    Ok(())
}

#[cfg(feature = "legacy-sqlite")]
mod database {
    use super::*;
    use rusqlite::{Connection, params};
    use script_audit_mcp::{Catalog, sqlite::SqliteCatalog};
    use std::{
        fs,
        path::PathBuf,
        sync::atomic::{AtomicU64, Ordering},
        time::{SystemTime, UNIX_EPOCH},
    };

    static NEXT_FIXTURE: AtomicU64 = AtomicU64::new(0);

    struct FixtureDatabase {
        directory: PathBuf,
        catalog: SqliteCatalog,
    }

    impl FixtureDatabase {
        fn new() -> Result<Self> {
            let stamp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|error| script_audit_mcp::Error::Knowledge(error.to_string()))?
                .as_nanos();
            let directory = std::env::temp_dir().join(format!(
                "script-audit-mcp-fixture-{}-{stamp}-{}",
                std::process::id(),
                NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&directory)?;
            let path = directory.join("fixture.db");
            let connection = Connection::open(&path)?;
            connection.execute_batch(include_str!("fixtures/schema.sql"))?;
            let snapshot = fixture_snapshot();
            for function in snapshot.functions {
                connection.execute("INSERT INTO functions (source, interface, name, description, convention, category, execution_role, execution_phase) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    params![function.source, function.interface, function.name, function.description, function.convention, function.category, function.execution_role, function.execution_phase])?;
            }
            for (table, definitions) in [
                ("parameter_definitions", snapshot.parameter_definitions),
                ("criteria_definitions", snapshot.criteria_definitions),
            ] {
                for definition in definitions {
                    connection.execute(&format!("INSERT INTO {table} (name, device_name, description, type, unit, default_value, allowed_values, cardinality, value_pattern, required) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"),
                        params![definition.name, definition.device_name, definition.description, definition.kind, definition.unit, definition.default_value, definition.allowed_values, definition.cardinality, definition.value_pattern, definition.required])?;
                }
            }
            for (table, links) in [
                ("parameter_links", snapshot.parameter_links),
                ("criteria_links", snapshot.criteria_links),
            ] {
                for link in links {
                    connection.execute(&format!("INSERT INTO {table} (function_source, function_name, device_name, name, position, required) VALUES (?, ?, ?, ?, ?, ?)"),
                        params![link.function_source, link.function_name, link.device_name, link.name, link.position, link.required])?;
                }
            }
            for example in snapshot.examples {
                connection.execute("INSERT INTO examples (function_source, device_name, function_name, script, meaning) VALUES (?, ?, ?, ?, ?)",
                    params![example.function_source, example.device_name, example.function_name, example.script, example.meaning])?;
            }
            drop(connection);
            Ok(Self {
                directory,
                catalog: SqliteCatalog::new(path)?,
            })
        }

        fn engine(&self) -> Result<Engine> {
            Ok(Engine::new(self.catalog.snapshot()?))
        }
    }

    impl Drop for FixtureDatabase {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.directory);
        }
    }

    #[test]
    fn db_list_functions_reads_catalog() -> Result<()> {
        let fixture = FixtureDatabase::new()?;
        assert_eq!(fixture.engine()?.list_functions(Some("SSH"))?.len(), 1);
        Ok(())
    }

    #[test]
    fn db_get_function_reads_full_schema_and_examples() -> Result<()> {
        let fixture = FixtureDatabase::new()?;
        let schema =
            fixture
                .engine()?
                .get_function("DLLWIFI_TEST", "TX_MULTI_VERIFICATION", None)?;
        assert_eq!(schema.parameters.len(), 1);
        assert_eq!(schema.examples.len(), 1);
        assert!(schema.function.composition_supported);
        Ok(())
    }

    #[test]
    fn db_get_function_reads_known_criteria_patterns() -> Result<()> {
        let fixture = FixtureDatabase::new()?;
        assert_eq!(
            fixture
                .engine()?
                .get_function("DLLWIFI_TEST", "TX_MULTI_VERIFICATION", None)?
                .criteria[0]
                .name,
            "POWER"
        );
        Ok(())
    }

    #[test]
    fn db_compose_line_emits_validated_line() -> Result<()> {
        let fixture = FixtureDatabase::new()?;
        assert_eq!(
            fixture.engine()?.compose_line(wifi_request())?.line,
            "DLLWIFI_TEST|TX_MULTI_VERIFICATION|ANT=15,2|POWER=5dB|20000|NEXT|FAIL|"
        );
        Ok(())
    }

    #[test]
    fn db_validate_line_checks_every_known_field() -> Result<()> {
        let fixture = FixtureDatabase::new()?;
        assert_eq!(
            fixture
                .engine()?
                .validate_line(
                    "DLLWIFI_TEST|TX_MULTI_VERIFICATION|ANT=15,2|NULL|20000|NEXT|FAIL|",
                    None
                )?
                .status,
            ValidationStatus::Valid
        );
        assert_eq!(
            fixture
                .engine()?
                .validate_line(
                    "DLLWIFI_TEST|TX_MULTI_VERIFICATION|ANT=999|NULL|20000|NEXT|FAIL|",
                    None
                )?
                .status,
            ValidationStatus::Invalid
        );
        Ok(())
    }

    #[test]
    fn db_function_snapshot_matches_differently_cased_example_key() -> Result<()> {
        let fixture = FixtureDatabase::new()?;
        let connection = Connection::open(fixture.catalog.path())?;
        // An Example stored under a differently-cased key still resolves:
        // `function_snapshot` scopes examples at SQL level, so this is the only
        // check that would catch a case-sensitive scope-filter regression.
        connection.execute(
            "INSERT INTO examples (function_source, device_name, function_name, script, meaning) VALUES (?, ?, ?, ?, ?)",
            params![
                "DLL",
                "WIFI_TEST",
                "tx_multi_verification",
                "DLLWIFI_TEST|tx_multi_verification|ANT=15,2|NULL|20000|NEXT|FAIL|",
                "Fixture: differently cased key"
            ],
        )?;
        // An Example for another function, which the scoped read must exclude.
        connection.execute(
            "INSERT INTO examples (function_source, device_name, function_name, script, meaning) VALUES (?, ?, ?, ?, ?)",
            params!["BUILT-IN", "SSH", "OPEN", "SSH|OPEN|", "Fixture: other function"],
        )?;
        drop(connection);
        let snapshot = fixture
            .catalog
            .function_snapshot("DLLWIFI_TEST", "TX_MULTI_VERIFICATION")?;
        assert_eq!(snapshot.functions.len(), 1);
        assert_eq!(snapshot.examples.len(), 2);
        assert!(
            snapshot
                .examples
                .iter()
                .any(|example| example.function_name == "tx_multi_verification")
        );
        let engine = Engine::new(snapshot);
        let schema = engine.get_function("DLLWIFI_TEST", "TX_MULTI_VERIFICATION", None)?;
        assert_eq!(schema.examples.len(), 2);
        Ok(())
    }

    #[test]
    fn db_catalog_reads_without_changing_file_or_creating_missing_database() -> Result<()> {
        let fixture = FixtureDatabase::new()?;
        let before = fs::read(fixture.catalog.path())?;
        fixture.engine()?.compose_line(wifi_request())?;
        assert_eq!(fs::read(fixture.catalog.path())?, before);
        let missing = fixture.directory.join("missing.db");
        assert!(SqliteCatalog::new(&missing).is_err());
        assert!(!missing.exists());
        Ok(())
    }
}

fn troubleshooting_library() -> script_audit_mcp::troubleshooting::Library {
    use script_audit_mcp::troubleshooting::{Contract, Guide, Library, Step};
    let guide = |id: i64, title: &str, device: &str| Guide {
        id,
        title: title.into(),
        device_names: vec![device.into()],
        function_names: vec!["TX_MULTI_VERIFICATION".into()],
        category_keys: vec!["measurement".into()],
        ..Guide::default()
    };
    let step = |position: i64, title: &str, script_snippet: &str| Step {
        guide_id: 1,
        position,
        title: title.into(),
        script_snippet: script_snippet.into(),
        ..Step::default()
    };
    Library {
        contract: Contract::V2,
        guides: vec![
            Guide {
                test_log_normal: "TX power out of range 99".into(),
                ..guide(1, "TX power out of range", "WIFI_TEST")
            },
            guide(2, "Zebra related", "WIFI_TEST"),
            guide(3, "Alpha related", "WIFI_TEST"),
            guide(4, "Other device", "SSH"),
            guide(5, "Global guide", ""),
        ],
        steps: vec![
            step(2, "Second", ""),
            step(
                1,
                "First",
                "SSH|OPEN|dut@x|NULL|500|NEXT|FAIL\n\n  SSH|NO_SUCH_FUNCTION|x|NULL|1|NEXT|FAIL\nSSH|OPEN|dut@x|NULL|500\nCheck the cable\n// SSH|OPEN|x|NULL|1\n# ping | grep ttl\n",
            ),
        ],
        categories: Vec::new(),
        projects: Vec::new(),
    }
}

#[test]
fn troubleshooting_guide_validates_step_snippets() -> Result<()> {
    let detail = troubleshooting_library().guide(1, &fixture())?;

    let json = serde_json::to_value(&detail.steps[0].snippet_validation)
        .map_err(|error| script_audit_mcp::Error::Knowledge(error.to_string()))?;
    let summary = json
        .as_array()
        .into_iter()
        .flatten()
        .map(|entry| {
            (
                entry["status"].as_str().unwrap_or_default().to_string(),
                entry["line"].as_str().unwrap_or_default().to_string(),
                entry["validation"]["status"]
                    .as_str()
                    .unwrap_or_default()
                    .to_string(),
            )
        })
        .collect::<Vec<_>>();
    let row = |status: &str, line: &str, validation: &str| {
        (status.to_string(), line.to_string(), validation.to_string())
    };
    assert_eq!(
        summary,
        [
            row("checked", "SSH|OPEN|dut@x|NULL|500|NEXT|FAIL", "valid"),
            row(
                "checked",
                "SSH|NO_SUCH_FUNCTION|x|NULL|1|NEXT|FAIL",
                "invalid"
            ),
            row("checked", "SSH|OPEN|dut@x|NULL|500", "invalid"),
            row("not_a_script_line", "Check the cable", ""),
            row("not_a_script_line", "// SSH|OPEN|x|NULL|1", ""),
            row("not_a_script_line", "# ping | grep ttl", ""),
        ]
    );
    assert!(json[1]["validation"]["diagnostics"][0]["code"].is_string());
    Ok(())
}

#[test]
fn troubleshooting_guide_lists_steps_in_position_order_and_related_guides() -> Result<()> {
    let detail = troubleshooting_library().guide(1, &fixture())?;

    let steps = detail
        .steps
        .iter()
        .map(|step| step.step.title.as_str())
        .collect::<Vec<_>>();
    assert_eq!(steps, ["First", "Second"]);
    assert!(detail.steps[1].snippet_validation.is_empty());
    let related = detail
        .related_guides
        .iter()
        .map(|guide| (guide.id, guide.title.as_str()))
        .collect::<Vec<_>>();
    assert_eq!(related, [(3, "Alpha related"), (2, "Zebra related")]);
    assert!(!detail.global);
    assert!(troubleshooting_library().guide(5, &fixture())?.global);
    Ok(())
}

#[test]
fn troubleshooting_guide_unknown_id_is_a_domain_error() {
    let code = troubleshooting_library()
        .guide(99, &fixture())
        .err()
        .map(|error| error.code());

    assert_eq!(code, Some("unknown_troubleshooting_guide"));
}

#[cfg(feature = "mcp")]
struct NoTroubleshootingCatalog;

#[cfg(feature = "mcp")]
impl script_audit_mcp::Catalog for NoTroubleshootingCatalog {
    fn snapshot(&self) -> Result<Snapshot> {
        Ok(fixture_snapshot())
    }
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn mcp_troubleshooting_tools_return_documented_shapes() -> Result<()> {
    use serde_json::json;
    let mut session = McpSession::start().await?;
    let ids = |value: &serde_json::Value, key: &str| {
        value[key]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|guide| guide["id"].as_i64())
            .collect::<Vec<_>>()
    };

    let found = session
        .call_tool("search_troubleshooting", json!({"device": "DLLWIFI_TEST"}))
        .await?;
    assert_eq!(ids(&found, "guides"), [3, 5, 1, 2], "{found}");
    assert_eq!(found["guides"][1]["global"], true);
    // An Interface name is an alias for its only Script device.
    let alias = session
        .call_tool(
            "search_troubleshooting",
            json!({"device": "wifi_test", "text": "zebra"}),
        )
        .await?;
    assert_eq!(ids(&alias, "guides"), [2], "{alias}");

    let matched = session
        .call_tool(
            "match_troubleshooting_log",
            json!({"log": "12:00 tx POWER out of  range 99\n", "line": "NOPE|X|a|NULL|1"}),
        )
        .await?;
    assert_eq!(ids(&matched, "matches"), [1], "{matched}");
    assert_eq!(matched["matches"][0]["confidence"], "partial");
    assert_eq!(
        matched["matches"][0]["matched_indicators"],
        json!(["TX power out of range 99"])
    );
    let from_line = session
        .call_tool(
            "match_troubleshooting_log",
            json!({
                "log": "tx power out of range 99",
                "line": "DLLWIFI_TEST|TX_MULTI_VERIFICATION|ANT=15,2|NULL|20000|NEXT|FAIL|",
            }),
        )
        .await?;
    assert_eq!(ids(&from_line, "matches"), [1, 2, 3], "{from_line}");
    assert_eq!(from_line["matches"][0]["confidence"], "strong");
    assert_eq!(from_line["matches"][1]["confidence"], "context_only");

    let guide = session
        .call_tool("get_troubleshooting_guide", json!({"id": 1}))
        .await?;
    assert_eq!(guide["title"], "TX power out of range");
    assert_eq!(guide["steps"][0]["title"], "First");
    assert_eq!(
        guide["steps"][0]["snippet_validation"][0]["validation"]["status"],
        "valid"
    );

    let facets = session
        .call_tool("list_troubleshooting_facets", json!({}))
        .await?;
    assert_eq!(facets["contract"], "v2");
    assert_eq!(facets["guides"], 5);
    assert_eq!(
        facets["devices"][0],
        json!({"key": "", "label": "Global", "guides": 1})
    );

    // Every device facet key is searchable, including Global and tags the Function catalog lacks.
    let global = session
        .call_tool("search_troubleshooting", json!({"device": ""}))
        .await?;
    assert_eq!(ids(&global, "guides"), [5], "{global}");
    let uncatalogued = session
        .call_tool("search_troubleshooting", json!({"device": "nope"}))
        .await?;
    assert_eq!(ids(&uncatalogued, "guides"), [5], "{uncatalogued}");

    let info = session.call_tool("catalog_info", json!({})).await?;
    assert_eq!(info["troubleshooting_contract"], "v2");
    assert_eq!(info["troubleshooting_guides"], 5);

    for (name, arguments, code) in [
        (
            "search_troubleshooting",
            json!({"device": "A|B"}),
            "invalid_input",
        ),
        (
            "get_troubleshooting_guide",
            json!({"id": 99}),
            "unknown_troubleshooting_guide",
        ),
        (
            "match_troubleshooting_log",
            json!({"log": " "}),
            "invalid_input",
        ),
    ] {
        let response = session
            .request("tools/call", json!({"name": name, "arguments": arguments}))
            .await?;
        assert_eq!(response["result"]["isError"], true, "{response}");
        assert_eq!(
            response["result"]["structuredContent"]["error"]["code"], code,
            "{response}"
        );
    }
    for uri in [
        "catalog://troubleshooting/guides/99",
        "catalog://troubleshooting/guides/abc",
    ] {
        let response = session
            .request("resources/read", json!({"uri": uri}))
            .await?;
        assert_eq!(response["error"]["code"], -32002, "{response}");
    }
    session.finish().await
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn mcp_troubleshooting_is_unavailable_without_catalog_support() -> Result<()> {
    use rmcp::handler::server::wrapper::Parameters;
    use script_audit_mcp::mcp::McpServer;
    use serde_json::json;
    let failed = |error: rmcp::ErrorData| script_audit_mcp::Error::Knowledge(error.to_string());
    let parse = |error: serde_json::Error| script_audit_mcp::Error::Knowledge(error.to_string());
    let server = McpServer::new(std::sync::Arc::new(NoTroubleshootingCatalog));

    let results = [
        server
            .search_troubleshooting(Parameters(
                serde_json::from_value(json!({})).map_err(parse)?,
            ))
            .await,
        server
            .match_troubleshooting_log(Parameters(
                serde_json::from_value(json!({"log": "some failing log"})).map_err(parse)?,
            ))
            .await,
        server
            .get_troubleshooting_guide(Parameters(
                serde_json::from_value(json!({"id": 1})).map_err(parse)?,
            ))
            .await,
        server.list_troubleshooting_facets().await,
    ];
    for result in results {
        let result = result.map_err(failed)?;
        assert_eq!(result.is_error, Some(true));
        let body = result.structured_content.unwrap_or_default();
        assert_eq!(
            body["error"]["code"], "troubleshooting_unavailable",
            "{body}"
        );
    }

    let info = server.catalog_info().await.map_err(failed)?;
    assert_ne!(info.is_error, Some(true));
    let info = info.structured_content.unwrap_or_default();
    assert!(info["troubleshooting_contract"].is_null(), "{info}");
    assert_eq!(info["troubleshooting_guides"], 0);
    Ok(())
}

#[cfg(feature = "mcp")]
#[tokio::test]
async fn mcp_diagnose_dut_issue_prompt_grounds_answers_in_guides() -> Result<()> {
    use serde_json::json;
    let mut session = McpSession::start().await?;

    let listed = session.request("prompts/list", json!({})).await?;
    let prompt = listed["result"]["prompts"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|prompt| prompt["name"] == "diagnose-dut-issue")
        .cloned()
        .unwrap_or_default();
    let arguments = prompt["arguments"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|argument| {
            (
                argument["name"].as_str().unwrap_or_default().to_string(),
                argument["required"] == true,
            )
        })
        .collect::<Vec<_>>();
    let optional = |name: &str| (name.to_string(), false);
    assert_eq!(
        arguments,
        [
            optional("log"),
            optional("line"),
            optional("symptom"),
            optional("device"),
            optional("function"),
            optional("project"),
        ]
    );

    for arguments in [json!({}), json!({"device": "SSH"}), json!({"log": "  "})] {
        let rejected = session
            .request(
                "prompts/get",
                json!({"name": "diagnose-dut-issue", "arguments": arguments}),
            )
            .await?;
        assert_eq!(rejected["error"]["code"], -32602, "{rejected}");
    }

    async fn render(
        session: &mut McpSession,
        name: &str,
        arguments: serde_json::Value,
    ) -> Result<String> {
        let rendered = session
            .request("prompts/get", json!({"name": name, "arguments": arguments}))
            .await?;
        Ok(rendered["result"]["messages"][0]["content"]["text"]
            .as_str()
            .unwrap_or_default()
            .to_string())
    }

    let with_log = render(
        &mut session,
        "diagnose-dut-issue",
        json!({"log": "ERRCODE:201 wait prompt timeout", "device": "SSH", "project": "alpha"}),
    )
    .await?;
    let positions = [
        "`match_troubleshooting_log`",
        "`search_troubleshooting`",
        "`get_troubleshooting_guide`",
    ]
    .map(|tool| with_log.find(tool));
    assert!(positions.iter().all(Option::is_some), "{with_log}");
    assert!(positions.is_sorted(), "{with_log}");
    for heading in [
        "What is happening",
        "Symptom",
        "Root cause",
        "Log and script indicators",
        "Step-by-step guide",
        "What to do next",
    ] {
        assert!(
            with_log.lines().any(|line| line == format!("## {heading}")),
            "missing heading {heading}: {with_log}"
        );
    }
    for rule in [
        "ERRCODE:201 wait prompt timeout",
        "\"SSH\"",
        "\"alpha\"",
        "no troubleshooting guide matches",
        "Do not present a root cause as known",
        "#<id> <title>",
        "matched_indicators",
        "verbatim",
        "validation.status is \"valid\"",
        "\"not_a_script_line\"",
        "\"context_only\"",
        "candidates to check",
        "reference material",
    ] {
        assert!(with_log.contains(rule), "missing {rule:?}: {with_log}");
    }

    let without_log = render(
        &mut session,
        "diagnose-dut-issue",
        json!({"symptom": "DUT never answers", "line": "SSH|OPEN|dut@x|NULL|500|NEXT|FAIL"}),
    )
    .await?;
    assert!(
        !without_log.contains("match_troubleshooting_log"),
        "{without_log}"
    );
    assert!(
        without_log.contains("1. Call `search_troubleshooting`"),
        "{without_log}"
    );
    assert!(without_log.contains("`validate_line`"), "{without_log}");
    assert!(without_log.contains("DUT never answers"), "{without_log}");

    let failing_line = render(
        &mut session,
        "troubleshoot-failing-line",
        json!({"line": "SSH|OPEN|dut@x|NULL|500|NEXT|FAIL"}),
    )
    .await?;
    assert!(
        failing_line.contains("`search_troubleshooting`"),
        "{failing_line}"
    );
    assert!(
        failing_line.contains("diagnose-dut-issue"),
        "{failing_line}"
    );

    let instructions = session.initialized["result"]["instructions"]
        .as_str()
        .unwrap_or_default();
    for term in [
        "match_troubleshooting_log",
        "get_troubleshooting_guide",
        "diagnose-dut-issue",
    ] {
        assert!(instructions.contains(term), "instructions lack {term}");
    }
    session.finish().await
}
