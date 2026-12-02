use super::*;

#[test]
fn test_lookup_args_rejects_oversized_name() {
    let long_name = "a".repeat(MAX_NAME_LEN + 1);
    let json = serde_json::json!({ "name": long_name });
    let result: Result<LookupArgs, _> = serde_json::from_value(json);
    assert!(result.is_err());
    assert!(result.unwrap_err().to_string().contains("exceeds"));
}

#[test]
fn test_most_recent_not_vulnerable_args_rejects_oversized_name() {
    let long_name = "a".repeat(MAX_NAME_LEN + 1);
    let json = serde_json::json!({ "name": long_name });
    let result: Result<MostRecentNotVulnerableArgs, _> = serde_json::from_value(json);
    assert!(result.is_err());
    assert!(result.unwrap_err().to_string().contains("exceeds"));
}

#[test]
fn test_is_vulnerable_args_rejects_oversized_name() {
    let long_name = "a".repeat(MAX_NAME_LEN + 1);
    let json = serde_json::json!({ "name": long_name });
    let result: Result<IsVulnerableArgs, _> = serde_json::from_value(json);
    assert!(result.is_err());
    assert!(result.unwrap_err().to_string().contains("exceeds"));
}

#[test]
fn test_args_reject_oversized_ecosystem() {
    let long = "a".repeat(MAX_ECOSYSTEM_LEN + 1);
    let json = serde_json::json!({ "name": "lodash", "ecosystem": long });
    let result: Result<LookupArgs, _> = serde_json::from_value(json.clone());
    assert!(
        result
            .unwrap_err()
            .to_string()
            .contains("ecosystem exceeds")
    );
    let result: Result<IsVulnerableArgs, _> = serde_json::from_value(json.clone());
    assert!(result.is_err());
    let result: Result<MostRecentNotVulnerableArgs, _> = serde_json::from_value(json);
    assert!(result.is_err());
}

#[test]
fn test_args_ecosystem_optional() {
    let json = serde_json::json!({ "name": "requests==2.31.0" });
    let args: IsVulnerableArgs = serde_json::from_value(json).unwrap();
    assert!(args.ecosystem.is_none());
    let json = serde_json::json!({ "name": "lodash@4.17.15", "ecosystem": "npm" });
    let args: IsVulnerableArgs = serde_json::from_value(json).unwrap();
    assert_eq!(args.ecosystem.as_deref(), Some("npm"));
}

#[test]
fn test_allowed_hosts() {
    let defaults = allowed_hosts(None).unwrap();
    assert!(defaults.contains(&"mcp.fetter.io".to_string()));
    assert!(defaults.contains(&"localhost".to_string()));
    assert_eq!(allowed_hosts(Some("")).unwrap(), defaults);
    assert_eq!(
        allowed_hosts(Some("a.example.com, b.example.com:8080,")).unwrap(),
        vec![
            "a.example.com".to_string(),
            "b.example.com:8080".to_string()
        ]
    );
    assert!(allowed_hosts(Some("*")).is_none());
}

#[test]
fn test_tools_listed() {
    let server = FetterMcpServer::new();
    let mut names: Vec<String> = server
        .tool_router
        .list_all()
        .into_iter()
        .map(|t| t.name.to_string())
        .collect();
    names.sort();
    assert_eq!(
        names,
        vec![
            "is_vulnerable",
            "list_ecosystems",
            "lookup",
            "most_recent_not_vulnerable"
        ]
    );
}

#[tokio::test]
async fn test_root_redirect() {
    let r = root_redirect().await;
    assert_eq!(r.status(), axum::http::StatusCode::MOVED_PERMANENTLY);
    assert_eq!(
        r.headers().get(axum::http::header::LOCATION).unwrap(),
        "https://fetter.io/mcp"
    );
}

// -----------------------------------------------------------------------------
// server.json and README consistency

const SERVER_JSON: &str = include_str!("../server.json");
const README: &str = include_str!("../README.md");

#[test]
fn test_server_json_meets_registry_limits() {
    let v: serde_json::Value = serde_json::from_str(SERVER_JSON).unwrap();
    let description = v["description"].as_str().unwrap();
    // the MCP Registry rejects longer descriptions (422 on publish)
    assert!(
        description.chars().count() <= 100,
        "server.json description is {} characters; the MCP Registry allows 100",
        description.chars().count()
    );
    assert_eq!(v["name"], "io.github.fetter-io/fetter-mcp");
}

#[test]
fn test_server_json_version_matches_cargo() {
    let v: serde_json::Value = serde_json::from_str(SERVER_JSON).unwrap();
    assert_eq!(v["version"], env!("CARGO_PKG_VERSION"));
}

#[test]
fn test_server_json_remote_url() {
    let v: serde_json::Value = serde_json::from_str(SERVER_JSON).unwrap();
    let remotes = v["remotes"].as_array().unwrap();
    assert!(
        remotes
            .iter()
            .any(|r| r["type"] == "streamable-http" && r["url"] == "https://mcp.fetter.io/mcp")
    );
}

#[test]
fn test_readme_documents_every_ecosystem() {
    for info in list_ecosystems_impl().ecosystems {
        let row = format!("| `{}` | `{}` |", info.name, info.exact_example);
        assert!(README.contains(&row), "README table has no row: {row}");
    }
}

#[test]
fn test_arg_docs_name_every_ecosystem() {
    let schema = serde_json::to_string(&schemars::schema_for!(LookupArgs)).unwrap();
    for info in list_ecosystems_impl().ecosystems {
        assert!(
            schema.contains(&format!("\\\"{}\\\"", info.name)),
            "ecosystem argument docs do not mention {:?}",
            info.name
        );
    }
}
