mod cli;
mod crazydomains;
mod http_server;
mod mcp;
mod proxy;
mod security;
mod tools;
mod tools_extra;

use std::io::{self, BufRead, Write};
use std::process::ExitCode;
use std::sync::Arc;

use serde_json::{Value, json};

use crate::cli::{Command, parse_args, usage_text};
use crate::crazydomains::CrazyDomainsClient;
use crate::http_server::HttpServerConfig;
use crate::mcp::handle_message;
use crate::proxy::ProxyConfig;
use crate::tools::{dispatch_tool, tool_definitions};

fn run_stdio(client: &CrazyDomainsClient) {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());

    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let msg: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(_) => {
                let err = json!({
                    "jsonrpc": "2.0",
                    "id": null,
                    "error": { "code": -32700, "message": "Parse error" }
                });
                let _ = writeln!(out, "{err}");
                let _ = out.flush();
                continue;
            }
        };
        if let Some(res) = handle_message(client, &msg) {
            let _ = writeln!(out, "{res}");
            let _ = out.flush();
        }
    }
}

fn main() -> ExitCode {
    let cli = match parse_args(std::env::args().skip(1)) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Error: {e}\n\n{}", usage_text());
            return ExitCode::from(2);
        }
    };

    match cli.command {
        Command::Help => {
            println!("{}", usage_text());
            return ExitCode::SUCCESS;
        }
        Command::Version => {
            println!(
                "crazydomains-domain-tools-mcp {}",
                env!("CARGO_PKG_VERSION")
            );
            return ExitCode::SUCCESS;
        }
        _ => {}
    }

    let proxy_config = ProxyConfig::from_env_and_cli(cli.proxy.as_deref(), cli.no_proxy.as_deref());
    proxy_config.emit_warnings();

    let client = match CrazyDomainsClient::from_env_with_proxy(&proxy_config) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Error: {e}");
            return ExitCode::FAILURE;
        }
    };

    match cli.command {
        Command::Stdio => {
            run_stdio(&client);
            ExitCode::SUCCESS
        }
        Command::Serve {
            host,
            port,
            api_key,
        } => {
            let server_cfg = match HttpServerConfig::from_env_and_cli(host, port, api_key) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("Error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            if let Err(e) = http_server::serve(Arc::new(client), &server_cfg) {
                eprintln!("Error: {e}");
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
        Command::ListTools => {
            let tools = tool_definitions(client.policy());
            let pretty = serde_json::to_string_pretty(&tools).unwrap_or_else(|_| "[]".to_string());
            println!("{pretty}");
            ExitCode::SUCCESS
        }
        Command::Call { tool, args } => match dispatch_tool(&client, &tool, &args) {
            Ok(data) => {
                let pretty =
                    serde_json::to_string_pretty(&data).unwrap_or_else(|_| data.to_string());
                println!("{pretty}");
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("Error: {err}");
                ExitCode::FAILURE
            }
        },
        Command::Help | Command::Version => unreachable!(),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    use serde_json::json;

    use crate::crazydomains::{
        CrazyDomainsClient, HttpResponse, HttpTransport, compute_signature, normalize_domain,
    };
    use crate::mcp::handle_message;
    use crate::tools::{DnsRecord, dispatch_tool, filter_deleted_dns_records, merge_dns_records};

    #[derive(Clone, Default)]
    #[allow(dead_code)]
    struct RecordedCall {
        method: String,
        url: String,
        headers: Vec<(String, String)>,
        body: Option<String>,
    }

    struct MockTransport {
        calls: Arc<Mutex<Vec<RecordedCall>>>,
        handler: Box<dyn Fn(&RecordedCall) -> HttpResponse + Send + Sync>,
    }

    impl HttpTransport for MockTransport {
        fn request(
            &self,
            method: &str,
            url: &str,
            headers: &[(String, String)],
            body: Option<&str>,
        ) -> Result<HttpResponse, String> {
            let rec = RecordedCall {
                method: method.to_string(),
                url: url.to_string(),
                headers: headers.to_vec(),
                body: body.map(|s| s.to_string()),
            };
            self.calls.lock().unwrap().push(rec.clone());
            Ok((self.handler)(&rec))
        }
    }

    fn base_env() -> HashMap<String, String> {
        HashMap::from([
            ("CRAZYDOMAINS_API_KEY".into(), "secret-api-key".into()),
            ("CRAZYDOMAINS_DISABLE_BACKUPS".into(), "1".into()),
        ])
    }

    #[test]
    fn normalizes_domains() {
        assert_eq!(
            normalize_domain("Example.COM.AU.").unwrap(),
            "example.com.au"
        );
        assert!(normalize_domain("localhost").is_err());
    }

    #[test]
    fn signs_requests_with_request_id_and_md5_signature() {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let transport = MockTransport {
            calls: calls.clone(),
            handler: Box::new(|_| HttpResponse {
                status: 200,
                body: json!({"status": true, "data": {"balance": 120.5}}).to_string(),
            }),
        };
        let client = CrazyDomainsClient::new(base_env(), Box::new(transport));
        let res = dispatch_tool(&client, "account", &json!({"action": "balance"})).unwrap();
        assert_eq!(res["data"]["balance"], json!(120.5));

        let recorded = calls.lock().unwrap();
        assert_eq!(recorded.len(), 1);
        let req_id = recorded[0]
            .headers
            .iter()
            .find(|(k, _)| k == "Api-Request-Id")
            .map(|(_, v)| v.clone())
            .unwrap();
        let sig = recorded[0]
            .headers
            .iter()
            .find(|(k, _)| k == "Api-Signature")
            .map(|(_, v)| v.clone())
            .unwrap();
        assert_eq!(sig, compute_signature(&req_id, "secret-api-key"));
    }

    #[test]
    fn sandbox_url_and_safe_merge_write_dns() {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let transport = MockTransport {
            calls: calls.clone(),
            handler: Box::new(|rec| {
                if rec.method == "GET" {
                    HttpResponse {
                        status: 200,
                        body: json!({
                            "status": true,
                            "data": [
                                {"id": "10", "type": "A", "subdomain": "", "content": "1.1.1.1", "ttl": 3600}
                            ]
                        })
                        .to_string(),
                    }
                } else {
                    HttpResponse {
                        status: 200,
                        body: json!({"status": true}).to_string(),
                    }
                }
            }),
        };
        let mut env = base_env();
        env.insert("CRAZYDOMAINS_SANDBOX".into(), "1".into());
        let client = CrazyDomainsClient::new(env, Box::new(transport));
        let res = dispatch_tool(
            &client,
            "dns",
            &json!({
                "action": "set",
                "domain": "example.com.au",
                "record": {"name": "api", "type": "A", "value": "3.3.3.3", "ttl": 600}
            }),
        )
        .unwrap();
        assert_eq!(res["isSuccess"], json!(true));
        assert_eq!(res["recordCount"], json!(2));

        let recorded = calls.lock().unwrap();
        assert!(recorded[0].url.contains("reseller-api.sandbox.ds.network"));
        assert_eq!(recorded[0].method, "GET");
        assert_eq!(recorded[1].method, "POST");
    }

    #[test]
    fn filter_deleted_and_append_merge_work() {
        let existing = vec![
            DnsRecord {
                id: Some("1".into()),
                name: "@".into(),
                record_type: "TXT".into(),
                value: "v=spf1 ~all".into(),
                priority: None,
                ttl: 3600,
            },
            DnsRecord {
                id: Some("2".into()),
                name: "www".into(),
                record_type: "CNAME".into(),
                value: "example.com.au".into(),
                priority: None,
                ttl: 3600,
            },
        ];
        let merged = merge_dns_records(
            &existing,
            &[json!({"name": "@", "type": "TXT", "value": "google-site-verification=abc", "append": true})],
        )
        .unwrap();
        assert_eq!(merged.len(), 3);

        let (kept, removed) =
            filter_deleted_dns_records(&existing, &json!({"name": "www", "type": "CNAME"}));
        assert_eq!(kept.len(), 1);
        assert_eq!(removed.len(), 1);
    }

    #[test]
    fn mode_presets_and_purchase_guards() {
        let mut ro_env = base_env();
        ro_env.insert("CRAZYDOMAINS_MODE".into(), "read-only".into());
        let ro_client = CrazyDomainsClient::new(
            ro_env,
            Box::new(MockTransport {
                calls: Arc::new(Mutex::new(Vec::new())),
                handler: Box::new(|_| unreachable!()),
            }),
        );
        let ro_list = handle_message(
            &ro_client,
            &json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}),
        )
        .unwrap();
        let ro_tools = ro_list["result"]["tools"].as_array().unwrap();
        assert!(!ro_tools.iter().any(|t| t["name"] == "billing"));
        for t in ro_tools {
            assert_eq!(t["annotations"]["readOnlyHint"], json!(true));
        }

        let mut paid_env = base_env();
        paid_env.insert("CRAZYDOMAINS_MODE".into(), "paid".into());
        paid_env.insert("CRAZYDOMAINS_MAX_PURCHASE_USD".into(), "20".into());
        let paid_client = CrazyDomainsClient::new(
            paid_env,
            Box::new(MockTransport {
                calls: Arc::new(Mutex::new(Vec::new())),
                handler: Box::new(|_| unreachable!()),
            }),
        );
        let err = dispatch_tool(
            &paid_client,
            "billing",
            &json!({"action": "domain_register", "domain": "expensive.com.au", "estimatedCostUsd": 99.0}),
        )
        .unwrap_err();
        assert!(err.contains("CRAZYDOMAINS_MAX_PURCHASE_USD"));
    }

    #[test]
    fn protected_dns_record_and_audit() {
        let transport = MockTransport {
            calls: Arc::new(Mutex::new(Vec::new())),
            handler: Box::new(|_| {
                HttpResponse {
                status: 200,
                body: json!({
                    "status": true,
                    "data": [
                        {"id": "1", "type": "MX", "subdomain": "", "content": "mail.example.com.au", "priority": 10, "ttl": 3600},
                        {"id": "2", "type": "TXT", "subdomain": "", "content": "v=spf1 +all", "ttl": 3600}
                    ]
                })
                .to_string(),
            }
            }),
        };
        let client = CrazyDomainsClient::new(base_env(), Box::new(transport));

        let audit = dispatch_tool(
            &client,
            "dns",
            &json!({"action": "security_audit", "domain": "example.com.au"}),
        )
        .unwrap();
        assert!(audit["score"].as_i64().unwrap() < 60);

        let blocked = dispatch_tool(
            &client,
            "dns",
            &json!({"action": "delete", "domain": "example.com.au", "name": "@", "type": "MX"}),
        )
        .unwrap_err();
        assert!(blocked.contains("protected DNS record"));
    }

    #[test]
    fn backup_traversal_spend_cap_and_domain_id_scope_guards() {
        let tmp =
            std::env::temp_dir().join(format!("crazydomains-mcp-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();

        let mut env = base_env();
        env.insert("CRAZYDOMAINS_MODE".into(), "full-paid".into());
        env.insert("CRAZYDOMAINS_MAX_PURCHASE_USD".into(), "20".into());
        env.insert(
            "CRAZYDOMAINS_ALLOWED_DOMAINS".into(),
            "allowed.com.au".into(),
        );
        env.insert("CRAZYDOMAINS_DISABLE_BACKUPS".into(), "0".into());
        env.insert("CRAZYDOMAINS_BACKUP_DIR".into(), tmp.display().to_string());
        env.insert(
            "CRAZYDOMAINS_DISABLED_ACTIONS".into(),
            "domains.dnssec_*".into(),
        );

        let client = CrazyDomainsClient::new(
            env,
            Box::new(MockTransport {
                calls: Arc::new(Mutex::new(Vec::new())),
                handler: Box::new(|_| HttpResponse {
                    status: 200,
                    body: json!({"status": true, "data": []}).to_string(),
                }),
            }),
        );

        // full-paid enables purchase
        assert!(
            client.policy().summary()["allowPurchase"]
                .as_bool()
                .unwrap()
        );

        // prefix glob disables dnssec_* without disabling list
        assert!(!client.policy().is_action_exposed("domains", "dnssec_add"));
        assert!(client.policy().is_action_exposed("domains", "list"));

        // missing estimatedCostUsd blocked when MAX_PURCHASE_USD is set
        let err = dispatch_tool(
            &client,
            "billing",
            &json!({"action": "domain_register", "domain": "allowed.com.au"}),
        )
        .unwrap_err();
        assert!(err.contains("estimatedCostUsd"));

        // backup path traversal rejected
        let trav = client
            .policy()
            .load_dns_backup("../../etc/passwd")
            .unwrap_err();
        assert!(trav.contains("Invalid DNS backup reference"));

        // domainId mismatch blocked when domain scope restrictions are active
        let bypass = dispatch_tool(
            &client,
            "dns",
            &json!({
                "action": "delete",
                "domain": "allowed.com.au",
                "domainId": "999999",
                "name": "www"
            }),
        )
        .unwrap_err();
        assert!(bypass.contains("domainId"));

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
