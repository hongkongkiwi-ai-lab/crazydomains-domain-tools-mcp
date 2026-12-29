use std::io::Read;
use std::sync::Arc;

use serde_json::{Value, json};
use tiny_http::{Header, Method, Request, Response, Server, StatusCode};

use crate::crazydomains::CrazyDomainsClient;
use crate::mcp::handle_message;

const MAX_BODY_BYTES: usize = 2 * 1024 * 1024;
const SERVER_NAME: &str = "crazydomains-domain-tools-mcp";
const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Clone)]
pub struct HttpServerConfig {
    pub host: String,
    pub port: u16,
    pub api_key: Option<String>,
}

impl HttpServerConfig {
    pub fn from_env_and_cli(
        cli_host: Option<String>,
        cli_port: Option<u16>,
        cli_api_key: Option<String>,
    ) -> Result<Self, String> {
        let host = cli_host
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                std::env::var("CRAZYDOMAINS_MCP_HOST")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
            })
            .unwrap_or_else(|| "127.0.0.1".to_string());

        let port = match cli_port {
            Some(p) => p,
            None => match std::env::var("CRAZYDOMAINS_MCP_PORT")
                .ok()
                .filter(|raw| !raw.trim().is_empty())
            {
                Some(raw) => raw
                    .trim()
                    .parse::<u16>()
                    .map_err(|_| format!("Invalid CRAZYDOMAINS_MCP_PORT value: '{raw}'"))?,
                None => 8080,
            },
        };

        let api_key = cli_api_key
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                std::env::var("CRAZYDOMAINS_MCP_API_KEY")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
            })
            .or_else(|| {
                std::env::var("MCP_API_KEY")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
            });

        Ok(Self {
            host,
            port,
            api_key,
        })
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn is_authorized(request: &Request, expected_key: &str) -> bool {
    for header in request.headers() {
        let field = header.field.as_str().as_str();
        let value = header.value.as_str().trim();
        if field.eq_ignore_ascii_case("authorization") {
            if let Some(rest) = value.get(..7)
                && rest.eq_ignore_ascii_case("bearer ")
            {
                let token = value[7..].trim();
                if constant_time_eq(token.as_bytes(), expected_key.as_bytes()) {
                    return true;
                }
            }
        } else if field.eq_ignore_ascii_case("x-api-key")
            && constant_time_eq(value.as_bytes(), expected_key.as_bytes())
        {
            return true;
        }
    }
    false
}

fn json_response(status: u16, body: &Value) -> Response<std::io::Cursor<Vec<u8>>> {
    let bytes = serde_json::to_vec(body).unwrap_or_else(|_| b"{}".to_vec());
    let mut resp = Response::from_data(bytes).with_status_code(StatusCode(status));
    if let Ok(header) = Header::from_bytes("Content-Type", "application/json") {
        resp.add_header(header);
    }
    resp
}

fn empty_response(status: u16) -> Response<std::io::Cursor<Vec<u8>>> {
    Response::from_data(Vec::new()).with_status_code(StatusCode(status))
}

fn handle_request(mut request: Request, client: &CrazyDomainsClient, api_key: Option<&str>) {
    let url_path = request.url().split('?').next().unwrap_or(request.url());
    let method = request.method().clone();

    match (method, url_path) {
        (Method::Get, "/health") => {
            let body = json!({
                "status": "ok",
                "name": SERVER_NAME,
                "version": SERVER_VERSION,
            });
            let _ = request.respond(json_response(200, &body));
        }
        (Method::Post, "/mcp") => {
            if let Some(expected) = api_key
                && !is_authorized(&request, expected)
            {
                let body = json!({
                    "jsonrpc": "2.0",
                    "id": null,
                    "error": { "code": -32001, "message": "Unauthorized" }
                });
                let _ = request.respond(json_response(401, &body));
                return;
            }

            let mut buf = Vec::new();
            let read_result = request
                .as_reader()
                .take((MAX_BODY_BYTES + 1) as u64)
                .read_to_end(&mut buf);
            if let Err(e) = read_result {
                let body = json!({
                    "jsonrpc": "2.0",
                    "id": null,
                    "error": { "code": -32700, "message": format!("Failed to read request body: {e}") }
                });
                let _ = request.respond(json_response(400, &body));
                return;
            }
            if buf.len() > MAX_BODY_BYTES {
                let body = json!({
                    "jsonrpc": "2.0",
                    "id": null,
                    "error": { "code": -32600, "message": "Request body too large" }
                });
                let _ = request.respond(json_response(413, &body));
                return;
            }

            let msg: Value = match serde_json::from_slice(&buf) {
                Ok(v) => v,
                Err(_) => {
                    let body = json!({
                        "jsonrpc": "2.0",
                        "id": null,
                        "error": { "code": -32700, "message": "Parse error" }
                    });
                    let _ = request.respond(json_response(400, &body));
                    return;
                }
            };

            match handle_message(client, &msg) {
                Some(resp_json) => {
                    let _ = request.respond(json_response(200, &resp_json));
                }
                None => {
                    let _ = request.respond(empty_response(202));
                }
            }
        }
        (_, "/mcp") | (_, "/health") => {
            let body = json!({ "error": "Method not allowed" });
            let _ = request.respond(json_response(405, &body));
        }
        _ => {
            let body = json!({ "error": "Not found" });
            let _ = request.respond(json_response(404, &body));
        }
    }
}

pub fn serve(client: Arc<CrazyDomainsClient>, config: &HttpServerConfig) -> Result<(), String> {
    let bind_addr = format!("{}:{}", config.host, config.port);
    let server = Server::http(&bind_addr)
        .map_err(|e| format!("Failed to bind HTTP server on {bind_addr}: {e}"))?;
    let auth_status = if config.api_key.is_some() {
        "enabled"
    } else {
        "disabled"
    };
    eprintln!(
        "{SERVER_NAME} {SERVER_VERSION} listening on http://{bind_addr} (POST /mcp, GET /health, auth: {auth_status})"
    );

    let api_key: Option<Arc<str>> = config.api_key.as_deref().map(Arc::from);
    for request in server.incoming_requests() {
        let client = Arc::clone(&client);
        let api_key = api_key.clone();
        std::thread::spawn(move || {
            handle_request(request, &client, api_key.as_deref());
        });
    }

    Ok(())
}
