use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::crazydomains::{CrazyDomainsClient, normalize_domain, percent_encode};
use crate::security::{
    SecurityPolicy, audit_dns_security, build_security_preset_records, diff_dns_records,
    find_protected_record_impacts,
};
use crate::tools_extra::{handle_account, handle_billing, handle_customers, handle_transfers};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct DnsRecord {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub name: String,
    #[serde(rename = "type")]
    pub record_type: String,
    pub value: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<u32>,
    #[serde(default = "default_ttl")]
    pub ttl: u32,
}

fn default_ttl() -> u32 {
    3600
}

pub fn arg_str<'a>(args: &'a Value, key: &str) -> Option<&'a str> {
    args.get(key).and_then(|v| v.as_str())
}

pub fn arg_u64(args: &Value, key: &str) -> Option<u64> {
    args.get(key).and_then(|v| v.as_u64())
}

pub fn arg_bool(args: &Value, key: &str) -> Option<bool> {
    args.get(key).and_then(|v| v.as_bool())
}

pub fn arg_f64(args: &Value, key: &str) -> Option<f64> {
    args.get(key).and_then(|v| v.as_f64())
}

/// Normalizes a Dreamscape / CrazyDomains DNS record object into `DnsRecord`.
pub fn parse_ds_record(item: &Value) -> Option<DnsRecord> {
    let id = item.get("id").map(|v| {
        v.as_str()
            .map(|s| s.to_string())
            .unwrap_or_else(|| v.to_string())
    });
    let record_type = item.get("type")?.as_str()?.to_ascii_uppercase();
    let name = item
        .get("subdomain")
        .or_else(|| item.get("host"))
        .or_else(|| item.get("name"))
        .and_then(|v| v.as_str())
        .map(|s| if s.is_empty() { "@" } else { s })
        .unwrap_or("@")
        .to_string();
    let value = item
        .get("content")
        .or_else(|| item.get("value"))
        .or_else(|| item.get("address"))
        .or_else(|| item.get("target"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let priority = item
        .get("priority")
        .or_else(|| item.get("mxPref"))
        .and_then(|v| v.as_u64())
        .map(|v| v as u32);
    let ttl = item
        .get("ttl")
        .and_then(|v| v.as_u64())
        .map(|v| v as u32)
        .unwrap_or(3600);

    Some(DnsRecord {
        id,
        name,
        record_type,
        value,
        priority,
        ttl,
    })
}

fn to_ds_record_payload(rec: &DnsRecord) -> Value {
    let mut obj = json!({
        "type": rec.record_type.to_ascii_uppercase(),
        "subdomain": if rec.name == "@" { "" } else { rec.name.as_str() },
        "content": rec.value,
        "ttl": rec.ttl,
    });
    if let Some(p) = rec.priority {
        obj["priority"] = json!(p);
    }
    obj
}

/// Fetches all DNS records for a domain via `GET /domains/{domain_id}/dns` (or domain name).
fn fetch_all_dns_records(
    client: &CrazyDomainsClient,
    domain: &str,
    domain_id: Option<&str>,
) -> Result<Vec<DnsRecord>, String> {
    let target = domain_id.unwrap_or(domain);
    let res = client.request(
        "GET",
        &format!("/domains/{}/dns", percent_encode(target)),
        &[],
        None,
    )?;
    let arr = res
        .get("data")
        .and_then(|d| {
            d.as_array()
                .or_else(|| d.get("records").and_then(|r| r.as_array()))
        })
        .or_else(|| res.get("records").and_then(|r| r.as_array()))
        .or_else(|| res.as_array())
        .cloned()
        .unwrap_or_default();
    Ok(arr.iter().filter_map(parse_ds_record).collect())
}

fn create_dns_record(
    client: &CrazyDomainsClient,
    target: &str,
    rec: &DnsRecord,
) -> Result<(), String> {
    let payload = to_ds_record_payload(rec);
    client.request(
        "POST",
        &format!("/domains/{}/dns", percent_encode(target)),
        &[],
        Some(&payload),
    )?;
    Ok(())
}

fn delete_dns_record_by_id(
    client: &CrazyDomainsClient,
    target: &str,
    rec: &DnsRecord,
) -> Result<(), String> {
    if let Some(ref id) = rec.id {
        client.request(
            "DELETE",
            &format!(
                "/domains/{}/dns/{}",
                percent_encode(target),
                percent_encode(id)
            ),
            &[],
            None,
        )?;
    } else {
        let payload = to_ds_record_payload(rec);
        client.request(
            "DELETE",
            &format!("/domains/{}/dns", percent_encode(target)),
            &[],
            Some(&payload),
        )?;
    }
    Ok(())
}

pub fn merge_dns_records(
    existing: &[DnsRecord],
    incoming: &[Value],
) -> Result<Vec<DnsRecord>, String> {
    let mut records = existing.to_vec();
    for item in incoming {
        let name = arg_str(item, "name")
            .or_else(|| arg_str(item, "subdomain"))
            .ok_or_else(|| "Each DNS record requires 'name'".to_string())?
            .to_string();
        let record_type = arg_str(item, "type")
            .ok_or_else(|| "Each DNS record requires 'type'".to_string())?
            .to_ascii_uppercase();
        let value = arg_str(item, "value")
            .or_else(|| arg_str(item, "content"))
            .or_else(|| arg_str(item, "address"))
            .ok_or_else(|| "Each DNS record requires 'value' (or 'content'/'address')".to_string())?
            .to_string();
        let ttl = arg_u64(item, "ttl").unwrap_or(3600) as u32;
        let priority = arg_u64(item, "priority")
            .or_else(|| arg_u64(item, "mxPref"))
            .map(|v| v as u32);
        let append = arg_bool(item, "append").unwrap_or(false);

        if !append {
            records.retain(|r| {
                !(r.name.eq_ignore_ascii_case(&name)
                    && r.record_type.eq_ignore_ascii_case(&record_type))
            });
        }
        records.push(DnsRecord {
            id: None,
            name,
            record_type,
            value,
            priority,
            ttl,
        });
    }
    Ok(records)
}

pub fn filter_deleted_dns_records(
    existing: &[DnsRecord],
    selector: &Value,
) -> (Vec<DnsRecord>, Vec<DnsRecord>) {
    let name = arg_str(selector, "name").or_else(|| arg_str(selector, "subdomain"));
    let record_type = arg_str(selector, "type");
    let value = arg_str(selector, "value")
        .or_else(|| arg_str(selector, "content"))
        .or_else(|| arg_str(selector, "address"));
    let id = arg_str(selector, "recordId");

    let mut kept = Vec::new();
    let mut removed = Vec::new();
    for rec in existing {
        let mut matched = true;
        if let Some(rid) = id
            && rec.id.as_deref() != Some(rid)
        {
            matched = false;
        }
        if let Some(n) = name
            && !rec.name.eq_ignore_ascii_case(n)
        {
            matched = false;
        }
        if let Some(t) = record_type
            && !rec.record_type.eq_ignore_ascii_case(t)
        {
            matched = false;
        }
        if let Some(v) = value
            && rec.value != v
        {
            matched = false;
        }
        if matched {
            removed.push(rec.clone());
        } else {
            kept.push(rec.clone());
        }
    }
    (kept, removed)
}

fn tool_annotations(policy: &SecurityPolicy, tool: &str) -> Value {
    let ro = policy.tool_is_read_only(tool);
    let destructive = policy.tool_has_destructive(tool);
    json!({
        "readOnlyHint": ro,
        "destructiveHint": destructive,
        "idempotentHint": ro,
        "openWorldHint": true
    })
}

pub fn tool_definitions(policy: &SecurityPolicy) -> Vec<Value> {
    let mut tools = Vec::new();

    let domain_actions = policy.exposed_actions_for_tool("domains");
    if !domain_actions.is_empty() {
        tools.push(json!({
            "name": "domains",
            "description": "Manage CrazyDomains / Dreamscape Reseller domains: list, get details, check availability, nameservers, transfer lock, auto-renew, WHOIS privacy, contacts, EPP auth code, DNSSEC DS records, glue/child hosts, and (when enabled) register/renew.",
            "annotations": tool_annotations(policy, "domains"),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": { "type": "string", "enum": domain_actions },
                    "domain": { "type": "string", "description": "Domain name, e.g. example.com.au" },
                    "domainId": { "type": "string", "description": "Optional Dreamscape domain ID (defaults to domain name if omitted)" },
                    "domains": { "type": "array", "items": { "type": "string" }, "description": "List of domains for bulk availability check" },
                    "page": { "type": "integer" },
                    "limit": { "type": "integer" },
                    "status": { "type": "string" },
                    "nameservers": { "type": "array", "items": { "type": "string" }, "description": "Nameserver hostnames for set_nameservers" },
                    "locked": { "type": "boolean", "description": "Transfer lock toggle for set_lock (unlocking requires CRAZYDOMAINS_ALLOW_UNLOCK=1)" },
                    "autoRenew": { "type": "boolean", "description": "Auto-renew toggle for set_autorenew / register" },
                    "privacy": { "type": "boolean", "description": "WHOIS privacy toggle for set_privacy" },
                    "contacts": { "type": "object", "description": "Contacts payload for set_contacts" },
                    "customerId": { "type": "string", "description": "Customer ID for register" },
                    "period": { "type": "integer", "description": "Registration/renewal years (default 1)" },
                    "dsRecord": { "type": "object", "description": "DNSSEC DS record payload for dnssec_add" },
                    "dsRecordId": { "type": "string", "description": "DNSSEC DS record ID for dnssec_delete" },
                    "host": { "type": "string", "description": "Child nameserver host for hosts_create/hosts_delete" },
                    "ip": { "type": "string", "description": "IPv4/IPv6 address for hosts_create" },
                    "estimatedCostUsd": { "type": "number" },
                    "dryRun": { "type": "boolean" }
                },
                "required": ["action"]
            }
        }));
    }

    let dns_actions = policy.exposed_actions_for_tool("dns");
    if !dns_actions.is_empty() {
        tools.push(json!({
            "name": "dns",
            "description": "Manage CrazyDomains / Dreamscape DNS records with safe merge-write, automatic local backups, protected record guards (root MX/NS/SPF/DMARC/DKIM/CAA), dryRun previews, DNS security audits, and one-click security presets.",
            "annotations": tool_annotations(policy, "dns"),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": { "type": "string", "enum": dns_actions },
                    "domain": { "type": "string" },
                    "domainId": { "type": "string", "description": "Optional Dreamscape domain ID" },
                    "record": { "type": "object", "description": "Single DNS record for set ({name, type, value, ttl?, priority?, append?})" },
                    "records": { "type": "array", "items": { "type": "object" }, "description": "Multiple DNS records for set or replace" },
                    "recordId": { "type": "string", "description": "Specific record ID for delete" },
                    "name": { "type": "string" },
                    "type": { "type": "string" },
                    "value": { "type": "string" },
                    "preset": { "type": "string", "enum": ["caa", "spf", "dmarc", "parked_email"] },
                    "ca": { "type": "string" },
                    "includes": { "type": "array", "items": { "type": "string" } },
                    "qualifier": { "type": "string" },
                    "policy": { "type": "string" },
                    "rua": { "type": "string" },
                    "ruf": { "type": "string" },
                    "pct": { "type": "integer" },
                    "backupId": { "type": "string" },
                    "dryRun": { "type": "boolean" },
                    "force": { "type": "boolean" }
                },
                "required": ["action"]
            }
        }));
    }

    let transfer_actions = policy.exposed_actions_for_tool("transfers");
    if !transfer_actions.is_empty() {
        tools.push(json!({
            "name": "transfers",
            "description": "Check CrazyDomains / Dreamscape domain transfer eligibility/status and (when enabled) initiate inbound transfers.",
            "annotations": tool_annotations(policy, "transfers"),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": { "type": "string", "enum": transfer_actions },
                    "domain": { "type": "string" },
                    "domainId": { "type": "string" },
                    "authCode": { "type": "string" },
                    "customerId": { "type": "string" },
                    "period": { "type": "integer" },
                    "estimatedCostUsd": { "type": "number" },
                    "dryRun": { "type": "boolean" }
                },
                "required": ["action", "domain"]
            }
        }));
    }

    let customer_actions = policy.exposed_actions_for_tool("customers");
    if !customer_actions.is_empty() {
        tools.push(json!({
            "name": "customers",
            "description": "Manage Dreamscape / CrazyDomains reseller customer profiles (list, get, create, update).",
            "annotations": tool_annotations(policy, "customers"),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": { "type": "string", "enum": customer_actions },
                    "customerId": { "type": "string" },
                    "page": { "type": "integer" },
                    "limit": { "type": "integer" },
                    "customer": { "type": "object", "description": "Customer fields for create/update" }
                },
                "required": ["action"]
            }
        }));
    }

    let account_actions = policy.exposed_actions_for_tool("account");
    if !account_actions.is_empty() {
        tools.push(json!({
            "name": "account",
            "description": "Check CrazyDomains / Dreamscape reseller account balance, supported TLDs, TLD pricing, and active MCP security policy.",
            "annotations": tool_annotations(policy, "account"),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": { "type": "string", "enum": account_actions },
                    "tld": { "type": "string", "description": "Optional TLD filter for pricing" }
                },
                "required": ["action"]
            }
        }));
    }

    let billing_actions = policy.exposed_actions_for_tool("billing");
    if !billing_actions.is_empty() {
        tools.push(json!({
            "name": "billing",
            "description": "PAID ACTIONS ONLY (hidden unless CRAZYDOMAINS_ALLOW_PAID=1 or CRAZYDOMAINS_MODE=paid|full): register, renew, or transfer domains.",
            "annotations": tool_annotations(policy, "billing"),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "action": { "type": "string", "enum": billing_actions },
                    "domain": { "type": "string" },
                    "domainId": { "type": "string" },
                    "customerId": { "type": "string" },
                    "period": { "type": "integer" },
                    "authCode": { "type": "string" },
                    "nameservers": { "type": "array", "items": { "type": "string" } },
                    "estimatedCostUsd": { "type": "number" },
                    "dryRun": { "type": "boolean" }
                },
                "required": ["action", "domain"]
            }
        }));
    }

    tools
}

pub fn dispatch_tool(
    client: &CrazyDomainsClient,
    tool: &str,
    args: &Value,
) -> Result<Value, String> {
    let action = arg_str(args, "action").unwrap_or("");
    if !action.is_empty() {
        client.policy().check_action_allowed(tool, action)?;
    }
    let dry_run = arg_bool(args, "dryRun").unwrap_or(false);
    let domain = arg_str(args, "domain");

    let result = match tool {
        "domains" => handle_domains(client, args),
        "dns" => handle_dns(client, args),
        "transfers" => handle_transfers(client, args),
        "customers" => handle_customers(client, args),
        "account" => handle_account(client, args),
        "billing" => handle_billing(client, args),
        other => Err(format!("Unknown tool: {other}")),
    };

    if matches!(
        tool,
        "domains" | "dns" | "transfers" | "customers" | "billing"
    ) && !matches!(
        action,
        "list"
            | "get"
            | "check"
            | "get_nameservers"
            | "get_contacts"
            | "dnssec_list"
            | "hosts_list"
            | "security_audit"
            | "list_backups"
    ) {
        let audit_domain = domain.or_else(|| {
            result
                .as_ref()
                .ok()
                .and_then(|v| v.get("domain"))
                .and_then(|v| v.as_str())
        });
        client.policy().write_audit(
            tool,
            action,
            audit_domain,
            dry_run,
            result.is_ok(),
            result.as_ref().err().map(|e| e.as_str()),
        );
    }

    result
}

pub fn handle_domains(client: &CrazyDomainsClient, args: &Value) -> Result<Value, String> {
    let action = arg_str(args, "action").ok_or("Missing 'action' for domains tool")?;
    let dry_run = arg_bool(args, "dryRun").unwrap_or(false);

    match action {
        "list" => {
            let mut query = Vec::new();
            if let Some(p) = arg_u64(args, "page") {
                query.push(("page", p.to_string()));
            }
            if let Some(l) = arg_u64(args, "limit") {
                query.push(("limit", l.to_string()));
            }
            if let Some(s) = arg_str(args, "status") {
                query.push(("status", s.to_string()));
            }
            client.request("GET", "/domains", &query, None)
        }
        "get" => {
            let target = domain_target(args)?;
            client.request(
                "GET",
                &format!("/domains/{}", percent_encode(&target)),
                &[],
                None,
            )
        }
        "check" => {
            let domains: Vec<String> =
                if let Some(arr) = args.get("domains").and_then(|v| v.as_array()) {
                    let res: Result<Vec<String>, String> = arr
                        .iter()
                        .filter_map(|v| v.as_str())
                        .map(normalize_domain)
                        .collect();
                    res?
                } else {
                    vec![normalize_domain(
                        arg_str(args, "domain").ok_or("Missing 'domain' or 'domains'")?,
                    )?]
                };
            if domains.is_empty() {
                return Err("Provide at least one domain to check".into());
            }
            client.request(
                "POST",
                "/domains/availability",
                &[],
                Some(&json!({ "domain_names": domains })),
            )
        }
        "get_nameservers" => {
            let target = domain_target(args)?;
            client.request(
                "GET",
                &format!("/domains/{}/nameservers", percent_encode(&target)),
                &[],
                None,
            )
        }
        "set_nameservers" => {
            let domain = normalize_domain(arg_str(args, "domain").ok_or("Missing 'domain'")?)?;
            let target = arg_str(args, "domainId").unwrap_or(&domain);
            client
                .policy()
                .check_mutation("domains.set_nameservers", Some(&domain))?;
            let nameservers = args
                .get("nameservers")
                .ok_or("Missing 'nameservers' array")?;
            let payload = json!({ "nameservers": nameservers });
            if dry_run {
                return Ok(json!({ "dryRun": true, "domain": domain, "payload": payload }));
            }
            client.request(
                "PUT",
                &format!("/domains/{}/nameservers", percent_encode(target)),
                &[],
                Some(&payload),
            )
        }
        "set_lock" => {
            let domain = normalize_domain(arg_str(args, "domain").ok_or("Missing 'domain'")?)?;
            let target = arg_str(args, "domainId").unwrap_or(&domain);
            let locked = arg_bool(args, "locked")
                .or_else(|| arg_bool(args, "isLocked"))
                .ok_or("Missing boolean 'locked'")?;
            if !locked {
                client.policy().check_unlock(&domain)?;
            } else {
                client
                    .policy()
                    .check_mutation("domains.set_lock", Some(&domain))?;
            }
            let payload = json!({ "is_locked": locked });
            if dry_run {
                return Ok(json!({ "dryRun": true, "domain": domain, "payload": payload }));
            }
            client.request(
                "PUT",
                &format!("/domains/{}/lock", percent_encode(target)),
                &[],
                Some(&payload),
            )
        }
        "set_autorenew" => {
            let domain = normalize_domain(arg_str(args, "domain").ok_or("Missing 'domain'")?)?;
            let target = arg_str(args, "domainId").unwrap_or(&domain);
            client
                .policy()
                .check_mutation("domains.set_autorenew", Some(&domain))?;
            let auto_renew = arg_bool(args, "autoRenew").ok_or("Missing boolean 'autoRenew'")?;
            let payload = json!({ "auto_renew": auto_renew });
            if dry_run {
                return Ok(json!({ "dryRun": true, "domain": domain, "payload": payload }));
            }
            client.request(
                "PUT",
                &format!("/domains/{}/auto-renew", percent_encode(target)),
                &[],
                Some(&payload),
            )
        }
        "set_privacy" => {
            let domain = normalize_domain(arg_str(args, "domain").ok_or("Missing 'domain'")?)?;
            let target = arg_str(args, "domainId").unwrap_or(&domain);
            client
                .policy()
                .check_mutation("domains.set_privacy", Some(&domain))?;
            let privacy = arg_bool(args, "privacy").ok_or("Missing boolean 'privacy'")?;
            let payload = json!({ "is_private": privacy });
            if dry_run {
                return Ok(json!({ "dryRun": true, "domain": domain, "payload": payload }));
            }
            client.request(
                "PUT",
                &format!("/domains/{}/privacy", percent_encode(target)),
                &[],
                Some(&payload),
            )
        }
        "get_contacts" => {
            let target = domain_target(args)?;
            client.request(
                "GET",
                &format!("/domains/{}/contacts", percent_encode(&target)),
                &[],
                None,
            )
        }
        "set_contacts" => {
            let domain = normalize_domain(arg_str(args, "domain").ok_or("Missing 'domain'")?)?;
            let target = arg_str(args, "domainId").unwrap_or(&domain);
            client
                .policy()
                .check_mutation("domains.set_contacts", Some(&domain))?;
            let contacts = args.get("contacts").ok_or("Missing 'contacts' object")?;
            if dry_run {
                return Ok(json!({ "dryRun": true, "domain": domain, "contacts": contacts }));
            }
            client.request(
                "PUT",
                &format!("/domains/{}/contacts", percent_encode(target)),
                &[],
                Some(contacts),
            )
        }
        "get_auth_code" => {
            let target = domain_target(args)?;
            client.request(
                "GET",
                &format!("/domains/{}/auth-code", percent_encode(&target)),
                &[],
                None,
            )
        }
        "dnssec_list" => {
            let target = domain_target(args)?;
            client.request(
                "GET",
                &format!("/domains/{}/dnssec", percent_encode(&target)),
                &[],
                None,
            )
        }
        "dnssec_add" => {
            let domain = normalize_domain(arg_str(args, "domain").ok_or("Missing 'domain'")?)?;
            let target = arg_str(args, "domainId").unwrap_or(&domain);
            client
                .policy()
                .check_mutation("domains.dnssec_add", Some(&domain))?;
            let ds = args.get("dsRecord").ok_or("Missing 'dsRecord' object")?;
            if dry_run {
                return Ok(json!({ "dryRun": true, "domain": domain, "dsRecord": ds }));
            }
            client.request(
                "POST",
                &format!("/domains/{}/dnssec", percent_encode(target)),
                &[],
                Some(ds),
            )
        }
        "dnssec_delete" => {
            let domain = normalize_domain(arg_str(args, "domain").ok_or("Missing 'domain'")?)?;
            let target = arg_str(args, "domainId").unwrap_or(&domain);
            let ds_id = arg_str(args, "dsRecordId").ok_or("Missing 'dsRecordId'")?;
            client
                .policy()
                .check_mutation("domains.dnssec_delete", Some(&domain))?;
            if dry_run {
                return Ok(json!({ "dryRun": true, "domain": domain, "dsRecordId": ds_id }));
            }
            client.request(
                "DELETE",
                &format!(
                    "/domains/{}/dnssec/{}",
                    percent_encode(target),
                    percent_encode(ds_id)
                ),
                &[],
                None,
            )
        }
        "hosts_list" => {
            let target = domain_target(args)?;
            client.request(
                "GET",
                &format!("/domains/{}/hosts", percent_encode(&target)),
                &[],
                None,
            )
        }
        "hosts_create" => {
            let domain = normalize_domain(arg_str(args, "domain").ok_or("Missing 'domain'")?)?;
            let target = arg_str(args, "domainId").unwrap_or(&domain);
            let host = arg_str(args, "host").ok_or("Missing 'host'")?;
            let ip = arg_str(args, "ip").ok_or("Missing 'ip'")?;
            client
                .policy()
                .check_mutation("domains.hosts_create", Some(&domain))?;
            let payload = json!({ "host": host, "ip": ip });
            if dry_run {
                return Ok(json!({ "dryRun": true, "domain": domain, "payload": payload }));
            }
            client.request(
                "POST",
                &format!("/domains/{}/hosts", percent_encode(target)),
                &[],
                Some(&payload),
            )
        }
        "hosts_delete" => {
            let domain = normalize_domain(arg_str(args, "domain").ok_or("Missing 'domain'")?)?;
            let target = arg_str(args, "domainId").unwrap_or(&domain);
            let host = arg_str(args, "host").ok_or("Missing 'host'")?;
            client
                .policy()
                .check_mutation("domains.hosts_delete", Some(&domain))?;
            if dry_run {
                return Ok(json!({ "dryRun": true, "domain": domain, "host": host }));
            }
            client.request(
                "DELETE",
                &format!(
                    "/domains/{}/hosts/{}",
                    percent_encode(target),
                    percent_encode(host)
                ),
                &[],
                None,
            )
        }
        "register" => execute_domain_register(client, args),
        "renew" => execute_domain_renew(client, args),
        other => Err(format!("Unknown domains action: '{other}'")),
    }
}

fn domain_target(args: &Value) -> Result<String, String> {
    if let Some(id) = arg_str(args, "domainId") {
        return Ok(id.to_string());
    }
    normalize_domain(arg_str(args, "domain").ok_or("Missing 'domain' or 'domainId'")?)
}

pub fn execute_domain_register(client: &CrazyDomainsClient, args: &Value) -> Result<Value, String> {
    let domain = normalize_domain(arg_str(args, "domain").ok_or("Missing 'domain'")?)?;
    let dry_run = arg_bool(args, "dryRun").unwrap_or(false);
    let est = arg_f64(args, "estimatedCostUsd");
    client
        .policy()
        .check_purchase("domains.register", Some(&domain), est)?;

    let period = arg_u64(args, "period")
        .or_else(|| arg_u64(args, "years"))
        .unwrap_or(1);
    let mut payload = json!({
        "domain_name": domain,
        "period": period,
    });
    if let Some(cid) = arg_str(args, "customerId") {
        payload["customer_id"] = json!(cid);
    }
    if let Some(ns) = args.get("nameservers") {
        payload["nameservers"] = ns.clone();
    }
    if let Some(ar) = arg_bool(args, "autoRenew") {
        payload["auto_renew"] = json!(ar);
    }
    if dry_run {
        return Ok(json!({ "dryRun": true, "domain": domain, "payload": payload }));
    }
    client.request("POST", "/domains", &[], Some(&payload))
}

pub fn execute_domain_renew(client: &CrazyDomainsClient, args: &Value) -> Result<Value, String> {
    let domain = normalize_domain(arg_str(args, "domain").ok_or("Missing 'domain'")?)?;
    let target = arg_str(args, "domainId").unwrap_or(&domain);
    let dry_run = arg_bool(args, "dryRun").unwrap_or(false);
    let est = arg_f64(args, "estimatedCostUsd");
    client
        .policy()
        .check_purchase("domains.renew", Some(&domain), est)?;

    let period = arg_u64(args, "period")
        .or_else(|| arg_u64(args, "years"))
        .unwrap_or(1);
    let payload = json!({ "period": period });
    if dry_run {
        return Ok(json!({ "dryRun": true, "domain": domain, "payload": payload }));
    }
    client.request(
        "POST",
        &format!("/domains/{}/renew", percent_encode(target)),
        &[],
        Some(&payload),
    )
}

pub fn handle_dns(client: &CrazyDomainsClient, args: &Value) -> Result<Value, String> {
    let action = arg_str(args, "action").ok_or("Missing 'action' for dns tool")?;
    let dry_run = arg_bool(args, "dryRun").unwrap_or(false);
    let force = arg_bool(args, "force").unwrap_or(false);
    let domain_id = arg_str(args, "domainId");

    match action {
        "get" => {
            let domain = normalize_domain(arg_str(args, "domain").ok_or("Missing 'domain'")?)?;
            let records = fetch_all_dns_records(client, &domain, domain_id)?;
            Ok(json!({
                "domain": domain,
                "recordCount": records.len(),
                "records": records,
            }))
        }
        "set" => {
            let domain = normalize_domain(arg_str(args, "domain").ok_or("Missing 'domain'")?)?;
            let target = domain_id.unwrap_or(&domain);
            client.policy().check_dns_write("dns.set", &domain, false)?;
            let incoming: Vec<Value> =
                if let Some(arr) = args.get("records").and_then(|v| v.as_array()) {
                    arr.clone()
                } else if let Some(rec) = args.get("record") {
                    vec![rec.clone()]
                } else {
                    return Err("Provide 'record' or 'records' for dns.set".into());
                };

            let existing = fetch_all_dns_records(client, &domain, domain_id)?;
            let next = merge_dns_records(&existing, &incoming)?;
            let protected = find_protected_record_impacts(&existing, &next);
            let diff = diff_dns_records(&existing, &next);

            if !protected.is_empty() && !force && !dry_run {
                return Err(format!(
                    "Refusing to modify/replace protected DNS record(s) without force=true: {}",
                    serde_json::to_string(&protected).unwrap_or_default()
                ));
            }
            if dry_run {
                return Ok(json!({
                    "dryRun": true,
                    "domain": domain,
                    "protectedImpacts": protected,
                    "diff": diff,
                }));
            }

            let backup_path = client
                .policy()
                .backup_dns_zone(&domain, "dns.set", &existing)?;

            if domain_id.is_some_and(|id| !id.eq_ignore_ascii_case(&domain))
                && client.policy().has_domain_scope_restrictions()
            {
                return Err(
                    "Cannot pass 'domainId' different from 'domain' when CRAZYDOMAINS_ALLOWED_DOMAINS or CRAZYDOMAINS_PROTECTED_DOMAINS is configured."
                        .into(),
                );
            }
            for rec in &next {
                let already = existing.iter().any(|e| {
                    e.name.eq_ignore_ascii_case(&rec.name)
                        && e.record_type.eq_ignore_ascii_case(&rec.record_type)
                        && e.value == rec.value
                        && e.ttl == rec.ttl
                        && e.priority == rec.priority
                });
                if !already {
                    create_dns_record(client, target, rec)?;
                }
            }
            for old in &existing {
                let kept = next.iter().any(|n| {
                    n.name.eq_ignore_ascii_case(&old.name)
                        && n.record_type.eq_ignore_ascii_case(&old.record_type)
                        && n.value == old.value
                        && n.ttl == old.ttl
                        && n.priority == old.priority
                });
                if !kept {
                    delete_dns_record_by_id(client, target, old)?;
                }
            }

            Ok(json!({
                "domain": domain,
                "isSuccess": true,
                "recordCount": next.len(),
                "backupPath": backup_path,
                "diff": diff,
            }))
        }
        "delete" => {
            let domain = normalize_domain(arg_str(args, "domain").ok_or("Missing 'domain'")?)?;
            let target = domain_id.unwrap_or(&domain);
            client
                .policy()
                .check_dns_write("dns.delete", &domain, false)?;
            if domain_id.is_some_and(|id| !id.eq_ignore_ascii_case(&domain))
                && client.policy().has_domain_scope_restrictions()
            {
                return Err(
                    "Cannot pass 'domainId' different from 'domain' when CRAZYDOMAINS_ALLOWED_DOMAINS or CRAZYDOMAINS_PROTECTED_DOMAINS is configured."
                        .into(),
                );
            }
            if arg_str(args, "recordId").is_none()
                && arg_str(args, "record_id").is_none()
                && arg_str(args, "name").is_none()
                && arg_str(args, "host").is_none()
                && arg_str(args, "subdomain").is_none()
                && arg_str(args, "type").is_none()
                && arg_str(args, "value").is_none()
                && arg_str(args, "content").is_none()
                && arg_str(args, "address").is_none()
            {
                return Err(
                    "Provide at least one filter ('recordId', 'name', 'type', or 'value') for dns.delete"
                        .into(),
                );
            }

            let existing = fetch_all_dns_records(client, &domain, domain_id)?;
            let (kept, removed) = filter_deleted_dns_records(&existing, args);
            let protected = find_protected_record_impacts(&existing, &kept);
            let diff = diff_dns_records(&existing, &kept);

            if !protected.is_empty() && !force && !dry_run {
                return Err(format!(
                    "Blocked: would delete protected DNS record(s). Pass force=true to confirm: {}",
                    serde_json::to_string(&protected).unwrap_or_default()
                ));
            }
            if dry_run {
                return Ok(json!({
                    "dryRun": true,
                    "domain": domain,
                    "removedCount": removed.len(),
                    "protectedImpacts": protected,
                    "diff": diff,
                }));
            }

            let backup_path = client
                .policy()
                .backup_dns_zone(&domain, "dns.delete", &existing)?;
            for rec in &removed {
                delete_dns_record_by_id(client, target, rec)?;
            }

            Ok(json!({
                "domain": domain,
                "isSuccess": true,
                "removedCount": removed.len(),
                "remainingCount": kept.len(),
                "backupPath": backup_path,
                "diff": diff,
            }))
        }
        "replace" => {
            let domain = normalize_domain(arg_str(args, "domain").ok_or("Missing 'domain'")?)?;
            let target = domain_id.unwrap_or(&domain);
            client
                .policy()
                .check_dns_write("dns.replace", &domain, true)?;
            let incoming = args
                .get("records")
                .and_then(|v| v.as_array())
                .ok_or("Missing 'records' array for dns.replace")?;

            let existing = fetch_all_dns_records(client, &domain, domain_id)?;
            let next = merge_dns_records(&[], incoming)?;
            let protected = find_protected_record_impacts(&existing, &next);
            let diff = diff_dns_records(&existing, &next);

            if !protected.is_empty() && !force && !dry_run {
                return Err(format!(
                    "Blocked: replacement removes protected DNS record(s). Pass force=true to confirm: {}",
                    serde_json::to_string(&protected).unwrap_or_default()
                ));
            }
            if dry_run {
                return Ok(json!({
                    "dryRun": true,
                    "domain": domain,
                    "protectedImpacts": protected,
                    "diff": diff,
                }));
            }

            if domain_id.is_some_and(|id| !id.eq_ignore_ascii_case(&domain))
                && client.policy().has_domain_scope_restrictions()
            {
                return Err(
                    "Cannot pass 'domainId' different from 'domain' when CRAZYDOMAINS_ALLOWED_DOMAINS or CRAZYDOMAINS_PROTECTED_DOMAINS is configured."
                        .into(),
                );
            }
            let backup_path = client
                .policy()
                .backup_dns_zone(&domain, "dns.replace", &existing)?;
            for rec in &next {
                let already = existing.iter().any(|e| {
                    e.name.eq_ignore_ascii_case(&rec.name)
                        && e.record_type.eq_ignore_ascii_case(&rec.record_type)
                        && e.value == rec.value
                        && e.ttl == rec.ttl
                        && e.priority == rec.priority
                });
                if !already {
                    create_dns_record(client, target, rec)?;
                }
            }
            for old in &existing {
                let kept = next.iter().any(|n| {
                    n.name.eq_ignore_ascii_case(&old.name)
                        && n.record_type.eq_ignore_ascii_case(&old.record_type)
                        && n.value == old.value
                        && n.ttl == old.ttl
                        && n.priority == old.priority
                });
                if !kept {
                    delete_dns_record_by_id(client, target, old)?;
                }
            }

            Ok(json!({
                "domain": domain,
                "isSuccess": true,
                "recordCount": next.len(),
                "backupPath": backup_path,
                "diff": diff,
            }))
        }
        "security_audit" => {
            let domain = normalize_domain(arg_str(args, "domain").ok_or("Missing 'domain'")?)?;
            let records = fetch_all_dns_records(client, &domain, domain_id)?;
            Ok(audit_dns_security(&domain, &records))
        }
        "apply_security_preset" => {
            let domain = normalize_domain(arg_str(args, "domain").ok_or("Missing 'domain'")?)?;
            let preset = arg_str(args, "preset").ok_or("Missing 'preset'")?;
            client
                .policy()
                .check_dns_write("dns.apply_security_preset", &domain, false)?;
            let preset_recs = build_security_preset_records(&domain, preset, args)?;
            let mut next_args = args.clone();
            next_args["action"] = json!("set");
            next_args["records"] = Value::Array(preset_recs);
            handle_dns(client, &next_args)
        }
        "list_backups" => {
            let filter = arg_str(args, "domain");
            let backups = client.policy().list_dns_backups(filter)?;
            Ok(json!({ "backups": backups }))
        }
        "restore_backup" => {
            let backup_id = arg_str(args, "backupId").ok_or("Missing 'backupId'")?;
            let backup = client.policy().load_dns_backup(backup_id)?;
            if domain_id.is_some_and(|id| !id.eq_ignore_ascii_case(&backup.domain))
                && client.policy().has_domain_scope_restrictions()
            {
                return Err(
                    "Cannot pass 'domainId' different from backup 'domain' when CRAZYDOMAINS_ALLOWED_DOMAINS or CRAZYDOMAINS_PROTECTED_DOMAINS is configured."
                        .into(),
                );
            }
            let target = domain_id.unwrap_or(&backup.domain);
            client
                .policy()
                .check_dns_write("dns.restore_backup", &backup.domain, true)?;
            let existing = fetch_all_dns_records(client, &backup.domain, domain_id)?;
            let protected = find_protected_record_impacts(&existing, &backup.records);
            let diff = diff_dns_records(&existing, &backup.records);
            if !protected.is_empty() && !force && !dry_run {
                return Err(format!(
                    "Blocked: restoring backup removes/modifies protected DNS record(s). Pass force=true to confirm: {}",
                    serde_json::to_string(&protected).unwrap_or_default()
                ));
            }
            if dry_run {
                return Ok(json!({
                    "dryRun": true,
                    "domain": backup.domain,
                    "backupId": backup.id,
                    "protectedImpacts": protected,
                    "diff": diff,
                }));
            }
            let pre_restore_backup = client.policy().backup_dns_zone(
                &backup.domain,
                "dns.restore_backup(pre-restore)",
                &existing,
            )?;
            for rec in &backup.records {
                let already = existing.iter().any(|e| {
                    e.name.eq_ignore_ascii_case(&rec.name)
                        && e.record_type.eq_ignore_ascii_case(&rec.record_type)
                        && e.value == rec.value
                        && e.ttl == rec.ttl
                        && e.priority == rec.priority
                });
                if !already {
                    create_dns_record(client, target, rec)?;
                }
            }
            for old in &existing {
                let kept = backup.records.iter().any(|n| {
                    n.name.eq_ignore_ascii_case(&old.name)
                        && n.record_type.eq_ignore_ascii_case(&old.record_type)
                        && n.value == old.value
                        && n.ttl == old.ttl
                        && n.priority == old.priority
                });
                if !kept {
                    delete_dns_record_by_id(client, target, old)?;
                }
            }
            Ok(json!({
                "domain": backup.domain,
                "restoredBackupId": backup.id,
                "recordCount": backup.records.len(),
                "preRestoreBackupPath": pre_restore_backup,
                "diff": diff,
            }))
        }
        other => Err(format!("Unknown dns action: '{other}'")),
    }
}
