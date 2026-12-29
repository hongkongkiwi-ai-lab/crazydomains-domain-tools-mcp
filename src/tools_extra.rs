use serde_json::{Value, json};

use crate::crazydomains::{CrazyDomainsClient, normalize_domain, percent_encode};
use crate::tools::{
    arg_bool, arg_f64, arg_str, arg_u64, execute_domain_register, execute_domain_renew,
};

pub fn handle_transfers(client: &CrazyDomainsClient, args: &Value) -> Result<Value, String> {
    let action = arg_str(args, "action").ok_or("Missing 'action' for transfers tool")?;
    let domain = normalize_domain(arg_str(args, "domain").ok_or("Missing 'domain'")?)?;
    let target = arg_str(args, "domainId").unwrap_or(&domain);
    let dry_run = arg_bool(args, "dryRun").unwrap_or(false);

    match action {
        "check" => client.request(
            "POST",
            "/domains/transfers/check",
            &[],
            Some(&json!({ "domain_name": domain })),
        ),
        "get" => client.request(
            "GET",
            &format!("/domains/{}/transfer", percent_encode(target)),
            &[],
            None,
        ),
        "create" => {
            let est = arg_f64(args, "estimatedCostUsd");
            client.policy().check_transfer(&domain, est)?;
            let auth_code = arg_str(args, "authCode").ok_or("Missing 'authCode'")?;
            let period = arg_u64(args, "period").unwrap_or(1);
            let mut payload = json!({
                "domain_name": domain,
                "auth_key": auth_code,
                "period": period,
            });
            if let Some(cid) = arg_str(args, "customerId") {
                payload["customer_id"] = json!(cid);
            }
            if dry_run {
                return Ok(json!({ "dryRun": true, "domain": domain, "payload": payload }));
            }
            client.request("POST", "/domains/transfers", &[], Some(&payload))
        }
        other => Err(format!("Unknown transfers action: '{other}'")),
    }
}

pub fn handle_customers(client: &CrazyDomainsClient, args: &Value) -> Result<Value, String> {
    let action = arg_str(args, "action").ok_or("Missing 'action' for customers tool")?;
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
            client.request("GET", "/customers", &query, None)
        }
        "get" => {
            let id = arg_str(args, "customerId")
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or("Missing 'customerId'")?;
            client.request(
                "GET",
                &format!("/customers/{}", percent_encode(id)),
                &[],
                None,
            )
        }
        "create" => {
            client.policy().check_mutation("customers.create", None)?;
            let customer = args.get("customer").ok_or("Missing 'customer' object")?;
            if dry_run {
                return Ok(
                    json!({ "dryRun": true, "action": "customers.create", "customer": customer }),
                );
            }
            client.request("POST", "/customers", &[], Some(customer))
        }
        "update" => {
            client.policy().check_mutation("customers.update", None)?;
            let id = arg_str(args, "customerId")
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or("Missing 'customerId'")?;
            let customer = args.get("customer").ok_or("Missing 'customer' object")?;
            if dry_run {
                return Ok(
                    json!({ "dryRun": true, "action": "customers.update", "customerId": id, "customer": customer }),
                );
            }
            client.request(
                "PUT",
                &format!("/customers/{}", percent_encode(id)),
                &[],
                Some(customer),
            )
        }
        other => Err(format!("Unknown customers action: '{other}'")),
    }
}

pub fn handle_account(client: &CrazyDomainsClient, args: &Value) -> Result<Value, String> {
    let action = arg_str(args, "action").ok_or("Missing 'action' for account tool")?;
    match action {
        "balance" => client.request("GET", "/finances/balance", &[], None),
        "tlds" => client.request("GET", "/tlds", &[], None),
        "pricing" => {
            let mut query = Vec::new();
            if let Some(tld) = arg_str(args, "tld") {
                query.push(("tld", tld.to_string()));
            }
            client.request("GET", "/finances/pricing", &query, None)
        }
        "security_policy" => Ok(client.policy().summary()),
        other => Err(format!("Unknown account action: '{other}'")),
    }
}

pub fn handle_billing(client: &CrazyDomainsClient, args: &Value) -> Result<Value, String> {
    let action = arg_str(args, "action").ok_or("Missing 'action' for billing tool")?;
    match action {
        "domain_register" => execute_domain_register(client, args),
        "domain_renew" => execute_domain_renew(client, args),
        "domain_transfer" => {
            let mut next = args.clone();
            next["action"] = json!("create");
            handle_transfers(client, &next)
        }
        other => Err(format!("Unknown billing action: '{other}'")),
    }
}
