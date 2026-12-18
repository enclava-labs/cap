use clap::Subcommand;

use enclava_cli::api_client::{ApiClient, ApiError};
use enclava_cli::api_types::CreateChallengeRequest;
use enclava_cli::app_config::AppConfig;
use enclava_cli::config::{self, CliPaths};

#[derive(Subcommand)]
pub enum DomainsCommand {
    /// Request a TXT verification challenge for a custom domain.
    /// An app holds at most one custom domain: a second domain is
    /// refused unless --replace is passed.
    Add {
        /// Domain name (e.g., app.example.com)
        domain: String,
        /// App name (defaults to enclava.toml app.name)
        #[arg(long)]
        app: Option<String>,
        /// Replace the app's current custom domain: the current one keeps
        /// serving until the replacement's certificate arrives on the next
        /// deploy, then its route is removed
        #[arg(long)]
        replace: bool,
    },
    /// Verify a previously-added domain after publishing the TXT record.
    /// Verifying a domain that differs from the app's current one needs
    /// --replace (the explicit swap); verifying the current domain is the
    /// repair flow and needs no flag. An app that was never deployed
    /// settles its pending replacement (if any) with the first deploy.
    Verify {
        /// Domain name to verify
        domain: String,
        /// App name (defaults to enclava.toml app.name)
        #[arg(long)]
        app: Option<String>,
        /// Replace the app's current custom domain: the current one keeps
        /// serving until the replacement's certificate arrives on the next
        /// deploy, then its route is removed
        #[arg(long)]
        replace: bool,
    },
    /// List domains for an app
    List {
        /// App name (defaults to enclava.toml app.name)
        #[arg(long)]
        app: Option<String>,
        /// Print machine-readable JSON on stdout instead of the human report
        #[arg(long)]
        json: bool,
    },
    /// Remove a custom domain: the route goes at once; the certificate
    /// drops the name on the next deploy
    Remove {
        /// Domain name to remove
        domain: String,
        /// App name (defaults to enclava.toml app.name)
        #[arg(long)]
        app: Option<String>,
    },
}

fn resolve_app_name(explicit: &Option<String>) -> Result<String, Box<dyn std::error::Error>> {
    if let Some(name) = explicit {
        return Ok(name.clone());
    }
    let config = AppConfig::find_and_load()?;
    Ok(config.app.name)
}

fn build_api_client() -> Result<ApiClient, Box<dyn std::error::Error>> {
    let paths = CliPaths::resolve()?;
    let cli_config = config::load_config(&paths)?;
    let creds = config::load_credentials(&paths)?;
    Ok(ApiClient::from_config(&cli_config, &creds))
}

pub async fn run(cmd: DomainsCommand) -> Result<(), Box<dyn std::error::Error>> {
    match cmd {
        DomainsCommand::Add {
            domain,
            app,
            replace,
        } => {
            let app_name = resolve_app_name(&app)?;
            let api = build_api_client()?;

            let req = CreateChallengeRequest {
                domain: domain.clone(),
                replace,
            };
            let resp = match api.create_domain_challenge(&app_name, &req).await {
                Ok(resp) => resp,
                Err(error) => {
                    if let Some(hint) = add_cap_response_invalid_hint(&error) {
                        eprintln!("Hint: {hint}");
                    }
                    return Err(error.into());
                }
            };

            println!("Domain challenge created for: {domain}");
            println!();
            print!(
                "{}",
                render_domain_challenge_records(
                    &resp.txt_record_name,
                    &resp.txt_record_value,
                    resp.acme_cname_name.as_deref(),
                    resp.acme_cname_target.as_deref(),
                )
            );
            println!();
            let needs_cname = resp.acme_cname_name.is_some() && resp.acme_cname_target.is_some();
            // The challenge records prove ownership and delegate the
            // certificate; neither one sends traffic to the app. Best
            // effort: the challenge itself is already created.
            if let Ok(summary) = api.get_domain(&app_name).await {
                println!();
                println!("To send traffic to the app, point the domain itself at it:");
                println!("  Name:      {domain}");
                println!("  Points at: {}", summary.platform_domain);
                println!("  (a CNAME record; on an apex domain use your provider's ALIAS/ANAME)");
            }
            println!();
            println!("Expires at: {}", resp.expires_at);
            println!();
            println!("{}", challenge_followup_instruction(needs_cname));
            // A replacement's verify needs the same consent flag (review:
            // the printed instruction must not lead into the slot refusal).
            if replace {
                println!("  enclava domains verify {domain} --app {app_name} --replace");
            } else {
                println!("  enclava domains verify {domain} --app {app_name}");
            }
        }

        DomainsCommand::Verify {
            domain,
            app,
            replace,
        } => {
            let app_name = resolve_app_name(&app)?;
            let api = build_api_client()?;

            let resp = match api.verify_domain(&app_name, &domain, replace).await {
                Ok(resp) => resp,
                Err(error) => {
                    if let Some(hint) = verify_refusal_hint(&error, &domain) {
                        eprintln!("Hint: {hint}");
                    } else if let Some(hint) = verify_cap_response_invalid_hint(&error) {
                        eprintln!("Hint: {hint}");
                    }
                    return Err(error.into());
                }
            };
            println!(
                "Domain '{}' verified for {app_name} at {}.",
                resp.domain, resp.verified_at,
            );
            // Verify routes the hostname; the certificate's hostname list is
            // part of the signed deployment, so it only reaches the workload
            // with the next deploy.
            println!();
            println!("To serve HTTPS on {}:", resp.domain);
            println!("  - Not deployed yet: run `enclava deploy`.");
            println!(
                "  - Already deployed: the app restarts to pick up the route (unlock it again if it"
            );
            println!(
                "    uses password unlock), then run `enclava deploy` to issue the certificate."
            );
        }

        DomainsCommand::List { app, json } => {
            let app_name = resolve_app_name(&app)?;
            let api = build_api_client()?;

            let resp = match api.get_domain(&app_name).await {
                Ok(resp) => resp,
                Err(error) => {
                    if let Some(hint) = list_cap_response_invalid_hint(&error) {
                        eprintln!("Hint: {hint}");
                    }
                    return Err(error.into());
                }
            };

            if json {
                // Stable shape: the API domain object as-is — every field
                // always present, absent domains `null`.
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::to_value(&resp)?)?
                );
                return Ok(());
            }

            println!("Domains for {app_name}:");
            println!("  Platform: https://{}", resp.platform_domain);
            if let Some(tee) = &resp.tee_domain {
                println!("  TEE:      https://{tee}");
            }
            if let Some(custom) = &resp.custom_domain {
                println!("  Custom:   https://{custom}");
            }
        }

        DomainsCommand::Remove { domain, app } => {
            let app_name = resolve_app_name(&app)?;
            let api = build_api_client()?;

            if let Err(error) = api.delete_custom_domain(&app_name, &domain).await {
                if let Some(hint) = remove_cap_response_invalid_hint(&error) {
                    eprintln!("Hint: {hint}");
                }
                return Err(error.into());
            }
            println!("Custom domain '{domain}' removed from {app_name}.");
        }
    }
    Ok(())
}

/// F-3 (cap#414 test debt, design section 6 item 9): the exact record
/// text `domains add` prints. Pure so the tenant-facing wording —
/// including the CNAME record pair the tenant must publish when the
/// hostname is delegated out of the managed zone — stays pinned by unit
/// tests (this file's hint-fn convention).
fn render_domain_challenge_records(
    txt_record_name: &str,
    txt_record_value: &str,
    acme_cname_name: Option<&str>,
    acme_cname_target: Option<&str>,
) -> String {
    let mut text = format!(
        "Publish this TXT record at your DNS provider:\n  Name:  {txt_record_name}\n  Value: {txt_record_value}"
    );
    if let (Some(cname_name), Some(cname_target)) = (acme_cname_name, acme_cname_target) {
        text.push_str(&format!(
            "\n\nAlso publish this CNAME record (required for the TLS certificate):\n  Name:      {cname_name}\n  Points at: {cname_target}"
        ));
    }
    text
}

/// The follow-up instruction line of `domains add`: delegated hostnames
/// need BOTH records published before verify; in-zone hostnames the TXT
/// alone.
fn challenge_followup_instruction(needs_cname: bool) -> &'static str {
    if needs_cname {
        "Once the TXT and the certificate CNAME are published, run:"
    } else {
        "Once the TXT record is published, run:"
    }
}

/// What to tell the user when verify is refused because the ownership TXT
/// record was not found or did not match (HTTP 412). The hosted API reduces
/// the refusal to a generic code, so the CLI names the record itself.
fn verify_refusal_hint(error: &ApiError, domain: &str) -> Option<String> {
    match error {
        ApiError::Api { status: 412, .. } => Some(format!(
            "the TXT record at _enclava-challenge.{domain} was not found or does not match the challenge. DNS changes can take a few minutes to become visible; check the record's name and value, then run verify again."
        )),
        _ => None,
    }
}

/// #453 review follow-up F3: the hosted relay's `cap_response_invalid` —
/// CAP's answer for a domain command failed validation, so the operation's
/// outcome is unknown from the generic error display alone. Each domain
/// command prints its own tailored hint on stderr before the error
/// propagates unchanged (the signer commands' `set_signer_explaining`
/// pattern: same exit code class as the generic API-error path).
fn is_cap_response_invalid(error: &ApiError) -> bool {
    matches!(
        error,
        ApiError::Api { code, .. } if code.as_deref() == Some("cap_response_invalid")
    )
}

/// Pure so the exact wording stays pinned by unit tests before other
/// surfaces match on it.
fn add_cap_response_invalid_hint(error: &ApiError) -> Option<&'static str> {
    is_cap_response_invalid(error).then_some(
        "the platform's CAP relay answer for this challenge request was invalid, so whether the challenge was created is unknown from this output. Re-run the command (the domain challenge is safe to retry); if it keeps failing, the platform side needs support - nothing in your DNS records or command input causes this error.",
    )
}

fn verify_cap_response_invalid_hint(error: &ApiError) -> Option<&'static str> {
    is_cap_response_invalid(error).then_some(
        "the platform's CAP relay answer for this verification was invalid, so the domain's verification state is unknown from this output. Re-run verify (the TXT record stays valid to re-check); if it keeps failing, the platform side needs support - nothing in your DNS records or command input causes this error.",
    )
}

fn list_cap_response_invalid_hint(error: &ApiError) -> Option<&'static str> {
    is_cap_response_invalid(error).then_some(
        "the platform's CAP relay answer for this domain read was invalid, so the domain summary could not be read. Re-run the command; if it keeps failing, the platform side needs support - nothing on your side causes this error.",
    )
}

fn remove_cap_response_invalid_hint(error: &ApiError) -> Option<&'static str> {
    is_cap_response_invalid(error).then_some(
        "the platform's CAP relay answer for this removal was invalid, so whether the custom domain was removed is unknown from this output. Re-run remove or run `enclava domains list` to check the current state; if it keeps failing, the platform side needs support - nothing on your side causes this error.",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refusal(status: u16) -> ApiError {
        ApiError::Api {
            status,
            code: Some("cap_operation_rejected".to_string()),
            message: "cap_operation_rejected".to_string(),
            idempotency_disposition: None,
        }
    }

    fn cap_response_invalid() -> ApiError {
        ApiError::Api {
            status: 502,
            code: Some("cap_response_invalid".to_string()),
            message: "cap_response_invalid".to_string(),
            idempotency_disposition: None,
        }
    }

    #[test]
    fn domains_add_and_verify_parse_the_replace_flag() {
        // cap F1 (C6 v): --replace is a real flag on both commands, and
        // its absence is the refusing default.
        use crate::commands::Cli;
        use clap::Parser;
        let parsed =
            Cli::try_parse_from(["enclava", "domains", "add", "d2.example.com", "--replace"])
                .expect("--replace parses on domains add");
        let crate::commands::Command::Domains(DomainsCommand::Add {
            domain, replace, ..
        }) = parsed.command
        else {
            panic!("expected domains add");
        };
        assert_eq!(domain, "d2.example.com");
        assert!(replace);

        let parsed = Cli::try_parse_from([
            "enclava",
            "domains",
            "verify",
            "d2.example.com",
            "--replace",
        ])
        .expect("--replace parses on domains verify");
        let crate::commands::Command::Domains(DomainsCommand::Verify {
            domain, replace, ..
        }) = parsed.command
        else {
            panic!("expected domains verify");
        };
        assert_eq!(domain, "d2.example.com");
        assert!(replace);

        let parsed = Cli::try_parse_from(["enclava", "domains", "add", "d1.example.com"])
            .expect("domains add parses without the flag");
        let crate::commands::Command::Domains(DomainsCommand::Add { replace, .. }) = parsed.command
        else {
            panic!("expected domains add");
        };
        assert!(!replace);
    }

    #[test]
    fn domains_help_documents_the_one_domain_per_app_contract() {
        // cap F1 (C2/C5): the CLI help states the contract and the
        // consequences — the swap semantics and remove's route/certificate
        // timing.
        use clap::CommandFactory;
        let mut domains = crate::commands::Cli::command()
            .find_subcommand_mut("domains")
            .expect("domains subcommand exists")
            .clone();
        let mut buffer = Vec::new();
        domains
            .write_help(&mut buffer)
            .expect("render domains help");
        let help = String::from_utf8(buffer).expect("help is utf-8");
        assert!(
            help.contains("An app holds at most one custom domain"),
            "add help states the contract: {help}"
        );
        let mut buffer = Vec::new();
        domains
            .find_subcommand_mut("add")
            .expect("add subcommand exists")
            .write_help(&mut buffer)
            .expect("render add help");
        let add_help = String::from_utf8(buffer).expect("help is utf-8");
        assert!(
            add_help.contains("certificate arrives on the next deploy"),
            "add's --replace help states the certificate timing: {add_help}"
        );
        let mut buffer = Vec::new();
        domains
            .find_subcommand_mut("remove")
            .expect("remove subcommand exists")
            .write_help(&mut buffer)
            .expect("render remove help");
        let remove_help = String::from_utf8(buffer).expect("help is utf-8");
        assert!(
            remove_help.contains("the route goes at once"),
            "remove help states the route consequence: {remove_help}"
        );
        assert!(
            remove_help.contains("certificate drops the name on the next deploy"),
            "remove help states the certificate consequence"
        );
    }

    #[test]
    fn verify_refusal_hint_names_the_txt_record_only_for_a_412() {
        let hint = verify_refusal_hint(&refusal(412), "app.example.com").expect("412 has a hint");
        assert!(hint.contains("_enclava-challenge.app.example.com"));
        assert!(hint.contains("can take a few minutes"));
        for other in [409, 422, 500] {
            assert_eq!(
                verify_refusal_hint(&refusal(other), "app.example.com"),
                None
            );
        }
        assert_eq!(
            verify_refusal_hint(&ApiError::NotAuthenticated, "app.example.com"),
            None
        );
    }

    #[test]
    fn add_cap_response_invalid_hint_pins_the_wording_and_only_the_code() {
        let hint =
            add_cap_response_invalid_hint(&cap_response_invalid()).expect("the code has a hint");
        assert_eq!(
            hint,
            "the platform's CAP relay answer for this challenge request was invalid, so whether the challenge was created is unknown from this output. Re-run the command (the domain challenge is safe to retry); if it keeps failing, the platform side needs support - nothing in your DNS records or command input causes this error."
        );
        assert!(add_cap_response_invalid_hint(&refusal(502)).is_none());
        assert!(add_cap_response_invalid_hint(&ApiError::NotAuthenticated).is_none());
    }

    #[test]
    fn verify_cap_response_invalid_hint_pins_the_wording_and_only_the_code() {
        let hint =
            verify_cap_response_invalid_hint(&cap_response_invalid()).expect("the code has a hint");
        assert_eq!(
            hint,
            "the platform's CAP relay answer for this verification was invalid, so the domain's verification state is unknown from this output. Re-run verify (the TXT record stays valid to re-check); if it keeps failing, the platform side needs support - nothing in your DNS records or command input causes this error."
        );
        assert!(verify_cap_response_invalid_hint(&refusal(502)).is_none());
        assert!(verify_cap_response_invalid_hint(&ApiError::NotAuthenticated).is_none());
    }

    #[test]
    fn list_cap_response_invalid_hint_pins_the_wording_and_only_the_code() {
        let hint =
            list_cap_response_invalid_hint(&cap_response_invalid()).expect("the code has a hint");
        assert_eq!(
            hint,
            "the platform's CAP relay answer for this domain read was invalid, so the domain summary could not be read. Re-run the command; if it keeps failing, the platform side needs support - nothing on your side causes this error."
        );
        assert!(list_cap_response_invalid_hint(&refusal(502)).is_none());
        assert!(list_cap_response_invalid_hint(&ApiError::NotAuthenticated).is_none());
    }

    #[test]
    fn remove_cap_response_invalid_hint_pins_the_wording_and_only_the_code() {
        let hint =
            remove_cap_response_invalid_hint(&cap_response_invalid()).expect("the code has a hint");
        assert_eq!(
            hint,
            "the platform's CAP relay answer for this removal was invalid, so whether the custom domain was removed is unknown from this output. Re-run remove or run `enclava domains list` to check the current state; if it keeps failing, the platform side needs support - nothing on your side causes this error."
        );
        assert!(remove_cap_response_invalid_hint(&refusal(502)).is_none());
        assert!(remove_cap_response_invalid_hint(&ApiError::NotAuthenticated).is_none());
    }

    #[test]
    fn domains_add_prints_the_delegation_pair_the_tenant_must_publish() {
        // F-3 (cap#414 test debt, design section 6 item 9): for a
        // delegated (out-of-zone) hostname the challenge output lists
        // BOTH records the tenant must publish — the ownership TXT and
        // the certificate CNAME pair — and the follow-up instruction
        // names both records.
        let text = render_domain_challenge_records(
            "_enclava-challenge.app.example.com",
            "enclava-domain-verification=tok",
            Some("_acme-challenge.app.example.com"),
            Some("app.example.com.acme.managed.test"),
        );
        assert_eq!(
            text,
            "Publish this TXT record at your DNS provider:\n  Name:  _enclava-challenge.app.example.com\n  Value: enclava-domain-verification=tok\n\nAlso publish this CNAME record (required for the TLS certificate):\n  Name:      _acme-challenge.app.example.com\n  Points at: app.example.com.acme.managed.test"
        );
        assert_eq!(
            challenge_followup_instruction(true),
            "Once the TXT and the certificate CNAME are published, run:"
        );
    }

    #[test]
    fn domains_add_prints_the_txt_only_when_no_delegation_is_needed() {
        // In-zone hostnames (or a TLS-ALPN deployment with no ACME
        // broker): no CNAME is demanded of the tenant — the TXT alone
        // is the proof, and the wording must not mention a CNAME.
        let text = render_domain_challenge_records(
            "_enclava-challenge.app.managed.test",
            "enclava-domain-verification=tok",
            None,
            None,
        );
        assert_eq!(
            text,
            "Publish this TXT record at your DNS provider:\n  Name:  _enclava-challenge.app.managed.test\n  Value: enclava-domain-verification=tok"
        );
        assert_eq!(
            challenge_followup_instruction(false),
            "Once the TXT record is published, run:"
        );
    }

    #[tokio::test]
    async fn domains_verify_prints_the_delegation_pair_on_acme_delegation_missing() {
        // F-3 (cap#414 test debt, design section 6 item 9): when verify
        // refuses with acme_delegation_missing, the pair the tenant must
        // publish reaches the terminal through the API error the command
        // propagates. Driven through the REAL ApiClient decode path
        // against a local stub (the error-message composition included),
        // so the tenant-visible wording cannot drift.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
            let (stream, _) = listener.accept().await.unwrap();
            let mut reader = BufReader::new(stream);
            let mut line = String::new();
            while reader.read_line(&mut line).await.unwrap() != 0 {
                if line == "\r\n" {
                    break;
                }
                line.clear();
            }
            let body = "{\"error\":\"acme_delegation_missing\",\"acme_cname_name\":\"_acme-challenge.app.example.com\",\"acme_cname_target\":\"app.example.com.acme.managed.test\"}";
            let response = format!(
                "HTTP/1.1 422 Unprocessable Entity\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            reader
                .into_inner()
                .write_all(response.as_bytes())
                .await
                .unwrap();
        });
        let client =
            enclava_cli::api_client::ApiClient::new(&base_url, Some("test-session".to_string()));
        let error = client
            .verify_domain("app", "app.example.com", false)
            .await
            .expect_err("the delegation refusal must surface as an error");
        server.await.unwrap();
        match error {
            ApiError::Api {
                status, message, ..
            } => {
                assert_eq!(status, 422);
                assert_eq!(
                    message,
                    "acme_delegation_missing (publish CNAME _acme-challenge.app.example.com -> app.example.com.acme.managed.test)"
                );
            }
            other => panic!("expected the composed API refusal, got: {other}"),
        }
    }
}
