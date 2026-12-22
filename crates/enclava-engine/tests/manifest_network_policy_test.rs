use enclava_engine::manifest::network_policy::{
    cap_api_namespace_for_attestation, generate_network_policy,
};
use enclava_engine::testutil::sample_app;
use enclava_engine::types::EgressRule;

#[test]
fn network_policy_api_version() {
    let app = sample_app();
    let val = generate_network_policy(&app);
    assert_eq!(val["apiVersion"], "cilium.io/v2");
    assert_eq!(val["kind"], "CiliumNetworkPolicy");
}

#[test]
fn network_policy_namespace() {
    let app = sample_app();
    let val = generate_network_policy(&app);
    assert_eq!(val["metadata"]["namespace"], "cap-test-org-test-app");
}

#[test]
fn network_policy_ingress_allows_same_namespace() {
    let app = sample_app();
    let val = generate_network_policy(&app);
    let ingress = &val["spec"]["ingress"];
    let from = &ingress[0]["fromEndpoints"];
    assert_eq!(
        from[0]["matchLabels"]["io.kubernetes.pod.namespace"],
        "cap-test-org-test-app"
    );
}

#[test]
fn network_policy_ingress_allows_envoy_gateway() {
    let app = sample_app();
    let val = generate_network_policy(&app);
    let from = &val["spec"]["ingress"][1]["fromEndpoints"];
    assert_eq!(
        from[0]["matchLabels"]["io.kubernetes.pod.namespace"],
        "tenant-envoy"
    );
    assert_eq!(from[0]["matchLabels"]["app.kubernetes.io/name"], "envoy");
}

#[test]
fn network_policy_ingress_allows_cap_api_to_confidential_tls_ports() {
    let mut app = sample_app();
    app.attestation.tls_certificate_broker_url = Some(
        "http://cap-api.cap-test01.svc.cluster.local/api/v1/workload/tls/dns01-certificate"
            .to_string(),
    );

    let val = generate_network_policy(&app);
    let ingress = &val["spec"]["ingress"][2];
    let from = &ingress["fromEndpoints"];
    assert_eq!(
        from[0]["matchLabels"]["io.kubernetes.pod.namespace"],
        "cap-test01"
    );
    assert_eq!(from[0]["matchLabels"]["app.kubernetes.io/name"], "cap-api");
    let ports = ingress["toPorts"][0]["ports"].as_array().unwrap();
    let ports = ports
        .iter()
        .map(|port| {
            (
                port["port"].as_str().unwrap(),
                port["protocol"].as_str().unwrap(),
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(ports, vec![("10443", "TCP"), ("8443", "TCP")]);
}

#[test]
fn cap_api_namespace_requires_an_explicit_internal_service_url() {
    let mut app = sample_app();
    assert_eq!(
        cap_api_namespace_for_attestation(&app.attestation, &app.api_url),
        None
    );

    app.attestation.workload_artifacts_url =
        Some("http://cap-api.cap-test01.svc.cluster.local/api/v1/workload/artifacts".to_string());
    assert_eq!(
        cap_api_namespace_for_attestation(&app.attestation, &app.api_url),
        Some("cap-test01")
    );
}

#[test]
fn operator_named_cap_service_gets_relay_and_tee_rules() {
    let mut app = sample_app();
    app.attestation.tls_certificate_broker_url = Some(
        "http://cap-api-standalone-iv.enclava-dev.svc.cluster.local/api/v1/workload/tls/dns01-certificate"
            .to_string(),
    );

    let policy = generate_network_policy(&app);
    assert_eq!(
        cap_api_namespace_for_attestation(&app.attestation, &app.api_url),
        Some("enclava-dev")
    );
    assert!(
        policy["spec"]["egress"]
            .as_array()
            .unwrap()
            .iter()
            .any(|rule| {
                rule["toServices"][0]["k8sService"]["serviceName"].as_str() == Some("amd-kds-relay")
            })
    );
    assert!(
        policy["spec"]["ingress"]
            .as_array()
            .unwrap()
            .iter()
            .any(|rule| {
                rule["fromEndpoints"][0]["matchLabels"]["app.kubernetes.io/name"].as_str()
                    == Some("cap-api-standalone-iv")
            })
    );
}

#[test]
fn network_policy_ingress_allows_platform_edge_host_path_on_public_ports() {
    let app = sample_app();
    let val = generate_network_policy(&app);
    let ingress = &val["spec"]["ingress"][2];
    let entities = ingress["fromEntities"].as_array().unwrap();
    let entities = entities
        .iter()
        .filter_map(serde_json::Value::as_str)
        .collect::<Vec<_>>();
    assert_eq!(entities, vec!["host", "remote-node"]);
    let ports = ingress["toPorts"][0]["ports"].as_array().unwrap();
    let ports = ports
        .iter()
        .map(|port| {
            (
                port["port"].as_str().unwrap(),
                port["protocol"].as_str().unwrap(),
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(ports, vec![("10443", "TCP"), ("8443", "TCP")]);
}

#[test]
fn network_policy_egress_has_dns() {
    let app = sample_app();
    let val = generate_network_policy(&app);
    let egress = &val["spec"]["egress"];
    let dns_endpoints = &egress[0]["toEndpoints"][0]["matchLabels"];
    assert_eq!(dns_endpoints["io.kubernetes.pod.namespace"], "kube-system");
    assert_eq!(dns_endpoints["k8s-app"], "kube-dns");
    let dns_ports = &egress[0]["toPorts"][0]["ports"];
    assert_eq!(dns_ports[0]["port"], "53");
    assert_eq!(dns_ports[0]["protocol"], "UDP");
    assert_eq!(dns_ports[1]["port"], "53");
    assert_eq!(dns_ports[1]["protocol"], "TCP");
}

#[test]
fn network_policy_egress_has_same_namespace() {
    let app = sample_app();
    let val = generate_network_policy(&app);
    let egress = &val["spec"]["egress"];
    assert_eq!(
        egress[1]["toEndpoints"][0]["matchLabels"]["io.kubernetes.pod.namespace"],
        "cap-test-org-test-app"
    );
}

#[test]
fn network_policy_egress_has_kbs() {
    let app = sample_app();
    let val = generate_network_policy(&app);
    let egress = &val["spec"]["egress"];
    assert_eq!(
        egress[2]["toEndpoints"][0]["matchLabels"]["io.kubernetes.pod.namespace"],
        "trustee-operator-system"
    );
    assert_eq!(egress[2]["toPorts"][0]["ports"][0]["port"], "8080");
}

#[test]
fn network_policy_egress_has_kbs_service() {
    let app = sample_app();
    let val = generate_network_policy(&app);
    let egress = &val["spec"]["egress"];
    assert_eq!(
        egress[3]["toServices"][0]["k8sService"]["namespace"],
        "trustee-operator-system"
    );
    assert_eq!(
        egress[3]["toServices"][0]["k8sService"]["serviceName"],
        "kbs-service"
    );
}

#[test]
fn default_app_has_no_world_egress() {
    let app = sample_app();
    let val = generate_network_policy(&app);
    let egress = val["spec"]["egress"].as_array().unwrap();
    for rule in egress {
        assert!(
            rule.get("toEntities").is_none(),
            "no rule may use toEntities (world): {rule}"
        );
    }
}

#[test]
fn world_is_never_in_default_egress() {
    let app = sample_app();
    let val = generate_network_policy(&app);
    let serialized = serde_json::to_string(&val).unwrap();
    assert!(
        !serialized.contains("\"world\""),
        "platform default egress must never include world: {serialized}"
    );
    assert!(
        !serialized.contains("toEntities"),
        "platform default egress must never use toEntities: {serialized}"
    );
}

#[test]
fn public_internet_egress_uses_cidr_exclusions_not_world_entity() {
    use enclava_engine::types::EgressMode;

    let mut app = sample_app();
    app.egress_mode = EgressMode::PublicInternet;
    app.public_internet_egress_excluded_cidrs = vec!["95.217.56.192/26".to_string()];

    let val = generate_network_policy(&app);
    let egress = val["spec"]["egress"].as_array().unwrap();
    let public_rule = egress
        .iter()
        .find(|rule| rule["toCIDRSet"][0]["cidr"].as_str() == Some("0.0.0.0/0"))
        .expect("public internet CIDR rule");
    let except = public_rule["toCIDRSet"][0]["except"]
        .as_array()
        .expect("public egress exclusions");
    let except = except
        .iter()
        .filter_map(serde_json::Value::as_str)
        .collect::<Vec<_>>();

    assert!(except.contains(&"10.0.0.0/8"));
    assert!(except.contains(&"169.254.0.0/16"));
    assert!(except.contains(&"172.16.0.0/12"));
    assert!(except.contains(&"192.168.0.0/16"));
    assert!(except.contains(&"95.217.56.192/26"));
    assert!(
        !serde_json::to_string(&val).unwrap().contains("toEntities"),
        "public internet mode must not use broad Cilium entities"
    );
}

#[test]
fn restricted_egress_mode_does_not_emit_public_cidr() {
    let app = sample_app();
    let val = generate_network_policy(&app);
    let egress = val["spec"]["egress"].as_array().unwrap();
    assert!(
        egress
            .iter()
            .all(|rule| rule["toCIDRSet"][0]["cidr"].as_str() != Some("0.0.0.0/0"))
    );
}

#[test]
fn default_egress_includes_platform_endpoints() {
    let mut app = sample_app();
    app.attestation.tls_certificate_broker_url = Some(
        "http://cap-api.cap-test01.svc.cluster.local/api/v1/workload/tls/dns01-certificate"
            .to_string(),
    );
    let val = generate_network_policy(&app);
    let egress = val["spec"]["egress"].as_array().unwrap();
    let fqdns: Vec<&str> = egress
        .iter()
        .filter_map(|r| r["toFQDNs"][0]["matchName"].as_str())
        .collect();
    assert!(
        fqdns.contains(&"acme-v02.api.letsencrypt.org"),
        "missing ACME prod endpoint in {fqdns:?}"
    );
    assert!(
        fqdns.contains(&"acme-staging-v02.api.letsencrypt.org"),
        "missing ACME staging endpoint in {fqdns:?}"
    );
    let relay = egress
        .iter()
        .find(|rule| {
            rule["toServices"][0]["k8sService"]["serviceName"].as_str() == Some("amd-kds-relay")
        })
        .expect("missing AMD KDS relay");
    assert_eq!(relay["toPorts"][0]["ports"][0]["port"], "8080");
    for rule in egress {
        if rule["toFQDNs"][0]["matchName"]
            .as_str()
            .map(|s| s.contains("letsencrypt.org"))
            .unwrap_or(false)
        {
            assert_eq!(rule["toPorts"][0]["ports"][0]["port"], "443");
            assert_eq!(rule["toPorts"][0]["ports"][0]["protocol"], "TCP");
        }
    }
}

#[test]
fn dns01_broker_url_is_allowed_for_static_certificate_provisioning() {
    let mut app = sample_app();
    app.attestation.tls_certificate_broker_url = Some(
        "https://cap-test01-enclava.enclava.dev/api/v1/workload/tls/dns01-certificate".to_string(),
    );

    let val = generate_network_policy(&app);
    let egress = val["spec"]["egress"].as_array().unwrap();
    let broker_rule = egress
        .iter()
        .find(|rule| {
            rule["toFQDNs"][0]["matchName"].as_str() == Some("cap-test01-enclava.enclava.dev")
        })
        .expect("broker FQDN egress rule");

    assert_eq!(broker_rule["toPorts"][0]["ports"][0]["port"], "443");
    assert_eq!(broker_rule["toPorts"][0]["ports"][0]["protocol"], "TCP");
}

#[test]
fn dns01_broker_kubernetes_service_url_is_allowed_for_static_certificate_provisioning() {
    let mut app = sample_app();
    app.attestation.tls_certificate_broker_url = Some(
        "http://cap-api.cap-test01.svc.cluster.local/api/v1/workload/tls/dns01-certificate"
            .to_string(),
    );

    let val = generate_network_policy(&app);
    let egress = val["spec"]["egress"].as_array().unwrap();
    let broker_rule = egress
        .iter()
        .find(|rule| {
            rule["toServices"][0]["k8sService"]["namespace"].as_str() == Some("cap-test01")
                && rule["toServices"][0]["k8sService"]["serviceName"].as_str() == Some("cap-api")
        })
        .expect("broker Kubernetes service egress rule");

    assert_eq!(broker_rule["toPorts"][0]["ports"][0]["port"], "80");
    assert_eq!(broker_rule["toPorts"][0]["ports"][0]["protocol"], "TCP");

    let cap_api_endpoint_rule = egress
        .iter()
        .find(|rule| {
            rule["toEndpoints"][0]["matchLabels"]["io.kubernetes.pod.namespace"].as_str()
                == Some("cap-test01")
                && rule["toEndpoints"][0]["matchLabels"]["app.kubernetes.io/name"].as_str()
                    == Some("cap-api")
        })
        .expect("broker CAP API endpoint egress rule");
    assert_eq!(
        cap_api_endpoint_rule["toPorts"][0]["ports"][0]["port"],
        "3000"
    );
    assert_eq!(
        cap_api_endpoint_rule["toPorts"][0]["ports"][0]["protocol"],
        "TCP"
    );
}

#[test]
fn per_app_egress_extends_platform_default() {
    use enclava_engine::types::EgressRule;
    let mut app = sample_app();
    app.egress_allowlist = vec![EgressRule {
        host: "api.stripe.com".to_string(),
        ports: vec![443],
    }];
    let val = generate_network_policy(&app);
    let egress = val["spec"]["egress"].as_array().unwrap();
    let fqdns: Vec<&str> = egress
        .iter()
        .filter_map(|r| r["toFQDNs"][0]["matchName"].as_str())
        .collect();
    assert!(fqdns.contains(&"acme-v02.api.letsencrypt.org"));
    assert!(fqdns.contains(&"acme-staging-v02.api.letsencrypt.org"));
    assert!(fqdns.contains(&"api.stripe.com"));
}

#[test]
fn generated_policy_denies_non_public_dns_results_by_default() {
    // The hostname denylist is DNS-rebindable (a tenant-controlled FQDN can
    // resolve into private, metadata, or link-local space and ride a toFQDNs
    // allow rule).
    // A Cilium egressDeny outranks every allow rule; it must always be
    // present and must not depend on the egress allowlist contents.
    // NOTE: the field is `toCIDR` (singular) — CiliumNetworkPolicy declares
    // no `toCIDRs`; the wrong name is rejected by SSA against the CRD.
    let app = sample_app();
    let policy = enclava_engine::manifest::network_policy::generate_network_policy(&app);
    let deny = &policy["spec"]["egressDeny"]
        .as_array()
        .expect("egressDeny must be an array");
    let cidrs = deny[0]["toCIDR"].as_array().expect("toCIDR array");
    for cidr in [
        "10.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "64:ff9b::/96",
        "64:ff9b:1::/48",
        "2002::/16",
        "fc00::/7",
        "fe80::/10",
    ] {
        assert!(cidrs.iter().any(|value| value == cidr), "missing {cidr}");
    }
}

#[test]
fn internal_service_egress_url_renders_a_kubernetes_service_rule() {
    let mut app = sample_app();
    app.attestation.internal_service_egress_url =
        Some("http://postgres-client.enclava-dev.svc.cluster.local:5432".to_string());

    let policy = generate_network_policy(&app);
    let egress = policy["spec"]["egress"].as_array().unwrap();
    let rule = egress
        .iter()
        .find(|rule| {
            rule["toServices"][0]["k8sService"]["serviceName"].as_str() == Some("postgres-client")
        })
        .expect("internal service egress rule");
    assert_eq!(
        rule["toServices"][0]["k8sService"]["namespace"],
        "enclava-dev"
    );
    assert_eq!(rule["toPorts"][0]["ports"][0]["port"], "5432");
    assert_eq!(rule["toPorts"][0]["ports"][0]["protocol"], "TCP");
    // toServices is the only half: a Service name does not imply the backing
    // pods carry app.kubernetes.io/name=<service>.
    assert!(
        !egress.iter().any(|rule| {
            rule["toEndpoints"][0]["matchLabels"]["app.kubernetes.io/name"].as_str()
                == Some("postgres-client")
        }),
        "no toEndpoints rule may assume the pod label matches the service name"
    );
}

#[test]
fn internal_service_egress_url_outside_the_cluster_renders_no_rule() {
    for url in [
        "https://database.example.com:5432",
        "http://10.43.30.63:5432",
        "postgres://postgres-client.enclava-dev.svc.cluster.local:5432",
        "not a url",
        "http://postgres-client.enclava-dev.svc.cluster.local.evil.example:5432",
    ] {
        let mut app = sample_app();
        app.attestation.internal_service_egress_url = Some(url.to_string());

        let policy = generate_network_policy(&app);
        let serialized = serde_json::to_string(&policy["spec"]["egress"]).unwrap();
        assert!(
            !serialized.contains("postgres-client") && !serialized.contains("database.example.com"),
            "non-cluster-Service URL {url} must render no rule: {serialized}"
        );
        assert!(
            !serialized.contains("toCIDRSet"),
            "no rule may widen to a CIDR for {url}"
        );
    }
}

#[test]
fn app_without_internal_service_egress_url_is_byte_identical() {
    let app = sample_app();
    let policy = generate_network_policy(&app);
    let rendered = serde_json::to_string(&policy).unwrap();
    assert!(
        !rendered.contains("postgres"),
        "no rule may appear without the field: {rendered}"
    );
    // The rule count is the pre-change count for `sample_app()`: DNS,
    // same-namespace, KBS endpoints, KBS service, 4 platform FQDNs, and the
    // 2 AMD KDS relay rules. Nothing else.
    assert_eq!(policy["spec"]["egress"].as_array().unwrap().len(), 10);
    assert_eq!(
        policy["spec"]["egress"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|rule| rule.get("toServices").is_some())
            .count(),
        2,
        "only the KBS service and the AMD KDS relay may render toServices"
    );
}

#[test]
fn tenant_egress_allowlist_cannot_render_a_kubernetes_service_rule() {
    let mut app = sample_app();
    // Even a tenant host that happens to name a cluster Service stays a
    // toFQDNs rule: only the platform-supplied URL renders toServices.
    app.egress_allowlist = vec![EgressRule {
        host: "postgres-client.enclava-dev.svc.cluster.local".to_string(),
        ports: vec![5432],
    }];

    let policy = generate_network_policy(&app);
    let egress = policy["spec"]["egress"].as_array().unwrap();
    let tenant_rule = egress
        .iter()
        .find(|rule| {
            rule["toFQDNs"][0]["matchName"].as_str()
                == Some("postgres-client.enclava-dev.svc.cluster.local")
        })
        .expect("tenant allowlist rule");
    assert!(tenant_rule.get("toServices").is_none());
    assert!(
        !egress.iter().any(|rule| {
            rule["toServices"][0]["k8sService"]["serviceName"].as_str() == Some("postgres-client")
        }),
        "tenant input must never produce a toServices rule"
    );
}

#[test]
fn internal_service_egress_does_not_weaken_the_deny_posture() {
    let mut app = sample_app();
    app.attestation.internal_service_egress_url =
        Some("http://postgres-client.enclava-dev.svc.cluster.local:5432".to_string());

    let policy = generate_network_policy(&app);
    let cidrs = policy["spec"]["egressDeny"][0]["toCIDR"]
        .as_array()
        .expect("toCIDR array");
    for cidr in ["10.0.0.0/8", "100.64.0.0/10", "169.254.0.0/16", "fe80::/10"] {
        assert!(cidrs.iter().any(|value| value == cidr), "missing {cidr}");
    }

    // The internal-egress opt-in path keeps its own deny set untouched.
    let mut opted_in = app.clone();
    opted_in.allow_internal_egress = true;
    let cidrs = generate_network_policy(&opted_in)["spec"]["egressDeny"][0]["toCIDR"]
        .as_array()
        .expect("toCIDR array")
        .clone();
    for cidr in ["100.100.100.200/32", "169.254.0.0/16", "fd00:ec2::254/128"] {
        assert!(cidrs.iter().any(|value| value == cidr), "missing {cidr}");
    }
    for cidr in ["10.0.0.0/8", "172.16.0.0/12"] {
        assert!(cidrs.iter().all(|value| value != cidr), "unexpected {cidr}");
    }
}

#[test]
fn internal_egress_opt_in_still_denies_metadata_and_link_local_results() {
    let mut app = sample_app();
    app.allow_internal_egress = true;
    app.egress_allowlist = vec![EgressRule {
        host: "database.internal".to_string(),
        ports: vec![5432],
    }];

    let policy = generate_network_policy(&app);
    let cidrs = policy["spec"]["egressDeny"][0]["toCIDR"]
        .as_array()
        .expect("toCIDR array");
    for cidr in [
        "100.100.100.200/32",
        "169.254.0.0/16",
        "64:ff9b::/96",
        "64:ff9b:1::/48",
        "2002::/16",
        "fd00:ec2::254/128",
        "fe80::/10",
    ] {
        assert!(cidrs.iter().any(|value| value == cidr), "missing {cidr}");
    }
    for cidr in ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"] {
        assert!(cidrs.iter().all(|value| value != cidr), "unexpected {cidr}");
    }
}
