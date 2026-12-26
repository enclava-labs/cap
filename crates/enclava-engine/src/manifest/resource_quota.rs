use k8s_openapi::api::core::v1::ResourceQuota;
use k8s_openapi::api::core::v1::ResourceQuotaSpec;
use k8s_openapi::apimachinery::pkg::api::resource::Quantity;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
use std::collections::BTreeMap;

use crate::types::ConfidentialApp;

/// Generate a ResourceQuota matching the live tenant shape now rendered by CAP.
///
/// Includes the full resource set: CPU, memory, storage, PVCs, pods, services,
/// load balancers (0), node ports (0), secrets, configmaps.
pub fn generate_resource_quota(app: &ConfidentialApp) -> ResourceQuota {
    use crate::manifest::shape;
    let mut hard = BTreeMap::new();

    let ws = shape::shape_for_app(app);
    let app_mem_req = shape::app_memory_request(&app.resources.memory);
    let app_cpu_req = shape::app_cpu_request(&app.resources.cpu);
    let (sidecar_req, sidecar_lim) = shape::sidecar_memory(ws);
    let (init_req, init_lim) = shape::init_memory(ws);
    let (rc_cpu, rc_mem) = shape::rc_overhead(ws);
    let ingress_cpu_lim = shape::tenant_ingress_cpu_limit(
        &app.resources.cpu,
        crate::manifest::containers::legacy_bootstrap_enabled(),
    );

    let legacy = crate::manifest::containers::legacy_bootstrap_enabled();
    let image_store = shape::renders_image_store(ws, legacy);
    let init_cpu_lim = shape::init_cpu_limit(ws, legacy);

    let mut request_cpu = vec![
        app_cpu_req.as_str(),       // workload
        shape::SIDECAR_CPU_REQUEST, // attestation-proxy
        shape::SIDECAR_CPU_REQUEST, // tenant-ingress
        shape::INIT_CPU_REQUEST,    // enclava-init sidecar
        rc_cpu,                     // RuntimeClass overhead
    ];
    let mut limit_cpu = vec![
        app.resources.cpu.as_str(), // workload
        shape::SIDECAR_CPU_LIMIT,   // attestation-proxy
        ingress_cpu_lim,            // tenant-ingress
        init_cpu_lim,               // enclava-init sidecar
        rc_cpu,                     // RuntimeClass overhead
    ];
    let mut request_memory = vec![
        app_mem_req.as_str(), // workload
        sidecar_req,          // attestation-proxy
        sidecar_req,          // tenant-ingress
        init_req,             // enclava-init sidecar
        rc_mem,               // RuntimeClass overhead
    ];
    let mut limit_memory = vec![
        app.resources.memory.as_str(), // workload
        sidecar_lim,                   // attestation-proxy
        sidecar_lim,                   // tenant-ingress
        init_lim,                      // enclava-init sidecar
        rc_mem,                        // RuntimeClass overhead
    ];

    let mut storage = vec![
        app.storage.app_data.size.as_str(),
        app.storage.tls_data.size.as_str(),
    ];
    if image_store {
        // The image-store native sidecar runs for the pod's whole life, so
        // Kubernetes charges it like a regular container, and its claim
        // counts against requests.storage like the other two.
        request_cpu.push(shape::IMAGE_STORE_CPU);
        limit_cpu.push(shape::IMAGE_STORE_CPU);
        request_memory.push(shape::IMAGE_STORE_MEMORY);
        limit_memory.push(shape::IMAGE_STORE_MEMORY);
        storage.push(shape::IMAGE_STORE_SIZE);
    }

    hard.insert(
        "requests.cpu".to_string(),
        Quantity(sum_cpu_quantities(&request_cpu)),
    );
    hard.insert(
        "limits.cpu".to_string(),
        Quantity(sum_cpu_quantities(&limit_cpu)),
    );

    // Memory. See CPU note above.
    hard.insert(
        "requests.memory".to_string(),
        Quantity(sum_memory_quantities(&request_memory)),
    );
    hard.insert(
        "limits.memory".to_string(),
        Quantity(sum_memory_quantities(&limit_memory)),
    );

    // Storage must cover every StatefulSet volumeClaimTemplate. If this is too
    // low, Kubernetes creates the first PVC and then blocks the next one.
    hard.insert(
        "requests.storage".to_string(),
        Quantity(sum_storage_quantities(&storage)),
    );
    hard.insert(
        "persistentvolumeclaims".to_string(),
        Quantity("5".to_string()),
    );

    // Pod and service limits
    hard.insert("pods".to_string(), Quantity("20".to_string()));
    hard.insert("services".to_string(), Quantity("20".to_string()));
    hard.insert(
        "services.loadbalancers".to_string(),
        Quantity("0".to_string()),
    );
    hard.insert("services.nodeports".to_string(), Quantity("0".to_string()));

    hard.insert("secrets".to_string(), Quantity("50".to_string()));
    hard.insert("configmaps".to_string(), Quantity("50".to_string()));

    let mut labels = BTreeMap::new();
    labels.insert(
        "app.kubernetes.io/managed-by".to_string(),
        "enclava-platform".to_string(),
    );

    ResourceQuota {
        metadata: ObjectMeta {
            name: Some("tenant-quota".to_string()),
            namespace: Some(app.namespace.clone()),
            labels: Some(labels),
            ..Default::default()
        },
        spec: Some(ResourceQuotaSpec {
            hard: Some(hard),
            ..Default::default()
        }),
        ..Default::default()
    }
}

/// Split a quantity like "10Gi" into ("10", "Gi").
fn split_quantity(q: &str) -> (&str, &str) {
    let pos = q
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(q.len());
    (&q[..pos], &q[pos..])
}

/// Sum CPU quantities in exact millicores, rounding each one up. The quota
/// must never admit less than the pod asks for: float parsing truncated
/// values such as `0.57` to `569m` and dropped sub-millicore remainders,
/// leaving the quota below the pod's own total.
///
/// A quantity that cannot be represented saturates the total instead of
/// counting as zero, for the same reason: `validate_app` rejects malformed
/// quantities before generation, and if one slips through anyway the pod's
/// own limit is what fails, not a quota that silently came out too small.
fn sum_cpu_quantities(values: &[&str]) -> String {
    let total_millis: u64 = values
        .iter()
        .map(|value| crate::manifest::shape::cpu_quantity_millis(value).unwrap_or(u64::MAX))
        .fold(0u64, u64::saturating_add);

    if total_millis.is_multiple_of(1000) {
        format!("{}", total_millis / 1000)
    } else {
        format!("{total_millis}m")
    }
}

fn sum_memory_quantities(values: &[&str]) -> String {
    let mut total_mib = 0f64;

    for value in values {
        let (num, suffix) = split_quantity(value);
        let Ok(parsed) = num.parse::<f64>() else {
            continue;
        };

        total_mib += match suffix {
            "Gi" | "GiB" => parsed * 1024.0,
            "Mi" | "MiB" => parsed,
            _ => parsed,
        };
    }

    if total_mib % 1024.0 == 0.0 {
        format!("{}Gi", (total_mib / 1024.0) as i64)
    } else {
        // Round up: the quota must never admit less than the pod actually
        // requests when a fractional-MiB app request is summed.
        format!("{}Mi", total_mib.ceil() as i64)
    }
}

fn storage_mib(value: &str) -> Option<f64> {
    let (num, suffix) = split_quantity(value);
    let parsed: f64 = num.parse().ok()?;
    match suffix {
        "Ti" | "TiB" => Some(parsed * 1024.0 * 1024.0),
        "Gi" | "GiB" => Some(parsed * 1024.0),
        "Mi" | "MiB" => Some(parsed),
        _ => None,
    }
}

fn sum_storage_quantities(values: &[&str]) -> String {
    let first = values.first().copied().unwrap_or("0");
    let (_, suffix) = split_quantity(first);

    // Same unit throughout: keep it, so "10Gi" + "2Gi" stays "12Gi".
    let same_unit: Option<Vec<f64>> = values
        .iter()
        .map(|value| {
            let (num, value_suffix) = split_quantity(value);
            (value_suffix == suffix)
                .then(|| num.parse::<f64>().ok())
                .flatten()
        })
        .collect();
    if let Some(numbers) = same_unit {
        let total: f64 = numbers.iter().sum();
        if total == total.floor() {
            return format!("{}{suffix}", total as i64);
        }
        return format!("{total}{suffix}");
    }

    // Mixed units: normalize to MiB so e.g. "5Gi" + "512Mi" yields "5632Mi"
    // instead of silently dropping a volume's request.
    match values
        .iter()
        .map(|value| storage_mib(value))
        .sum::<Option<f64>>()
    {
        Some(total) => {
            if total % 1024.0 == 0.0 {
                format!("{}Gi", (total / 1024.0) as i64)
            } else {
                format!("{}Mi", total.ceil() as i64)
            }
        }
        None => first.to_string(),
    }
}
