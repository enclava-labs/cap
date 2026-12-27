//! Workload shape resolution: derive the per-app pod shape from the signed,
//! persisted application memory limit.
//!
//! Two profiles exist:
//!
//! - `Standard` — the long-standing shape: 512Mi app request, 128Mi/256Mi
//!   sidecar budgets, the deployment-default Kata baseline (no annotation), the
//!   deployment-default RuntimeClass, and the 4Gi/1 RuntimeClass overhead in
//!   the tenant ResourceQuota.
//! - `Small` — the shape used when the application memory limit is below the
//!   standard app request (512Mi). Such limits are otherwise undeployable
//!   (request must not exceed limit), so gating on them cannot regress an
//!   existing workload. A confidential VM pins its whole size on the host
//!   (baseline + every container limit), so this shape keeps each of those
//!   terms as small as the measurements allow and requests exactly what it
//!   pins: every container request equals its limit, 128Mi for each platform
//!   container, a 704Mi Kata baseline via the allow-listed `default_memory`
//!   annotation, the dedicated small RuntimeClass, and that class's
//!   704Mi/500m overhead in the quota.
//!   The class is installed per cluster: the API admits this shape, at
//!   deploy time, only where the cluster lists it (`kata-qemu-snp-small`).
//!
//! Every manifest reads its shape from one place: [`RenderInputs`], reached
//! through [`ConfidentialApp::render_inputs`]. A deployment that recorded its
//! inputs renders them verbatim, so a retry or a rollback renders the same pod
//! after a formula changes. A deployment that recorded none renders formula 0
//! ([`RenderInputs::legacy`]): the functions below, a pure function of
//! `app.resources.memory` and the process's default class, exactly as before
//! inputs were recorded.
//!
//! Either way the descriptor's `expected_runtime_class` and
//! `expected_cc_init_data_hash` stay bound to the rendered class without any
//! unsigned channel: the class is written into the signed cc_init_data.

use crate::types::ConfidentialApp;
use serde::{Deserialize, Serialize};

/// RuntimeClass used by small-shape workloads. The class is installed per
/// cluster by the installation's operator (existing SNP handler, scoped
/// scheduling): a deployment on the small shape is admitted only where the
/// cluster lists it, read live by the API before anything is signed or
/// written — never from settings, environment or a startup declaration. It
/// is not a deployment-global default.
pub const SMALL_RUNTIME_CLASS: &str = "kata-qemu-snp-small";

/// Kata `default_memory` annotation (MiB) for small-shape pods. Matches the
/// RuntimeClass podFixed overhead carried in the tenant quota so accounting
/// stays exact. The baseline pays for the guest kernel and agent (about
/// 190 MiB is never visible to the guest at this size) and for every
/// unpacked image layer: with guest pull the layers sit on a guest tmpfs
/// capped at half of guest RAM. The three platform images and a small app
/// image measure about 250 MiB there (DEV, Kata 4.3.1, 22 December 2026:
/// enclava-init 32, tenant-ingress 64, attestation-proxy 13, the canary app
/// 127). With every container at its limit the guest keeps about 125 MiB
/// free at this baseline; at 64 MiB less it keeps almost none.
pub const SMALL_VM_BASELINE_MIB: u32 = 704;

/// RuntimeClass podFixed overhead carried in the tenant ResourceQuota.
pub const STANDARD_RC_OVERHEAD_CPU: &str = "1";
pub const STANDARD_RC_OVERHEAD_MEMORY: &str = "4Gi";
pub const SMALL_RC_OVERHEAD_CPU: &str = "500m";
pub const SMALL_RC_OVERHEAD_MEMORY: &str = "704Mi";

/// Fixed app/sidecar request and limit values.
pub const APP_CPU_REQUEST: &str = "250m";
pub const STANDARD_APP_MEMORY_REQUEST: &str = "512Mi";
pub const STANDARD_SIDECAR_MEMORY_REQUEST: &str = "128Mi";
pub const STANDARD_SIDECAR_MEMORY_LIMIT: &str = "256Mi";
/// Small-shape sidecars: request equals limit. The attestation proxy's one
/// large allocation is the 64-MiB Argon2id arena of the owner-seed envelope
/// (it was OOM-killed mid-claim at a 64Mi limit); tenant-ingress idles near
/// 15 MiB.
pub const SMALL_SIDECAR_MEMORY_REQUEST: &str = "128Mi";
pub const SMALL_SIDECAR_MEMORY_LIMIT: &str = "128Mi";
pub const STANDARD_INIT_MEMORY_REQUEST: &str = "64Mi";
/// Standard-shape enclava-init ceiling. Volumes formatted before the PBKDF2
/// keyslot carry a 256-MiB Argon2id keyslot, and the state and tls volume
/// pipelines open in parallel: 768Mi covers two such derivations.
pub const STANDARD_INIT_MEMORY_LIMIT: &str = "768Mi";
/// Small-shape enclava-init. Its volumes are formatted with the PBKDF2
/// keyslot (the passphrase is derived from the random owner seed, so the
/// keyslot KDF hardens nothing); enclava-init refuses an older Argon2id
/// keyslot under this limit with an explicit error.
pub const SMALL_INIT_MEMORY_REQUEST: &str = "128Mi";
pub const SMALL_INIT_MEMORY_LIMIT: &str = "128Mi";
pub const SIDECAR_CPU_REQUEST: &str = "100m";
pub const SIDECAR_CPU_LIMIT: &str = "500m";
/// tenant-ingress limit where [`tenant_ingress_cpu_limit`] finds a spare core.
pub const TENANT_INGRESS_HEADROOM_CPU_LIMIT: &str = "1";
/// tenant-ingress limits on the large VM ([`LARGE_SNP_VM_VCPUS`]). The proxy
/// needs about one core per 1,000 open streams, and 2,000 of them used 235 MiB
/// of the standard 256Mi (cap#586).
pub const LARGE_VM_TENANT_INGRESS_CPU_LIMIT: &str = "2";
pub const LARGE_VM_TENANT_INGRESS_MEMORY_LIMIT: &str = "512Mi";
pub const INIT_CPU_REQUEST: &str = "50m";
pub const INIT_CPU_LIMIT: &str = "500m";
pub const TOOLS_MEMORY_REQUEST: &str = "16Mi";
pub const TOOLS_MEMORY_LIMIT: &str = "64Mi";
pub const TOOLS_CPU_REQUEST: &str = "10m";
pub const TOOLS_CPU_LIMIT: &str = "50m";

/// Small-shape tenant gateway (envoy + shutdown-manager) request split. The
/// dedicated gateway keeps its existing limits; only scheduler requests drop
/// to the 128Mi total chosen from control measurements (envoy ~75-85MiB
/// observed, shutdown-manager ~31MiB).
pub const SMALL_GATEWAY_ENVOY_MEMORY_REQUEST: &str = "96Mi";
pub const SMALL_GATEWAY_ENVOY_CPU_REQUEST: &str = "100m";
pub const SMALL_GATEWAY_SHUTDOWN_MEMORY_REQUEST: &str = "32Mi";
pub const SMALL_GATEWAY_SHUTDOWN_CPU_REQUEST: &str = "10m";

/// Node label shared with the sandbox pod's own selector; used to keep the
/// small gateway's envoy Deployment on tenant-capable worker nodes without
/// hard-coding a hostname into CAP.
pub const WORKER_NODE_LABEL: (&str, &str) = ("node.kubernetes.io/worker", "true");

/// The fixed standard app request in MiB; any application memory limit below
/// this cannot satisfy the standard request and therefore selects `Small`.
const APP_REQUEST_CEILING_MIB: u64 = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkloadShape {
    Standard,
    Small,
}

/// Parse a binary memory quantity ("128Mi", "1Gi", "1.5GiB") into MiB.
///
/// Accepts the same Mi/Gi/Ti units as the API's entitlement validator. Returns
/// `None` for unparseable or non-binary-unit values; callers treat that as
/// `Standard` so malformed limits keep today's rendering and fail at the
/// API's own resource validation instead.
pub fn memory_limit_mib(value: &str) -> Option<f64> {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed != value {
        return None;
    }
    let units = [
        ("TiB", 1024.0 * 1024.0),
        ("Ti", 1024.0 * 1024.0),
        ("GiB", 1024.0),
        ("Gi", 1024.0),
        ("MiB", 1.0),
        ("Mi", 1.0),
    ];
    let (number, multiplier) = units
        .iter()
        .find_map(|(suffix, multiplier)| trimmed.strip_suffix(suffix).map(|n| (n, *multiplier)))?;
    let parsed: f64 = number.parse().ok()?;
    if !parsed.is_finite() || parsed < 0.0 {
        return None;
    }
    Some(parsed * multiplier)
}

pub fn shape_for_memory_limit(memory_limit: &str) -> WorkloadShape {
    match memory_limit_mib(memory_limit) {
        Some(mib) if mib < APP_REQUEST_CEILING_MIB as f64 => WorkloadShape::Small,
        _ => WorkloadShape::Standard,
    }
}

/// App container memory request: the standard 512Mi, lowered to the limit for
/// small limits so request never exceeds limit. Always emitted in MiB.
pub fn app_memory_request(memory_limit: &str) -> String {
    match shape_for_memory_limit(memory_limit) {
        WorkloadShape::Standard => STANDARD_APP_MEMORY_REQUEST.to_string(),
        WorkloadShape::Small => match memory_limit_mib(memory_limit) {
            Some(mib) if mib == mib.trunc() => format!("{}Mi", mib as u64),
            Some(mib) => format!("{mib}Mi"),
            None => unreachable!("small shape requires a parseable limit"),
        },
    }
}

/// Effective pod RuntimeClass for an app: the deployment default for standard
/// workloads, the dedicated small class for small ones.
pub fn runtime_class_for(memory_limit: &str, deployment_default: &str) -> String {
    match shape_for_memory_limit(memory_limit) {
        WorkloadShape::Standard => deployment_default.to_string(),
        WorkloadShape::Small => SMALL_RUNTIME_CLASS.to_string(),
    }
}

/// RuntimeClass this app's pod binds: the recorded class when the deployment
/// recorded its render inputs, otherwise the class formula 0 derives from the
/// persisted memory limit and the process's configured default class.
pub fn resolved_runtime_class(app: &ConfidentialApp) -> String {
    app.render_inputs().runtime_class
}

/// Kata `default_memory` annotation value (MiB) for the pod, or `None` when the
/// runtime's default baseline applies.
pub fn vm_baseline_annotation(memory_limit: &str) -> Option<String> {
    match shape_for_memory_limit(memory_limit) {
        WorkloadShape::Standard => None,
        WorkloadShape::Small => Some(SMALL_VM_BASELINE_MIB.to_string()),
    }
}

/// Sidecar (attestation-proxy / tenant-ingress) memory request and limit.
pub fn sidecar_memory(shape: WorkloadShape) -> (&'static str, &'static str) {
    match shape {
        WorkloadShape::Standard => (
            STANDARD_SIDECAR_MEMORY_REQUEST,
            STANDARD_SIDECAR_MEMORY_LIMIT,
        ),
        WorkloadShape::Small => (SMALL_SIDECAR_MEMORY_REQUEST, SMALL_SIDECAR_MEMORY_LIMIT),
    }
}

/// enclava-init memory request and limit.
pub fn init_memory(shape: WorkloadShape) -> (&'static str, &'static str) {
    match shape {
        WorkloadShape::Standard => (STANDARD_INIT_MEMORY_REQUEST, STANDARD_INIT_MEMORY_LIMIT),
        WorkloadShape::Small => (SMALL_INIT_MEMORY_REQUEST, SMALL_INIT_MEMORY_LIMIT),
    }
}

/// RuntimeClass podFixed overhead reflected in the tenant ResourceQuota.
pub fn rc_overhead(shape: WorkloadShape) -> (&'static str, &'static str) {
    match shape {
        WorkloadShape::Standard => (STANDARD_RC_OVERHEAD_CPU, STANDARD_RC_OVERHEAD_MEMORY),
        WorkloadShape::Small => (SMALL_RC_OVERHEAD_CPU, SMALL_RC_OVERHEAD_MEMORY),
    }
}

/// Whether a rendered workload gets its own tenant Gateway (an Envoy pod in
/// the gateway namespace). Public traffic never passes through it: the edge
/// proxy routes by SNI straight to the app's Service. It only gives in-cluster
/// platform callers a non-hairpin address for the TEE endpoint, and every such
/// caller already falls back to the public origin when no Gateway exists. The
/// small shape does without it: one pod slot and about 60 MiB per app.
pub fn renders_tenant_gateway(statefulset: &k8s_openapi::api::apps::v1::StatefulSet) -> bool {
    statefulset
        .spec
        .as_ref()
        .and_then(|spec| spec.template.spec.as_ref())
        .and_then(|pod| pod.runtime_class_name.as_deref())
        != Some(SMALL_RUNTIME_CLASS)
}

/// Per-container request values patched onto the tuned-recipe tenant gateway's
/// envoy Deployment. `None` for standard apps: gateway requests and limits are
/// left to the platform's existing template.
pub fn gateway_container_requests(
    recipe: Recipe,
) -> Option<[(&'static str, &'static str, &'static str); 2]> {
    match recipe {
        Recipe::Standard => None,
        Recipe::Tuned => Some([
            (
                "envoy",
                SMALL_GATEWAY_ENVOY_CPU_REQUEST,
                SMALL_GATEWAY_ENVOY_MEMORY_REQUEST,
            ),
            (
                "shutdown-manager",
                SMALL_GATEWAY_SHUTDOWN_CPU_REQUEST,
                SMALL_GATEWAY_SHUTDOWN_MEMORY_REQUEST,
            ),
        ]),
    }
}

/// How an app's pod is sized. A stored property of the app, decided at its
/// first accepted deployment and never re-derived from the memory limit.
///
/// - `Standard`: the deployment-default class, the runtime's own baseline, a
///   512Mi app request, 128Mi/256Mi sidecars and a 64Mi/768Mi enclava-init.
/// - `Tuned`: the dedicated small class with its 704Mi baseline, 128Mi
///   sidecars, and every container requesting exactly what it pins.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Recipe {
    Standard,
    Tuned,
}

impl Recipe {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::Tuned => "tuned",
        }
    }
}

impl std::str::FromStr for Recipe {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "standard" => Ok(Self::Standard),
            "tuned" => Ok(Self::Tuned),
            other => Err(format!(
                "unsupported workload recipe {other:?}; expected standard or tuned"
            )),
        }
    }
}

/// How much memory enclava-init needs to open an app's volumes, by what is
/// known about their key slots.
///
/// - `Pbkdf2`: every volume was formatted with the PBKDF2 key slot, which
///   opens within 128Mi.
/// - `Unknown`: a volume may carry a 256-MiB Argon2id key slot, and the state
///   and tls pipelines open in parallel, so enclava-init keeps the 768Mi
///   ceiling.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InitMemoryProfile {
    Unknown,
    Pbkdf2,
}

impl InitMemoryProfile {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Pbkdf2 => "pbkdf2",
        }
    }
}

impl std::str::FromStr for InitMemoryProfile {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "unknown" => Ok(Self::Unknown),
            "pbkdf2" => Ok(Self::Pbkdf2),
            other => Err(format!(
                "unsupported storage profile {other:?}; expected unknown or pbkdf2"
            )),
        }
    }
}

/// Formula 0: the shape derived from the memory limit alone, as rendered
/// before deployments recorded their inputs. Never written to a deployment.
pub const RENDER_FORMULA_LEGACY: u32 = 0;
/// Formula 1: the shape follows the app's stored [`Recipe`] and
/// [`InitMemoryProfile`].
pub const RENDER_FORMULA_V1: u32 = 1;

/// Whether this build knows how the values of a formula were computed. The
/// renderer uses recorded values verbatim, so this only refuses inputs written
/// by a newer formula than the binary was reviewed against.
pub fn is_known_render_formula(formula_version: u32) -> bool {
    matches!(formula_version, RENDER_FORMULA_LEGACY | RENDER_FORMULA_V1)
}

/// RuntimeClass podFixed overhead counted in the tenant ResourceQuota.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RcOverhead {
    pub cpu: String,
    pub memory: String,
}

/// The facts a formula was given. Recorded so a later reader can tell why a
/// deployment rendered the way it did; the renderer never reads them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenderInputFacts {
    pub storage_profile: InitMemoryProfile,
    /// Summed compressed layer size of the app image's linux/amd64 manifest,
    /// when the decision read it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_compressed_bytes: Option<u64>,
    /// The bound that size was held against.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_bound_bytes: Option<u64>,
}

/// Everything about a pod's shape that is not the customer's own limit: the
/// class, the VM baseline, each container's memory and the quota overhead.
///
/// Rendered verbatim. CPU values are absent on purpose: no CPU constant
/// depends on the recipe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenderInputs {
    pub formula_version: u32,
    pub recipe: Recipe,
    pub runtime_class: String,
    /// Kata `default_memory` annotation in MiB. `None` renders no annotation,
    /// leaving the runtime's own baseline.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vm_baseline_mib: Option<u32>,
    pub app_memory_request: String,
    /// attestation-proxy and tenant-ingress: (request, limit).
    pub sidecar_memory: (String, String),
    /// enclava-init: (request, limit).
    pub init_memory: (String, String),
    pub rc_overhead: RcOverhead,
    pub inputs: RenderInputFacts,
}

impl RenderInputs {
    /// Formula 0: today's derivation from the memory limit, unchanged. A limit
    /// below 512Mi renders the small shape, anything else the standard one.
    pub fn legacy(memory_limit: &str, default_class: &str) -> Self {
        let shape = shape_for_memory_limit(memory_limit);
        let (sidecar_request, sidecar_limit) = sidecar_memory(shape);
        let (init_request, init_limit) = init_memory(shape);
        let (rc_cpu, rc_memory) = rc_overhead(shape);
        Self {
            formula_version: RENDER_FORMULA_LEGACY,
            recipe: match shape {
                WorkloadShape::Standard => Recipe::Standard,
                WorkloadShape::Small => Recipe::Tuned,
            },
            runtime_class: runtime_class_for(memory_limit, default_class),
            vm_baseline_mib: match shape {
                WorkloadShape::Standard => None,
                WorkloadShape::Small => Some(SMALL_VM_BASELINE_MIB),
            },
            app_memory_request: app_memory_request(memory_limit),
            sidecar_memory: (sidecar_request.to_string(), sidecar_limit.to_string()),
            init_memory: (init_request.to_string(), init_limit.to_string()),
            rc_overhead: RcOverhead {
                cpu: rc_cpu.to_string(),
                memory: rc_memory.to_string(),
            },
            // Formula 0 never asked what the volumes carry.
            inputs: RenderInputFacts {
                storage_profile: InitMemoryProfile::Unknown,
                image_compressed_bytes: None,
                image_bound_bytes: None,
            },
        }
    }

    /// Formula 1: the shape follows the stored recipe, at any memory limit.
    ///
    /// `Standard` is today's standard shape. `Tuned` is today's small shape
    /// with the app requesting its whole limit, and with enclava-init sized by
    /// what is known about the volumes: 128Mi for PBKDF2 key slots, the 768Mi
    /// ceiling otherwise.
    pub fn v1(
        recipe: Recipe,
        init: InitMemoryProfile,
        memory_limit: &str,
        default_class: &str,
    ) -> Self {
        let inputs = RenderInputFacts {
            storage_profile: init,
            image_compressed_bytes: None,
            image_bound_bytes: None,
        };
        match recipe {
            Recipe::Standard => Self {
                formula_version: RENDER_FORMULA_V1,
                recipe,
                runtime_class: default_class.to_string(),
                vm_baseline_mib: None,
                app_memory_request: STANDARD_APP_MEMORY_REQUEST.to_string(),
                sidecar_memory: (
                    STANDARD_SIDECAR_MEMORY_REQUEST.to_string(),
                    STANDARD_SIDECAR_MEMORY_LIMIT.to_string(),
                ),
                init_memory: (
                    STANDARD_INIT_MEMORY_REQUEST.to_string(),
                    STANDARD_INIT_MEMORY_LIMIT.to_string(),
                ),
                rc_overhead: RcOverhead {
                    cpu: STANDARD_RC_OVERHEAD_CPU.to_string(),
                    memory: STANDARD_RC_OVERHEAD_MEMORY.to_string(),
                },
                inputs,
            },
            Recipe::Tuned => Self {
                formula_version: RENDER_FORMULA_V1,
                recipe,
                runtime_class: SMALL_RUNTIME_CLASS.to_string(),
                vm_baseline_mib: Some(SMALL_VM_BASELINE_MIB),
                // SNP pins the whole limit on the host, so the scheduler must
                // see the same amount.
                app_memory_request: memory_limit.to_string(),
                sidecar_memory: (
                    SMALL_SIDECAR_MEMORY_REQUEST.to_string(),
                    SMALL_SIDECAR_MEMORY_LIMIT.to_string(),
                ),
                init_memory: match init {
                    InitMemoryProfile::Pbkdf2 => (
                        SMALL_INIT_MEMORY_REQUEST.to_string(),
                        SMALL_INIT_MEMORY_LIMIT.to_string(),
                    ),
                    InitMemoryProfile::Unknown => (
                        STANDARD_INIT_MEMORY_LIMIT.to_string(),
                        STANDARD_INIT_MEMORY_LIMIT.to_string(),
                    ),
                },
                rc_overhead: RcOverhead {
                    cpu: SMALL_RC_OVERHEAD_CPU.to_string(),
                    memory: SMALL_RC_OVERHEAD_MEMORY.to_string(),
                },
                inputs,
            },
        }
    }

    /// Why these inputs cannot be rendered for `memory_limit`, if they cannot:
    /// a formula this build does not know, a class that is not a DNS label, or
    /// a request above its limit (Kubernetes would reject the pod).
    pub fn check(&self, memory_limit: &str) -> Result<(), String> {
        if !is_known_render_formula(self.formula_version) {
            return Err(format!(
                "render formula version {} is not known to this build",
                self.formula_version
            ));
        }
        let class = self.runtime_class.as_str();
        if class.is_empty()
            || class.len() > 63
            || class.starts_with('-')
            || class.ends_with('-')
            || !class
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err("runtime_class is not a DNS label".to_string());
        }
        for (name, request, limit) in [
            ("app", self.app_memory_request.as_str(), memory_limit),
            (
                "sidecar",
                self.sidecar_memory.0.as_str(),
                self.sidecar_memory.1.as_str(),
            ),
            (
                "enclava-init",
                self.init_memory.0.as_str(),
                self.init_memory.1.as_str(),
            ),
        ] {
            let (Some(request_mib), Some(limit_mib)) =
                (memory_limit_mib(request), memory_limit_mib(limit))
            else {
                return Err(format!(
                    "{name} memory request {request:?} or limit {limit:?} is not a binary quantity"
                ));
            };
            if request_mib > limit_mib {
                return Err(format!(
                    "{name} memory request {request} exceeds its limit {limit}"
                ));
            }
        }
        if memory_limit_mib(&self.rc_overhead.memory).is_none()
            || cpu_quantity_millis(&self.rc_overhead.cpu).is_none()
        {
            return Err("rc_overhead is not a pair of quantities".to_string());
        }
        Ok(())
    }
}

/// Kata's baseline vCPU count (`default_vcpus`) for the SNP handler, in
/// millicores. Kata sizes a confidential VM statically: the guest boots with
/// `ceil(default_vcpus + sum of container CPU limits)` vCPUs.
pub const KATA_BASELINE_VCPU_MILLIS: u64 = 1000;

/// The vCPU count whose SNP launch measurement every platform release
/// approves.
///
/// Every vCPU contributes a measured VMSA, so a guest booted with any other
/// count reports a different launch measurement. Trustee's reference values
/// and the signed platform release (`expected_firmware_measurement`) carry the
/// measurement computed for this count; a guest without an approved one gets
/// a successful attestation token whose appraisal is not affirming, and the
/// KBS resource policy then denies every key release with a bare
/// `PolicyDeny` (cap#392).
pub const APPROVED_SNP_VM_VCPUS: u64 = 4;

/// The larger vCPU count a platform release may approve as well (`large_vm`
/// in its envelope), for application CPU limits the standard VM cannot hold
/// (cap#586). Without that approval such a limit is refused at admission.
pub const LARGE_SNP_VM_VCPUS: u64 = 8;

/// A CPU quantity (`250m`, `1`, `1.5`) in millicores, rounded up to the next
/// whole millicore exactly as Kubernetes rounds a container limit. `None` for
/// values outside the admission grammar or too large to represent.
///
/// This is arithmetic, not validation: it is more lenient than the admission
/// grammar (it accepts `1.`, for instance). Callers rely on the API's
/// `validate_resource_limits` having run first and must treat `None` as a
/// rejection, never as "no limit".
pub fn cpu_quantity_millis(value: &str) -> Option<u64> {
    let (whole_millis, sub_millicore) = cpu_quantity_parts(value)?;
    if sub_millicore {
        whole_millis.checked_add(1)
    } else {
        Some(whole_millis)
    }
}

/// A CPU quantity split into its whole millicores and whether a non-zero
/// sub-millicore remainder follows. Kubernetes keeps that remainder when it
/// compares a request against a limit, so exact comparisons need it kept
/// apart from the rounded value.
fn cpu_quantity_parts(value: &str) -> Option<(u64, bool)> {
    if value.is_empty() || value.trim() != value {
        return None;
    }
    let (number, millis_per_unit) = match value.strip_suffix('m') {
        Some(number) => (number, 1u64),
        None => (value, 1000u64),
    };
    let (whole, fraction) = number.split_once('.').unwrap_or((number, ""));
    if whole.is_empty() && fraction.is_empty() {
        return None;
    }
    if !whole
        .bytes()
        .chain(fraction.bytes())
        .all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let whole: u64 = if whole.is_empty() {
        0
    } else {
        whole.parse().ok()?
    };
    let mut millis = whole.checked_mul(millis_per_unit)?;
    let kept_digits = if millis_per_unit == 1000 { 3 } else { 0 };
    let mut scale = millis_per_unit;
    let mut sub_millicore = false;
    for (index, digit) in fraction.bytes().enumerate() {
        let digit = u64::from(digit - b'0');
        if index < kept_digits {
            scale /= 10;
            millis = millis.checked_add(digit * scale)?;
        } else if digit != 0 {
            sub_millicore = true;
        }
    }
    Some((millis, sub_millicore))
}

fn platform_cpu_limit_millis(quantity: &str) -> u64 {
    cpu_quantity_millis(quantity).expect("platform CPU limit constants are valid quantities")
}

/// Summed CPU limit, in millicores, of the platform containers with
/// tenant-ingress at its standard limit: attestation-proxy and tenant-ingress
/// always, plus the enclava-init sidecar outside the legacy bootstrap layout.
fn standard_platform_container_cpu_limit_millis(legacy_bootstrap: bool) -> u64 {
    let sidecars = 2 * platform_cpu_limit_millis(SIDECAR_CPU_LIMIT);
    if legacy_bootstrap {
        sidecars
    } else {
        sidecars + platform_cpu_limit_millis(INIT_CPU_LIMIT)
    }
}

/// Whether an application CPU limit is above what the standard VM holds, so
/// that its pod renders the large layout: a [`LARGE_SNP_VM_VCPUS`] guest and
/// the larger tenant-ingress limits.
pub fn needs_large_vm(app_cpu_limit: &str, legacy_bootstrap: bool) -> bool {
    cpu_quantity_millis(app_cpu_limit)
        .is_some_and(|app| app > max_app_cpu_limit_millis(legacy_bootstrap))
}

/// Whether the guest of an app reports the large VM's launch measurement. The
/// simulated dev class has no measurement of its own.
pub fn boots_large_snp_vm(
    app_cpu_limit: &str,
    runtime_class: &str,
    legacy_bootstrap: bool,
) -> bool {
    runtime_class != crate::manifest::cc_init_data::COCO_DEV_RUNTIME_CLASS
        && needs_large_vm(app_cpu_limit, legacy_bootstrap)
}

/// vCPU count the pod of an application CPU limit is sized for.
fn target_vm_vcpus(app_cpu_limit: &str, legacy_bootstrap: bool) -> u64 {
    if needs_large_vm(app_cpu_limit, legacy_bootstrap) {
        LARGE_SNP_VM_VCPUS
    } else {
        APPROVED_SNP_VM_VCPUS
    }
}

/// CPU limit of the tenant-ingress container for an application CPU limit.
///
/// tenant-ingress serves every tenant connection, so its limit caps what the
/// pod can answer. On the large VM it takes two cores; on the standard one it
/// takes a whole core where the VM has one free. Two bands keep the standard
/// limit:
///
/// - an application limit that leaves no room for the larger one within
///   [`APPROVED_SNP_VM_VCPUS`];
/// - a pod that carries the padded Kata baseline. The signing service derives
///   that annotation from the standard platform sum (see the mirrored golden
///   vectors), so the sum must not move where the annotation is rendered.
pub fn tenant_ingress_cpu_limit(app_cpu_limit: &str, legacy_bootstrap: bool) -> &'static str {
    if needs_large_vm(app_cpu_limit, legacy_bootstrap) {
        return LARGE_VM_TENANT_INGRESS_CPU_LIMIT;
    }
    let boots_approved_count = |millis: u64| millis.div_ceil(1000) == APPROVED_SNP_VM_VCPUS;
    let headroom = platform_cpu_limit_millis(TENANT_INGRESS_HEADROOM_CPU_LIMIT)
        - platform_cpu_limit_millis(SIDECAR_CPU_LIMIT);
    let standard_vm = cpu_quantity_millis(app_cpu_limit).and_then(|app| {
        (KATA_BASELINE_VCPU_MILLIS + standard_platform_container_cpu_limit_millis(legacy_bootstrap))
            .checked_add(app)
    });
    match standard_vm {
        Some(millis)
            if boots_approved_count(millis)
                && millis
                    .checked_add(headroom)
                    .is_some_and(boots_approved_count) =>
        {
            TENANT_INGRESS_HEADROOM_CPU_LIMIT
        }
        _ => SIDECAR_CPU_LIMIT,
    }
}

/// Memory limit of the tenant-ingress container: the sidecar limit of the
/// app's render inputs, raised on the large VM, where the proxy is meant to
/// hold more open connections.
pub fn tenant_ingress_memory_limit(
    app_cpu_limit: &str,
    legacy_bootstrap: bool,
    sidecar_limit: &str,
) -> String {
    if needs_large_vm(app_cpu_limit, legacy_bootstrap) {
        LARGE_VM_TENANT_INGRESS_MEMORY_LIMIT.to_string()
    } else {
        sidecar_limit.to_string()
    }
}

/// Summed CPU limit, in millicores, of the platform containers that share the
/// pod with the application container. Must match the containers
/// `generate_statefulset` renders for that application CPU limit.
pub fn platform_container_cpu_limit_millis(app_cpu_limit: &str, legacy_bootstrap: bool) -> u64 {
    standard_platform_container_cpu_limit_millis(legacy_bootstrap)
        - platform_cpu_limit_millis(SIDECAR_CPU_LIMIT)
        + platform_cpu_limit_millis(tenant_ingress_cpu_limit(app_cpu_limit, legacy_bootstrap))
}

/// Kata annotation that overrides the runtime's `default_vcpus` for one pod.
pub const KATA_DEFAULT_VCPUS_ANNOTATION: &str = "io.katacontainers.config.hypervisor.default_vcpus";

/// Summed CPU limit of every long-running container in the pod, in millicores.
fn pod_cpu_limit_millis(app_cpu_limit: &str, legacy_bootstrap: bool) -> Option<u64> {
    platform_container_cpu_limit_millis(app_cpu_limit, legacy_bootstrap)
        .checked_add(cpu_quantity_millis(app_cpu_limit)?)
}

/// VM baseline, in millicores, that CAP pins for a pod whose CPU limits would
/// otherwise boot fewer vCPUs than the approved count it is sized for:
/// [`APPROVED_SNP_VM_VCPUS`], or [`LARGE_SNP_VM_VCPUS`] for a limit the
/// standard VM cannot hold.
///
/// An application CPU limit is a scheduling and cgroup budget, not a reason to
/// boot a guest of any other size: the limit still applies inside the VM, and
/// only the approved vCPU counts have an approved launch measurement. The
/// baseline is chosen so the VM total lands half a vCPU below the approved
/// count, which Kata rounds up; aiming at the exact count would let its
/// `f32` sum of baseline and workload round up to one vCPU too many.
///
/// `None` when the runtime's own baseline already boots the approved count
/// or more, so pods in that band render exactly as before.
pub fn vm_vcpu_baseline_millis(app_cpu_limit: &str, legacy_bootstrap: bool) -> Option<u64> {
    let pod = pod_cpu_limit_millis(app_cpu_limit, legacy_bootstrap)?;
    let unpadded_vcpus = KATA_BASELINE_VCPU_MILLIS.checked_add(pod)?.div_ceil(1000);
    let target = target_vm_vcpus(app_cpu_limit, legacy_bootstrap);
    if unpadded_vcpus >= target {
        return None;
    }
    Some(target * 1000 - 500 - pod)
}

/// Value for [`KATA_DEFAULT_VCPUS_ANNOTATION`] (cores, e.g. `1.9`), or `None`
/// when the runtime's default baseline applies.
pub fn vm_vcpu_baseline_annotation(app_cpu_limit: &str, legacy_bootstrap: bool) -> Option<String> {
    let millis = vm_vcpu_baseline_millis(app_cpu_limit, legacy_bootstrap)?;
    let fraction = format!("{:03}", millis % 1000);
    let fraction = fraction.trim_end_matches('0');
    Some(if fraction.is_empty() {
        (millis / 1000).to_string()
    } else {
        format!("{}.{fraction}", millis / 1000)
    })
}

/// vCPU count Kata boots the confidential VM with for an application CPU
/// limit, including the pinned baseline for low limits. `None` when the limit
/// is not a representable CPU quantity.
pub fn snp_vm_vcpus(app_cpu_limit: &str, legacy_bootstrap: bool) -> Option<u64> {
    let baseline = vm_vcpu_baseline_millis(app_cpu_limit, legacy_bootstrap)
        .unwrap_or(KATA_BASELINE_VCPU_MILLIS);
    let total = baseline.checked_add(pod_cpu_limit_millis(app_cpu_limit, legacy_bootstrap)?)?;
    Some(total.div_ceil(1000))
}

/// Largest application CPU limit, in millicores, that still boots
/// [`APPROVED_SNP_VM_VCPUS`]. Lower limits are padded up to it.
pub fn max_app_cpu_limit_millis(legacy_bootstrap: bool) -> u64 {
    let fixed =
        KATA_BASELINE_VCPU_MILLIS + standard_platform_container_cpu_limit_millis(legacy_bootstrap);
    (APPROVED_SNP_VM_VCPUS * 1000).saturating_sub(fixed)
}

/// Largest application CPU limit, in millicores, that still boots
/// [`LARGE_SNP_VM_VCPUS`].
pub fn max_large_vm_app_cpu_limit_millis(legacy_bootstrap: bool) -> u64 {
    let fixed = KATA_BASELINE_VCPU_MILLIS
        + standard_platform_container_cpu_limit_millis(legacy_bootstrap)
        - platform_cpu_limit_millis(SIDECAR_CPU_LIMIT)
        + platform_cpu_limit_millis(LARGE_VM_TENANT_INGRESS_CPU_LIMIT);
    (LARGE_SNP_VM_VCPUS * 1000).saturating_sub(fixed)
}

/// Application container CPU request: the standard 250m, or the limit itself
/// when the limit is smaller, so the request never exceeds it.
///
/// The limit is reused verbatim rather than rounded: Kubernetes compares the
/// two quantities exactly, so a request rounded up to the next millicore
/// (`101m` for a `0.1005` limit) would be rejected.
pub fn app_cpu_request(cpu_limit: &str) -> String {
    let standard =
        cpu_quantity_millis(APP_CPU_REQUEST).expect("APP_CPU_REQUEST is a valid quantity");
    match cpu_quantity_parts(cpu_limit) {
        // Whole millicores below the standard request mean the exact limit
        // is below it too, whatever sub-millicore remainder follows.
        Some((whole_millis, _)) if whole_millis < standard => cpu_limit.to_string(),
        _ => APP_CPU_REQUEST.to_string(),
    }
}

/// An application CPU limit that would boot a confidential VM whose launch
/// measurement is not approved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnapprovedVmCpuShape {
    pub cpu_limit: String,
    /// vCPU count the limit would boot; `None` when it cannot be computed.
    pub vm_vcpus: Option<u64>,
    /// Largest vCPU count approved for this app.
    pub approved_vm_vcpus: u64,
    pub max_cpu_inclusive_millis: u64,
    /// The large VM is approved, but not for the small class this app binds.
    pub small_class_only: bool,
}

impl std::fmt::Display for UnapprovedVmCpuShape {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.vm_vcpus {
            Some(vcpus) => write!(
                f,
                "cpu limit {} needs a confidential VM with {vcpus} vCPUs",
                self.cpu_limit
            )?,
            None => write!(f, "cpu limit {} is not supported", self.cpu_limit)?,
        }
        write!(
            f,
            "; the largest size approved for this app has {} vCPUs, so its keys would never be \
             released. Use a cpu limit of at most {}m",
            self.approved_vm_vcpus, self.max_cpu_inclusive_millis
        )?;
        if self.small_class_only {
            write!(
                f,
                ", or a memory limit of at least {APP_REQUEST_CEILING_MIB}Mi"
            )?;
        }
        Ok(())
    }
}

/// Reject an application CPU limit whose VM has no approved launch
/// measurement. [`APPROVED_SNP_VM_VCPUS`] is always approved;
/// [`LARGE_SNP_VM_VCPUS`] only when the signed platform release says so
/// (`large_vm_approved`). Applies only to SNP runtime classes: the simulated
/// CoCo dev class has no launch measurement to appraise.
///
/// `runtime_class` is the class the pod binds ([`runtime_class_for`]), not the
/// deployment default: small-memory apps bind the measured small SNP class
/// whatever the default is. That class keeps the standard VM only: its
/// [`SMALL_VM_BASELINE_MIB`] was measured with four vCPUs and leaves little
/// room.
pub fn check_vm_cpu_shape(
    app_cpu_limit: &str,
    runtime_class: &str,
    legacy_bootstrap: bool,
    large_vm_approved: bool,
) -> Result<(), UnapprovedVmCpuShape> {
    if runtime_class == crate::manifest::cc_init_data::COCO_DEV_RUNTIME_CLASS {
        return Ok(());
    }
    let small_class = runtime_class == SMALL_RUNTIME_CLASS;
    let (approved_vm_vcpus, max_cpu_inclusive_millis) = if large_vm_approved && !small_class {
        (
            LARGE_SNP_VM_VCPUS,
            max_large_vm_app_cpu_limit_millis(legacy_bootstrap),
        )
    } else {
        (
            APPROVED_SNP_VM_VCPUS,
            max_app_cpu_limit_millis(legacy_bootstrap),
        )
    };
    let app_cpu_millis = cpu_quantity_millis(app_cpu_limit);
    if app_cpu_millis.is_some_and(|app| app <= max_cpu_inclusive_millis) {
        return Ok(());
    }
    Err(UnapprovedVmCpuShape {
        cpu_limit: app_cpu_limit.to_string(),
        vm_vcpus: snp_vm_vcpus(app_cpu_limit, legacy_bootstrap),
        approved_vm_vcpus,
        max_cpu_inclusive_millis,
        small_class_only: large_vm_approved
            && small_class
            && app_cpu_millis
                .is_some_and(|app| app <= max_large_vm_app_cpu_limit_millis(legacy_bootstrap)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binary_quantities_parse_to_mib() {
        assert_eq!(memory_limit_mib("128Mi"), Some(128.0));
        assert_eq!(memory_limit_mib("1Gi"), Some(1024.0));
        assert_eq!(memory_limit_mib("1.5Gi"), Some(1536.0));
        assert_eq!(memory_limit_mib("2Ti"), Some(2.0 * 1024.0 * 1024.0));
        assert_eq!(memory_limit_mib("512MiB"), Some(512.0));
        assert_eq!(memory_limit_mib(""), None);
        assert_eq!(memory_limit_mib(" 128Mi"), None);
        assert_eq!(memory_limit_mib("128M"), None);
        assert_eq!(memory_limit_mib("lots"), None);
        assert_eq!(memory_limit_mib("-1Gi"), None);
    }

    #[test]
    fn small_shape_selects_below_standard_request() {
        assert_eq!(shape_for_memory_limit("128Mi"), WorkloadShape::Small);
        assert_eq!(shape_for_memory_limit("511Mi"), WorkloadShape::Small);
        assert_eq!(shape_for_memory_limit("512Mi"), WorkloadShape::Standard);
        assert_eq!(shape_for_memory_limit("1Gi"), WorkloadShape::Standard);
        // Unparseable limits fail safe to today's rendering; the API's own
        // validation rejects them before they reach the engine.
        assert_eq!(shape_for_memory_limit("bogus"), WorkloadShape::Standard);
    }

    #[test]
    fn cpu_quantities_round_up_to_millicores() {
        assert_eq!(cpu_quantity_millis("250m"), Some(250));
        assert_eq!(cpu_quantity_millis("1"), Some(1000));
        assert_eq!(cpu_quantity_millis("1.5"), Some(1500));
        assert_eq!(cpu_quantity_millis("0.25"), Some(250));
        assert_eq!(cpu_quantity_millis(".5"), Some(500));
        assert_eq!(cpu_quantity_millis("0.5m"), Some(1));
        assert_eq!(cpu_quantity_millis("1.0000000000000000001"), Some(1001));
        assert_eq!(cpu_quantity_millis("1.5000"), Some(1500));
        assert_eq!(cpu_quantity_millis(""), None);
        assert_eq!(cpu_quantity_millis(" 1"), None);
        assert_eq!(cpu_quantity_millis("-1"), None);
        assert_eq!(cpu_quantity_millis("1e3"), None);
        assert_eq!(cpu_quantity_millis("m"), None);
        assert_eq!(cpu_quantity_millis("99999999999999999999999"), None);
    }

    #[test]
    fn only_the_approved_vcpu_count_passes() {
        let snp = "kata-qemu-snp";
        // baseline 1 + proxy 0.5 + ingress 0.5 or 1 + init 0.5 + app
        assert_eq!(snp_vm_vcpus("1", false), Some(4));
        assert_eq!(snp_vm_vcpus("501m", false), Some(4));
        assert_eq!(snp_vm_vcpus("1500m", false), Some(4));
        assert_eq!(snp_vm_vcpus("1501m", false), Some(8));
        assert_eq!(max_app_cpu_limit_millis(false), 1500);

        assert!(check_vm_cpu_shape("1", snp, false, false).is_ok());
        assert!(check_vm_cpu_shape("1.5", snp, false, false).is_ok());
        assert!(check_vm_cpu_shape("1", SMALL_RUNTIME_CLASS, false, false).is_ok());

        let high = check_vm_cpu_shape("2", snp, false, false).unwrap_err();
        assert_eq!(high.vm_vcpus, Some(8));
        assert_eq!(high.approved_vm_vcpus, 4);
        assert_eq!(
            high.to_string(),
            "cpu limit 2 needs a confidential VM with 8 vCPUs; the largest size approved for \
             this app has 4 vCPUs, so its keys would never be released. Use a cpu limit of at \
             most 1500m"
        );
        assert_eq!(
            check_vm_cpu_shape("bogus", snp, false, true)
                .unwrap_err()
                .vm_vcpus,
            None
        );
    }

    #[test]
    fn an_approved_large_vm_admits_up_to_four_cpus() {
        let snp = "kata-qemu-snp";
        // baseline 1 + proxy 0.5 + ingress 2 + init 0.5 + app
        assert_eq!(max_large_vm_app_cpu_limit_millis(false), 4000);
        for cpu in ["1", "1.5", "1501m", "1.5005", "2", "3", "3001m", "4"] {
            assert!(
                check_vm_cpu_shape(cpu, snp, false, true).is_ok(),
                "cpu={cpu}"
            );
        }

        // 5 would fit eight vCPUs beside the standard ingress limit; the
        // large layout never renders that one.
        for (cpu, vcpus) in [("4001m", 9), ("5", 9), ("8", 12)] {
            let high = check_vm_cpu_shape(cpu, snp, false, true).unwrap_err();
            assert_eq!(high.vm_vcpus, Some(vcpus), "cpu={cpu}");
            assert_eq!(high.approved_vm_vcpus, 8, "cpu={cpu}");
            assert_eq!(high.max_cpu_inclusive_millis, 4000, "cpu={cpu}");
        }

        // The small class is approved for the standard VM only, and says
        // what would lift the limit.
        assert!(check_vm_cpu_shape("1.5", SMALL_RUNTIME_CLASS, false, true).is_ok());
        let small = check_vm_cpu_shape("2", SMALL_RUNTIME_CLASS, false, true).unwrap_err();
        assert_eq!(small.approved_vm_vcpus, 4);
        assert!(
            small
                .to_string()
                .ends_with("at most 1500m, or a memory limit of at least 512Mi"),
            "{small}"
        );
        // More memory would not make this one fit.
        let both = check_vm_cpu_shape("5", SMALL_RUNTIME_CLASS, false, true).unwrap_err();
        assert!(both.to_string().ends_with("at most 1500m"), "{both}");
    }

    #[test]
    fn large_vm_pods_are_padded_to_eight_vcpus() {
        for (cpu, baseline) in [
            ("1501m", Some("2.999")),
            ("1.5005", Some("2.999")),
            ("2", Some("2.5")),
            ("2.5", Some("2")),
            ("3", Some("1.5")),
            ("3001m", None),
            ("4", None),
            ("4001m", None),
        ] {
            assert_eq!(
                vm_vcpu_baseline_annotation(cpu, false).as_deref(),
                baseline,
                "cpu={cpu}"
            );
        }
        for cpu in ["1501m", "2", "4", "5"] {
            assert_eq!(
                tenant_ingress_cpu_limit(cpu, false),
                LARGE_VM_TENANT_INGRESS_CPU_LIMIT,
                "cpu={cpu}"
            );
            assert_eq!(tenant_ingress_memory_limit(cpu, false, "256Mi"), "512Mi");
        }
        for cpu in ["500m", "1", "1.5", "bogus"] {
            assert_eq!(tenant_ingress_memory_limit(cpu, false, "256Mi"), "256Mi");
        }
    }

    #[test]
    fn only_a_measured_class_reports_the_large_measurement() {
        let dev = crate::manifest::cc_init_data::COCO_DEV_RUNTIME_CLASS;
        assert!(boots_large_snp_vm("2", "kata-qemu-snp", false));
        assert!(!boots_large_snp_vm("1.5", "kata-qemu-snp", false));
        assert!(!boots_large_snp_vm("2", dev, false));
        assert!(!boots_large_snp_vm("bogus", "kata-qemu-snp", false));
    }

    #[test]
    fn low_cpu_limits_are_padded_to_the_approved_vcpu_count() {
        let snp = "kata-qemu-snp";
        // cap#392: hello-tee ships cpu = "0.5". Unpadded that is
        // 1 + 1.5 + 0.5 = 3 vCPUs; the pinned baseline lifts it to 4.
        for cpu in ["1m", "50m", "100m", "250m", "0.5", "500m"] {
            assert_eq!(snp_vm_vcpus(cpu, false), Some(4), "cpu={cpu}");
            assert!(
                check_vm_cpu_shape(cpu, snp, false, false).is_ok(),
                "cpu={cpu}"
            );
        }
        // baseline + pod limits always lands on 3.5 vCPUs, half a vCPU clear
        // of both neighbours.
        assert_eq!(vm_vcpu_baseline_millis("500m", false), Some(1500));
        assert_eq!(vm_vcpu_baseline_millis("100m", false), Some(1900));
        assert_eq!(vm_vcpu_baseline_millis("1m", false), Some(1999));
        assert_eq!(
            vm_vcpu_baseline_annotation("500m", false),
            Some("1.5".to_string())
        );
        assert_eq!(
            vm_vcpu_baseline_annotation("100m", false),
            Some("1.9".to_string())
        );
        assert_eq!(
            vm_vcpu_baseline_annotation("1m", false),
            Some("1.999".to_string())
        );

        // Limits the runtime baseline already sizes correctly keep rendering
        // without the annotation, so existing pods are not rewritten.
        for cpu in ["501m", "1", "1.5"] {
            assert_eq!(vm_vcpu_baseline_annotation(cpu, false), None, "cpu={cpu}");
        }
        assert_eq!(vm_vcpu_baseline_annotation("bogus", false), None);
    }

    #[test]
    fn kata_f32_sizing_agrees_with_the_padded_model() {
        // Kata computes ceil(f32(default_vcpus) + f32(quota) / f32(period)).
        // Replay that arithmetic for every millicore the padding covers.
        for legacy in [false, true] {
            for app_millis in 1..=max_large_vm_app_cpu_limit_millis(legacy) {
                let cpu = format!("{app_millis}m");
                let approved = if app_millis <= max_app_cpu_limit_millis(legacy) {
                    APPROVED_SNP_VM_VCPUS
                } else {
                    LARGE_SNP_VM_VCPUS
                };
                let pod_millis = platform_container_cpu_limit_millis(&cpu, legacy) + app_millis;
                let baseline: f32 = match vm_vcpu_baseline_annotation(&cpu, legacy) {
                    Some(value) => value.parse().unwrap(),
                    None => 1.0,
                };
                let quota = (pod_millis * 100) as f32;
                let kata_vcpus = (baseline + quota / 100_000.0_f32).ceil() as u64;
                assert_eq!(kata_vcpus, approved, "legacy={legacy} cpu={cpu}");
                assert_eq!(snp_vm_vcpus(&cpu, legacy), Some(approved));
            }
        }

        // Sub-millicore limits: the kubelet rounds the pod's summed limit up
        // to a whole millicore before deriving the quota Kata reads.
        for (cpu, approved) in [
            ("0.0001", 4),
            ("0.1005", 4),
            ("249.5m", 4),
            ("499.5m", 4),
            ("500.5m", 4),
            ("1.0005", 4),
            ("1.5005", 8),
            ("2999.5m", 8),
            ("3.0005", 8),
            ("3999.5m", 8),
        ] {
            let pod_millis =
                platform_container_cpu_limit_millis(cpu, false) + cpu_quantity_millis(cpu).unwrap();
            let baseline: f32 = match vm_vcpu_baseline_annotation(cpu, false) {
                Some(value) => value.parse().unwrap(),
                None => 1.0,
            };
            let quota = (pod_millis * 100) as f32;
            let kata_vcpus = (baseline + quota / 100_000.0_f32).ceil() as u64;
            assert_eq!(kata_vcpus, approved, "cpu={cpu}");
            assert_eq!(snp_vm_vcpus(cpu, false), Some(approved), "cpu={cpu}");
        }
    }

    #[test]
    fn cpu_request_never_exceeds_limit() {
        assert_eq!(app_cpu_request("1"), "250m");
        assert_eq!(app_cpu_request("250m"), "250m");
        assert_eq!(app_cpu_request("0.25"), "250m");
        assert_eq!(app_cpu_request("249m"), "249m");
        assert_eq!(app_cpu_request("0.1"), "0.1");
        // Kubernetes compares request and limit exactly, sub-millicore
        // digits included: the request must be the limit, not a rounding.
        assert_eq!(app_cpu_request("0.1005"), "0.1005");
        assert_eq!(app_cpu_request("249.5m"), "249.5m");
        assert_eq!(app_cpu_request("0.0001"), "0.0001");
        // Just above the standard request keeps the standard request.
        assert_eq!(app_cpu_request("250.5m"), "250m");
        // Unparseable limits keep today's rendering; admission rejects them.
        assert_eq!(app_cpu_request("bogus"), "250m");
    }

    #[test]
    fn legacy_bootstrap_layout_has_no_init_sidecar() {
        // baseline 1 + proxy 0.5 + ingress 0.5 + app
        assert_eq!(max_app_cpu_limit_millis(true), 2000);
        assert_eq!(snp_vm_vcpus("2", true), Some(4));
        assert_eq!(snp_vm_vcpus("1", true), Some(4));
        assert_eq!(
            vm_vcpu_baseline_annotation("1", true),
            Some("1.5".to_string())
        );
        assert_eq!(vm_vcpu_baseline_annotation("1001m", true), None);
        assert!(check_vm_cpu_shape("2", "kata-qemu-snp", true, false).is_ok());
        assert!(check_vm_cpu_shape("2001m", "kata-qemu-snp", true, false).is_err());
        assert_eq!(max_large_vm_app_cpu_limit_millis(true), 4500);
    }

    #[test]
    fn tenant_ingress_takes_a_core_only_where_the_vm_has_one_free() {
        let headroom = TENANT_INGRESS_HEADROOM_CPU_LIMIT;
        let standard = SIDECAR_CPU_LIMIT;
        for (cpu, legacy, expected) in [
            // Padded pods keep the sum the signing service mirrors.
            ("100m", false, standard),
            ("500m", false, standard),
            ("500.5m", false, headroom),
            ("501m", false, headroom),
            ("1", false, headroom),
            // One more millicore would boot a fifth vCPU.
            ("1.0005", false, standard),
            ("1001m", false, standard),
            ("1.5", false, standard),
            ("bogus", false, standard),
            // Without the init sidecar every band sits half a core higher.
            ("1", true, standard),
            ("1001m", true, headroom),
            ("1.5", true, headroom),
            ("1501m", true, standard),
            ("2", true, standard),
        ] {
            assert_eq!(
                tenant_ingress_cpu_limit(cpu, legacy),
                expected,
                "cpu={cpu} legacy={legacy}"
            );
        }

        for legacy in [false, true] {
            for app_millis in 1..=max_app_cpu_limit_millis(legacy) {
                let cpu = format!("{app_millis}m");
                if tenant_ingress_cpu_limit(&cpu, legacy) != headroom {
                    continue;
                }
                assert_eq!(vm_vcpu_baseline_annotation(&cpu, legacy), None, "cpu={cpu}");
                let standard_vm = KATA_BASELINE_VCPU_MILLIS
                    + standard_platform_container_cpu_limit_millis(legacy)
                    + app_millis;
                assert_eq!(
                    standard_vm.div_ceil(1000),
                    APPROVED_SNP_VM_VCPUS,
                    "the standard layout must not pad cpu={cpu} legacy={legacy}"
                );
            }
        }
    }

    #[test]
    fn simulated_dev_runtime_class_is_not_measured() {
        let dev = crate::manifest::cc_init_data::COCO_DEV_RUNTIME_CLASS;
        assert!(check_vm_cpu_shape("250m", dev, false, false).is_ok());
        assert!(check_vm_cpu_shape("8", dev, false, false).is_ok());
    }

    #[test]
    fn small_request_never_exceeds_limit() {
        assert_eq!(app_memory_request("128Mi"), "128Mi");
        assert_eq!(app_memory_request("1Gi"), "512Mi");
        assert_eq!(app_memory_request("512Mi"), "512Mi");
    }

    /// The recorded form of the inputs is part of the immutable deployment
    /// job payload: a field rename here would orphan every stored payload.
    #[test]
    fn render_inputs_serialize_as_recorded() {
        let mut render = RenderInputs::v1(
            Recipe::Tuned,
            InitMemoryProfile::Pbkdf2,
            "1Gi",
            "kata-qemu-snp",
        );
        render.inputs.image_compressed_bytes = Some(41_234_567);
        render.inputs.image_bound_bytes = Some(52_428_800);
        let recorded = serde_json::json!({
            "formula_version": 1,
            "recipe": "tuned",
            "runtime_class": "kata-qemu-snp-small",
            "vm_baseline_mib": 704,
            "app_memory_request": "1Gi",
            "sidecar_memory": ["128Mi", "128Mi"],
            "init_memory": ["128Mi", "128Mi"],
            "rc_overhead": {"cpu": "500m", "memory": "704Mi"},
            "inputs": {
                "storage_profile": "pbkdf2",
                "image_compressed_bytes": 41_234_567,
                "image_bound_bytes": 52_428_800
            }
        });
        assert_eq!(serde_json::to_value(&render).unwrap(), recorded);
        assert_eq!(
            serde_json::from_value::<RenderInputs>(recorded).unwrap(),
            render
        );

        // A standard render records no baseline and, without an image read,
        // no image facts.
        let standard = serde_json::to_value(RenderInputs::v1(
            Recipe::Standard,
            InitMemoryProfile::Unknown,
            "1Gi",
            "kata-qemu-snp",
        ))
        .unwrap();
        assert_eq!(
            standard,
            serde_json::json!({
                "formula_version": 1,
                "recipe": "standard",
                "runtime_class": "kata-qemu-snp",
                "app_memory_request": "512Mi",
                "sidecar_memory": ["128Mi", "256Mi"],
                "init_memory": ["64Mi", "768Mi"],
                "rc_overhead": {"cpu": "1", "memory": "4Gi"},
                "inputs": {"storage_profile": "unknown"}
            })
        );
    }

    #[test]
    fn recipe_and_storage_profile_round_trip_their_stored_text() {
        for recipe in [Recipe::Standard, Recipe::Tuned] {
            assert_eq!(recipe.as_str().parse::<Recipe>(), Ok(recipe));
        }
        for profile in [InitMemoryProfile::Unknown, InitMemoryProfile::Pbkdf2] {
            assert_eq!(profile.as_str().parse::<InitMemoryProfile>(), Ok(profile));
        }
        assert!("small".parse::<Recipe>().is_err());
        assert!("argon2id".parse::<InitMemoryProfile>().is_err());
    }

    /// An app that recorded nothing serializes without the field, so every
    /// stored or hashed copy of it keeps its bytes.
    #[test]
    fn app_without_recorded_render_serializes_no_render_key() {
        let app = crate::testutil::sample_app();
        let value = serde_json::to_value(&app).unwrap();
        assert!(value.get("render").is_none());
        let back: ConfidentialApp = serde_json::from_value(value).unwrap();
        assert!(back.render.is_none());
    }

    #[test]
    fn small_shape_uses_dedicated_class() {
        assert_eq!(
            runtime_class_for("128Mi", "kata-qemu-snp"),
            SMALL_RUNTIME_CLASS
        );
        assert_eq!(runtime_class_for("1Gi", "kata-qemu-snp"), "kata-qemu-snp");
        assert_eq!(vm_baseline_annotation("128Mi"), Some("704".to_string()));
        assert_eq!(vm_baseline_annotation("1Gi"), None);
        assert_eq!(rc_overhead(WorkloadShape::Small), ("500m", "704Mi"));
        assert_eq!(rc_overhead(WorkloadShape::Standard), ("1", "4Gi"));
    }
}
