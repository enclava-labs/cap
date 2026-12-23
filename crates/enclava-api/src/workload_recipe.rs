//! The workload recipe: how an app's pod is sized, as a stored property of
//! the app instead of something re-derived from its memory limit.
//!
//! Two recipes exist ([`Recipe`]). `standard` is the long-standing shape.
//! `tuned` is what the small shape uses today, at any app size: the small
//! RuntimeClass, its 704Mi baseline, and every container requesting what it
//! pins. An app's recipe is decided at its first accepted deployment and
//! never changes.
//!
//! Everything here is behind one API setting,
//! [`TUNED_RECIPE_IMAGE_BOUND_ENV`], read once at startup into
//! `AppState::tuned_recipe_image_bound`. Unset, nothing here decides
//! anything: deployments keep deriving their shape from the memory limit, job
//! payloads stay version 1, nothing is recorded and no registry is read.
//!
//! CAP alone decides ([`resolve`]). The CLI never computes eligibility: it
//! asks through the agent-policy preflight, and what it then signs is
//! verified against the same decision at every signed entry point.
//!
//! | Stored recipe | Memory         | Accepted signed class                                     | Calls                       |
//! | ------------- | -------------- | --------------------------------------------------------- | --------------------------- |
//! | standard      | 512Mi and up   | default class                                             | none                        |
//! | standard      | below 512Mi    | refused                                                   | none                        |
//! | tuned         | any            | small class; class admitted; image within the bound; at   | RuntimeClass list, manifest |
//! |               |                | 512Mi and up also a read-only root                        |                             |
//! | none          | below 512Mi    | small class; read-only root; class admitted; image within | RuntimeClass list, manifest |
//! |               |                | the bound                                                 |                             |
//! | none          | 512Mi and up   | default class always; small class only if eligible        | none when the default class |
//! |               |                |                                                           | was signed                  |
//!
//! "Eligible" is: a read-only root, the small class listed with the overhead
//! this build counts, and the image within the bound.
//!
//! "Stored recipe" is the recorded one. An app that has rendered a workload
//! and has none recorded, which is every app that existed before recipes were
//! turned on, is held to the shape of its persisted memory limit at the
//! moment of the decision, and that is recorded when the deployment is
//! accepted. "none" is an app that has never rendered a workload.
//!
//! For the last row, an undecided app at 512Mi and up, the answer depends on
//! what the two reads return:
//!
//! | Outcome of the reads                                  | Caller follows CAP's class | Small class already signed |
//! | ----------------------------------------------------- | -------------------------- | -------------------------- |
//! | eligible                                              | tuned                      | tuned                      |
//! | class missing or with another overhead                | standard                   | told the default class     |
//! | image over the bound, or no sizeable manifest         | standard                   | told the default class     |
//! | registry answered another status (private or missing) | standard                   | told the default class     |
//! | class list unreadable                                 | retryable refusal          | retryable refusal          |
//! | registry gave no status, or 408, 429 or 5xx           | retryable refusal          | retryable refusal          |
//!
//! A recipe is fixed for the life of the app, so it is never decided on a
//! read that a retry can cure. The cluster and the registry are already
//! hard dependencies of the deployment itself, so refusing adds no new way
//! to fail.

use std::future::Future;

use axum::{Json, http::StatusCode};
use enclava_engine::manifest::shape::{
    InitMemoryProfile, Recipe, RenderInputs, SMALL_RUNTIME_CLASS, STANDARD_APP_MEMORY_REQUEST,
    WorkloadShape, shape_for_memory_limit,
};
use enclava_engine::types::WorkloadSecurityProfile;
use uuid::Uuid;

use crate::image_size::ImageSizeError;
use crate::shape_admission::ShapeAdmission;

/// The gate, and the bound it carries: the largest summed compressed layer
/// size, in bytes, of an image the tuned recipe takes. Ops sets it only when
/// the policy signing service follows the signed class, the enclava-init pin
/// formats fresh volumes with the PBKDF2 key slot, and every API replica
/// runs a build that reads recorded render inputs.
pub(crate) const TUNED_RECIPE_IMAGE_BOUND_ENV: &str =
    "ENCLAVA_TUNED_RECIPE_IMAGE_MAX_COMPRESSED_BYTES";

/// Policy annotation key the signing service renders for a pod on the small
/// class. Kata's policy requires every pod annotation key to exist in the
/// policy, so a policy without it cannot start a tuned pod.
pub(crate) const BASELINE_MEMORY_ANNOTATION: &str =
    "io.katacontainers.config.hypervisor.default_memory";

pub(crate) const IMAGE_TOO_LARGE_FOR_RECIPE: &str = "image_too_large_for_recipe";
pub(crate) const IMAGE_SIZE_UNREADABLE: &str = "image_size_unreadable";
pub(crate) const IMAGE_MANIFEST_UNSUPPORTED: &str = "image_manifest_unsupported";
pub(crate) const RECIPE_REQUIRES_READ_ONLY_ROOT: &str = "recipe_requires_read_only_root";
pub(crate) const RUNTIME_CLASS_MISMATCH: &str = "runtime_class_mismatch";
pub(crate) const SIGNING_SERVICE_OUTDATED: &str = "signing_service_outdated";
pub(crate) const SMALL_SHAPE_DOWNSIZE_UNSUPPORTED: &str = "small_shape_downsize_unsupported";

/// The image bound a setting value turns on, `None` when it leaves recipes
/// off. Read once at startup into [`crate::state::AppState`]; a pure parse so
/// the gate's truth table is testable without env mutation. Anything but a
/// positive byte count leaves recipes off, which is today's behaviour; the
/// deployment-context flag shows whether it took effect.
///
/// The bound is at most `u32::MAX` bytes: the recipe is for small images,
/// and the value is kept in four bytes (see `AppState`).
pub(crate) fn tuned_recipe_image_bound_from(value: Option<&str>) -> Option<std::num::NonZeroU32> {
    value?.trim().parse::<std::num::NonZeroU32>().ok()
}

/// What is stored about an app's recipe, as one deployment saw it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct StoredRecipe {
    /// `apps.workload_recipe`. `None`: no recipe is written yet.
    pub recorded: Option<Recipe>,
    /// `apps.storage_profile`.
    pub storage_profile: InitMemoryProfile,
    /// Whether the app has rendered a workload: a deployment that did not
    /// fail, or one that failed after its manifest was rendered.
    pub has_rendered: bool,
    /// The shape of the app's persisted memory limit: what formula 0 renders
    /// it as. An app that has rendered a workload and has no recorded recipe
    /// (every app that existed before recipes were turned on) is held to it.
    pub persisted_shape: Recipe,
}

impl StoredRecipe {
    /// An app whose row does not exist yet: its first deployment creates it.
    pub(crate) const NEW_APP: Self = Self {
        recorded: None,
        storage_profile: InitMemoryProfile::Unknown,
        has_rendered: false,
        persisted_shape: Recipe::Standard,
    };

    /// The recipe this app is held to, or `None` while it is undecided.
    ///
    /// A recorded recipe is final. Without one, an app that has rendered a
    /// workload is held to the shape of its persisted memory limit, read at
    /// the moment of the decision: nothing about the app's shape is taken
    /// from an earlier point in time, so a limit that crossed 512Mi while
    /// recipes were off is judged as it stands now. The limit a request asks
    /// for is persisted only inside the transaction that also records the
    /// recipe, so the decision never reads its own request.
    pub(crate) fn recipe(&self) -> Option<Recipe> {
        self.recorded
            .or_else(|| self.has_rendered.then_some(self.persisted_shape))
    }

    /// The storage profile a render of this app uses. An app that has never
    /// rendered has no volumes yet, and the pinned enclava-init formats
    /// every fresh volume with the PBKDF2 key slot.
    pub(crate) fn render_storage_profile(&self) -> InitMemoryProfile {
        if self.has_rendered {
            self.storage_profile
        } else {
            InitMemoryProfile::Pbkdf2
        }
    }
}

fn recipe_for_memory_limit(memory_limit: &str) -> Recipe {
    match shape_for_memory_limit(memory_limit) {
        WorkloadShape::Small => Recipe::Tuned,
        WorkloadShape::Standard => Recipe::Standard,
    }
}

/// Read an app's stored recipe. `None` when the app row does not exist.
pub(crate) async fn load_stored_recipe<'e, E>(
    executor: E,
    app_id: Uuid,
) -> Result<Option<StoredRecipe>, sqlx::Error>
where
    E: sqlx::PgExecutor<'e>,
{
    let row: Option<(Option<String>, String, bool, Option<String>)> = sqlx::query_as(
        "SELECT app.workload_recipe,
                app.storage_profile,
                EXISTS (
                    SELECT 1
                      FROM deployments AS deployment
                     WHERE deployment.app_id = app.id
                       AND (deployment.status <> 'failed'::deploy_status_enum
                            OR deployment.manifest_hash IS NOT NULL)
                ),
                resources.memory_limit
           FROM apps AS app
           LEFT JOIN app_resources AS resources ON resources.app_id = app.id
          WHERE app.id = $1",
    )
    .bind(app_id)
    .fetch_optional(executor)
    .await?;
    let Some((recorded, storage_profile, has_rendered, memory_limit)) = row else {
        return Ok(None);
    };
    let decode = |column: &'static str, detail: String| {
        sqlx::Error::Decode(format!("apps.{column}: {detail}").into())
    };
    Ok(Some(StoredRecipe {
        recorded: recorded
            .map(|value| value.parse::<Recipe>())
            .transpose()
            .map_err(|detail| decode("workload_recipe", detail))?,
        storage_profile: storage_profile
            .parse::<InitMemoryProfile>()
            .map_err(|detail| decode("storage_profile", detail))?,
        has_rendered,
        persisted_shape: memory_limit
            .as_deref()
            .map_or(Recipe::Standard, recipe_for_memory_limit),
    }))
}

/// What the caller holds about the class.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ClassRequest<'a> {
    /// A class that cannot change any more: a signed descriptor, or the
    /// draft of a client that does not follow CAP's answer.
    Fixed(&'a str),
    /// The draft of a client that signs whatever class CAP answers.
    Negotiable,
    /// No signed artifacts at all.
    Unsigned,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct RecipeRequest<'a> {
    pub image_bound_bytes: u64,
    pub stored: StoredRecipe,
    /// The memory limit this deployment would run with.
    pub memory_limit: &'a str,
    pub profile: WorkloadSecurityProfile,
    /// The class the standard recipe renders with.
    pub default_class: &'a str,
    pub class: ClassRequest<'a>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ResolvedRecipe {
    pub recipe: Recipe,
    pub render: RenderInputs,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RecipeRefusal {
    /// A standard app asked for a memory limit below 512Mi.
    DownsizeUnsupported,
    /// The tuned recipe is the only one that fits, and the workload has a
    /// writable root.
    RequiresReadOnlyRoot,
    /// The small RuntimeClass is missing, carries another overhead, or could
    /// not be read. Never [`ShapeAdmission::Admitted`].
    SmallClass(ShapeAdmission),
    ImageTooLarge {
        compressed_bytes: u64,
        bound_bytes: u64,
    },
    ImageSizeUnreadable {
        status: Option<u16>,
    },
    ImageManifestUnsupported,
    /// The fixed class is not one this app accepts. `expected` is the class
    /// it does accept.
    ClassNotAccepted {
        expected: String,
    },
}

impl RecipeRefusal {
    /// Whether this is a cluster or registry read that failed in a way a
    /// retry can cure: the RuntimeClass list could not be read, or the
    /// registry did not answer (no HTTP status), timed out (408), throttled
    /// (429) or failed (5xx). Any other registry status is an answer: a
    /// repository that is private or missing cannot be sized, now or later.
    pub(crate) fn is_retryable_read(&self) -> bool {
        match self {
            Self::SmallClass(ShapeAdmission::RuntimeClassUnreadable { .. }) => true,
            Self::ImageSizeUnreadable { status } => {
                matches!(status, None | Some(408 | 429 | 500..=599))
            }
            _ => false,
        }
    }
}

/// The two external reads a decision may need. Each is made at most once,
/// and only when a row of the table asks for it.
pub(crate) trait RecipeProbes {
    /// Whether the cluster lists the small RuntimeClass with the overhead
    /// this build counts.
    fn small_class_admission(&self) -> impl Future<Output = ShapeAdmission> + Send;
    /// Summed compressed layer bytes of the image's linux/amd64 manifest.
    fn image_compressed_bytes(&self) -> impl Future<Output = Result<u64, ImageSizeError>> + Send;
}

fn has_read_only_root(profile: WorkloadSecurityProfile) -> bool {
    matches!(
        profile,
        WorkloadSecurityProfile::Restricted | WorkloadSecurityProfile::PlatformManagedSshRelay
    )
}

fn fixed_class_is(request: &RecipeRequest<'_>, accepted: &str) -> Result<(), RecipeRefusal> {
    match request.class {
        ClassRequest::Fixed(class) if class != accepted => Err(RecipeRefusal::ClassNotAccepted {
            expected: accepted.to_string(),
        }),
        _ => Ok(()),
    }
}

fn standard(request: &RecipeRequest<'_>) -> ResolvedRecipe {
    ResolvedRecipe {
        recipe: Recipe::Standard,
        render: RenderInputs::v1(
            Recipe::Standard,
            request.stored.render_storage_profile(),
            request.memory_limit,
            request.default_class,
        ),
    }
}

/// The tuned render, after the two reads it depends on.
async fn tuned<P: RecipeProbes>(
    request: &RecipeRequest<'_>,
    probes: &P,
) -> Result<ResolvedRecipe, RecipeRefusal> {
    match probes.small_class_admission().await {
        ShapeAdmission::Admitted => {}
        refused => return Err(RecipeRefusal::SmallClass(refused)),
    }
    let compressed_bytes = match probes.image_compressed_bytes().await {
        Ok(bytes) => bytes,
        Err(ImageSizeError::Unreadable { status }) => {
            return Err(RecipeRefusal::ImageSizeUnreadable { status });
        }
        Err(ImageSizeError::Unsupported) => return Err(RecipeRefusal::ImageManifestUnsupported),
    };
    if compressed_bytes > request.image_bound_bytes {
        return Err(RecipeRefusal::ImageTooLarge {
            compressed_bytes,
            bound_bytes: request.image_bound_bytes,
        });
    }
    let mut render = RenderInputs::v1(
        Recipe::Tuned,
        request.stored.render_storage_profile(),
        request.memory_limit,
        request.default_class,
    );
    render.inputs.image_compressed_bytes = Some(compressed_bytes);
    render.inputs.image_bound_bytes = Some(request.image_bound_bytes);
    Ok(ResolvedRecipe {
        recipe: Recipe::Tuned,
        render,
    })
}

/// Decide the recipe and the render inputs of one deployment. See the table
/// in the module doc. Nothing is written.
pub(crate) async fn resolve<P: RecipeProbes>(
    request: &RecipeRequest<'_>,
    probes: &P,
) -> Result<ResolvedRecipe, RecipeRefusal> {
    let below_standard_request =
        shape_for_memory_limit(request.memory_limit) == WorkloadShape::Small;
    let read_only_root = has_read_only_root(request.profile);
    match request.stored.recipe() {
        Some(Recipe::Standard) => {
            if below_standard_request {
                return Err(RecipeRefusal::DownsizeUnsupported);
            }
            fixed_class_is(request, request.default_class)?;
            Ok(standard(request))
        }
        Some(Recipe::Tuned) => {
            fixed_class_is(request, SMALL_RUNTIME_CLASS)?;
            // Below 512Mi an app that already has this recipe keeps
            // deploying whatever its root: it has no other class to go to.
            if !below_standard_request && !read_only_root {
                return Err(RecipeRefusal::RequiresReadOnlyRoot);
            }
            tuned(request, probes).await
        }
        None if below_standard_request => {
            fixed_class_is(request, SMALL_RUNTIME_CLASS)?;
            if !read_only_root {
                return Err(RecipeRefusal::RequiresReadOnlyRoot);
            }
            tuned(request, probes).await
        }
        None => match request.class {
            ClassRequest::Unsigned => Ok(standard(request)),
            ClassRequest::Fixed(class) if class == request.default_class => Ok(standard(request)),
            ClassRequest::Fixed(class) if class == SMALL_RUNTIME_CLASS && read_only_root => {
                // The small class was signed for an app that may also be
                // standard: it is accepted only while the app is eligible.
                // An app that is not eligible is told the class it does
                // accept. A read that a retry can cure says nothing about
                // eligibility, so it stays the retryable refusal it is: the
                // same signed deployment can be sent again.
                tuned(request, probes).await.map_err(|refusal| {
                    if refusal.is_retryable_read() {
                        refusal
                    } else {
                        RecipeRefusal::ClassNotAccepted {
                            expected: request.default_class.to_string(),
                        }
                    }
                })
            }
            ClassRequest::Fixed(_) => Err(RecipeRefusal::ClassNotAccepted {
                expected: request.default_class.to_string(),
            }),
            ClassRequest::Negotiable => {
                if !read_only_root {
                    return Ok(standard(request));
                }
                // The recipe decided here is fixed for the life of the app,
                // so it is not decided on a read that a retry can cure: the
                // caller is told to retry. Every outcome that is an answer
                // (the class is missing, the image is too large or cannot be
                // sized) leaves the app standard, which always works.
                match tuned(request, probes).await {
                    Ok(resolved) => Ok(resolved),
                    Err(refusal) if refusal.is_retryable_read() => Err(refusal),
                    Err(_) => Ok(standard(request)),
                }
            }
        },
    }
}

/// A future built and boxed inside the function that returns it. The route
/// handlers that decide a recipe are among the largest futures in the API,
/// and in a debug build each nesting level keeps a by-value copy of what it
/// awaits on the stack. Handing them a pointer keeps a decision, with its
/// cluster and registry reads, out of every one of those frames.
pub(crate) type Boxed<'a, T> = std::pin::Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Why a deployment's recipe could not be decided.
#[derive(Debug)]
pub(crate) enum DecisionError {
    Database,
    AppNotFound,
    Refused(RecipeRefusal),
}

/// What one deployment asks to have decided, against the live cluster and
/// registry.
pub(crate) struct LiveDecision<'a> {
    pub state: &'a crate::state::AppState,
    pub org_id: Uuid,
    /// `None` for an app whose row this deployment creates.
    pub app_id: Option<Uuid>,
    pub image_bound_bytes: u64,
    pub memory_limit: &'a str,
    pub profile: WorkloadSecurityProfile,
    pub class: ClassRequest<'a>,
    pub image_ref: &'a str,
    pub image_digest: &'a str,
}

/// Read the app's stored recipe and decide ([`resolve`]) for one deployment.
/// Returns what was stored when the decision was made, for
/// [`confirm_and_record`], next to the decision.
pub(crate) fn decide<'a>(
    decision: LiveDecision<'a>,
) -> Boxed<'a, Result<Box<(StoredRecipe, ResolvedRecipe)>, DecisionError>> {
    Box::pin(async move {
        let stored = match decision.app_id {
            None => StoredRecipe::NEW_APP,
            Some(app_id) => load_stored_recipe(&decision.state.db, app_id)
                .await
                .map_err(|_| DecisionError::Database)?
                .ok_or(DecisionError::AppNotFound)?,
        };
        let default_class = enclava_engine::manifest::cc_init_data::runtime_class();
        let resolved = resolve(
            &RecipeRequest {
                image_bound_bytes: decision.image_bound_bytes,
                stored,
                memory_limit: decision.memory_limit,
                profile: decision.profile,
                default_class: &default_class,
                class: decision.class,
            },
            &LiveProbes {
                state: decision.state,
                org_id: decision.org_id,
                image_ref: decision.image_ref,
                image_digest: decision.image_digest,
            },
        )
        .await
        .map_err(DecisionError::Refused)?;
        Ok(Box::new((stored, resolved)))
    })
}

/// The deployment's own image and cluster, read live.
pub(crate) struct LiveProbes<'a> {
    pub state: &'a crate::state::AppState,
    pub org_id: Uuid,
    pub image_ref: &'a str,
    pub image_digest: &'a str,
}

impl RecipeProbes for LiveProbes<'_> {
    async fn small_class_admission(&self) -> ShapeAdmission {
        crate::shape_admission::admit_small_runtime_class(&self.state.kube_client).await
    }

    async fn image_compressed_bytes(&self) -> Result<u64, ImageSizeError> {
        // Charged to the org like the deploy's own registry tunnels, not to
        // the shared anonymous budget (cap#266).
        let size = crate::image_size::compressed_layer_bytes(
            &self.state.cosign_egress,
            &crate::egress_proxy::org_egress_principal(&self.org_id),
            self.image_ref,
            self.image_digest,
        )
        .await;
        // The outcome and a status, nothing the registry said and nothing
        // that names the tenant's image.
        match size {
            Err(ImageSizeError::Unreadable { status }) => {
                tracing::warn!(http_status = ?status, "image manifest could not be read to size it")
            }
            Err(ImageSizeError::Unsupported) => {
                tracing::info!("image manifest cannot be sized for the tuned recipe")
            }
            Ok(_) => {}
        }
        size
    }
}

fn validation_refusal(
    reason: &'static str,
    detail: String,
) -> (StatusCode, Json<serde_json::Value>) {
    (
        StatusCode::UNPROCESSABLE_ENTITY,
        Json(serde_json::json!({
            "error": crate::shape_admission::VALIDATION_CODE,
            "detail": detail,
            "reason": reason,
        })),
    )
}

fn mebibytes(bytes: u64) -> String {
    format!("{:.1} MiB", bytes as f64 / (1024.0 * 1024.0))
}

/// The response for every refusal but [`RecipeRefusal::ClassNotAccepted`],
/// which the two callers answer differently (a preflight tells the client
/// what to do; a deploy reports a signed-artifact mismatch). `None` for that
/// variant.
pub(crate) fn refusal_response(
    refusal: &RecipeRefusal,
) -> Option<(StatusCode, Json<serde_json::Value>)> {
    Some(match refusal {
        RecipeRefusal::ClassNotAccepted { .. } => return None,
        RecipeRefusal::DownsizeUnsupported => (
            StatusCode::CONFLICT,
            Json(serde_json::json!({
                "error": "deploy_blocked",
                "reason": SMALL_SHAPE_DOWNSIZE_UNSUPPORTED,
                "message": format!(
                    "this app runs on the standard recipe, which needs a memory limit of \
                     {STANDARD_APP_MEMORY_REQUEST} or more; an app's recipe is fixed at its \
                     first deployment, so create a new app for a smaller limit"
                ),
            })),
        ),
        RecipeRefusal::RequiresReadOnlyRoot => validation_refusal(
            RECIPE_REQUIRES_READ_ONLY_ROOT,
            format!(
                "this deployment can only run on the RuntimeClass {SMALL_RUNTIME_CLASS}, which \
                 takes workloads with a read-only root filesystem; the rootful-sudo profile has \
                 a writable root"
            ),
        ),
        RecipeRefusal::SmallClass(admission) => {
            let (reason, detail) = match admission {
                ShapeAdmission::SmallRuntimeClassOverheadMismatch => (
                    crate::shape_admission::SMALL_RUNTIME_CLASS_OVERHEAD_MISMATCH,
                    format!(
                        "this deployment renders with the RuntimeClass {SMALL_RUNTIME_CLASS}, \
                         whose pod overhead on this cluster differs from the one the platform \
                         counts for it"
                    ),
                ),
                ShapeAdmission::RuntimeClassUnreadable { status } => (
                    crate::shape_admission::RUNTIME_CLASS_UNREADABLE,
                    format!(
                        "this deployment renders with the RuntimeClass {SMALL_RUNTIME_CLASS}, \
                         which could not be read from the cluster{}",
                        http_status_suffix(*status)
                    ),
                ),
                ShapeAdmission::SmallRuntimeClassUnavailable | ShapeAdmission::Admitted => (
                    crate::shape_admission::SMALL_RUNTIME_CLASS_UNAVAILABLE,
                    format!(
                        "this deployment renders with the RuntimeClass {SMALL_RUNTIME_CLASS}, \
                         which this cluster does not list"
                    ),
                ),
            };
            validation_refusal(reason, detail)
        }
        RecipeRefusal::ImageTooLarge {
            compressed_bytes,
            bound_bytes,
        } => validation_refusal(
            IMAGE_TOO_LARGE_FOR_RECIPE,
            format!(
                "the image's linux/amd64 layers are {compressed_bytes} bytes compressed ({}), \
                 above the {bound_bytes} bytes ({}) this app's recipe takes; use a smaller image",
                mebibytes(*compressed_bytes),
                mebibytes(*bound_bytes)
            ),
        ),
        RecipeRefusal::ImageSizeUnreadable { status } => validation_refusal(
            IMAGE_SIZE_UNREADABLE,
            if refusal.is_retryable_read() {
                format!(
                    "the image's registry manifest could not be read to check its size{}; \
                     retry the deployment",
                    http_status_suffix(*status)
                )
            } else {
                // The registry answered, and a retry gets the same answer.
                format!(
                    "the image's registry refused the read of its manifest{}, so its size \
                     cannot be checked; this app's recipe takes only an image the platform can \
                     size",
                    http_status_suffix(*status)
                )
            },
        ),
        RecipeRefusal::ImageManifestUnsupported => validation_refusal(
            IMAGE_MANIFEST_UNSUPPORTED,
            "the image has no linux/amd64 image manifest whose size can be checked".to_string(),
        ),
    })
}

fn http_status_suffix(status: Option<u16>) -> String {
    status
        .map(|status| format!(" (HTTP {status})"))
        .unwrap_or_default()
}

/// The preflight's answer to a client that cannot follow CAP's class: it
/// drafted a class this app does not accept, and only a newer CLI can sign
/// the one it does.
pub(crate) fn legacy_client_class_refusal(expected: &str) -> (StatusCode, Json<serde_json::Value>) {
    validation_refusal(
        RUNTIME_CLASS_MISMATCH,
        format!(
            "this app runs on the RuntimeClass {expected}, which this version of the enclava \
             CLI cannot sign for; upgrade the CLI and deploy again"
        ),
    )
}

/// Whether a generated agent policy can start the pod `render` describes. A
/// signing service that still decides the baseline annotation from the
/// memory limit leaves it out of a tuned pod's policy at 512Mi and up, and
/// Kata then refuses the pod. Caught here, before the running pod is
/// replaced.
pub(crate) fn policy_covers_render(policy_text: &str, render: &RenderInputs) -> bool {
    render.vm_baseline_mib.is_none() || policy_text.contains(BASELINE_MEMORY_ANNOTATION)
}

pub(crate) fn signing_service_outdated_refusal() -> (StatusCode, Json<serde_json::Value>) {
    validation_refusal(
        SIGNING_SERVICE_OUTDATED,
        format!(
            "the platform's policy signing service returned a policy without the \
             {BASELINE_MEMORY_ANNOTATION} annotation this deployment's RuntimeClass needs; the \
             signing service must be updated before this app can deploy"
        ),
    )
}

/// Inside the acceptance transaction, under the app deployment lane: confirm
/// the stored recipe is still what the decision was made on, then write the
/// decision for an app that has none recorded. Returns `false` when it
/// changed in between; the caller answers a retryable conflict.
///
/// The storage profile becomes `pbkdf2` only for an app that has never
/// rendered a workload: its volumes do not exist yet.
pub(crate) fn confirm_and_record<'a>(
    tx: &'a mut sqlx::Transaction<'_, sqlx::Postgres>,
    app_id: Uuid,
    seen: &'a StoredRecipe,
    resolved: &'a ResolvedRecipe,
) -> Boxed<'a, Result<bool, sqlx::Error>> {
    Box::pin(async move {
        let Some(current) = load_stored_recipe(&mut **tx, app_id).await? else {
            return Ok(false);
        };
        if current.recorded != seen.recorded
            || current.storage_profile != seen.storage_profile
            || current.has_rendered != seen.has_rendered
        {
            return Ok(false);
        }
        if current.recorded.is_none() {
            sqlx::query(
                "UPDATE apps
                    SET workload_recipe = $2,
                        storage_profile = $3
                  WHERE id = $1
                    AND workload_recipe IS NULL",
            )
            .bind(app_id)
            .bind(resolved.recipe.as_str())
            .bind(current.render_storage_profile().as_str())
            .execute(&mut **tx)
            .await?;
        }
        Ok(true)
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    pub(crate) const BOUND: u64 = 52_428_800;
    const DEFAULT: &str = "kata-qemu-snp";
    const SMALL: &str = SMALL_RUNTIME_CLASS;

    /// Scripted answers that count how often each read was made.
    pub(crate) struct CountingProbes {
        pub admission: ShapeAdmission,
        pub image: Result<u64, ImageSizeError>,
        pub admission_calls: AtomicUsize,
        pub image_calls: AtomicUsize,
    }

    impl CountingProbes {
        pub(crate) fn new(admission: ShapeAdmission, image: Result<u64, ImageSizeError>) -> Self {
            Self {
                admission,
                image,
                admission_calls: AtomicUsize::new(0),
                image_calls: AtomicUsize::new(0),
            }
        }

        fn eligible() -> Self {
            Self::new(ShapeAdmission::Admitted, Ok(43_264_811))
        }

        fn calls(&self) -> (usize, usize) {
            (
                self.admission_calls.load(Ordering::SeqCst),
                self.image_calls.load(Ordering::SeqCst),
            )
        }
    }

    impl RecipeProbes for CountingProbes {
        async fn small_class_admission(&self) -> ShapeAdmission {
            self.admission_calls.fetch_add(1, Ordering::SeqCst);
            self.admission
        }

        async fn image_compressed_bytes(&self) -> Result<u64, ImageSizeError> {
            self.image_calls.fetch_add(1, Ordering::SeqCst);
            self.image
        }
    }

    fn stored(recorded: Option<Recipe>) -> StoredRecipe {
        StoredRecipe {
            recorded,
            storage_profile: InitMemoryProfile::Unknown,
            has_rendered: recorded.is_some(),
            persisted_shape: Recipe::Standard,
        }
    }

    fn request<'a>(
        stored: StoredRecipe,
        memory_limit: &'a str,
        profile: WorkloadSecurityProfile,
        class: ClassRequest<'a>,
    ) -> RecipeRequest<'a> {
        RecipeRequest {
            image_bound_bytes: BOUND,
            stored,
            memory_limit,
            profile,
            default_class: DEFAULT,
            class,
        }
    }

    const RESTRICTED: WorkloadSecurityProfile = WorkloadSecurityProfile::Restricted;
    const SSH_RELAY: WorkloadSecurityProfile = WorkloadSecurityProfile::PlatformManagedSshRelay;
    const ROOTFUL: WorkloadSecurityProfile = WorkloadSecurityProfile::RootfulSudo;

    fn mismatch(expected: &str) -> RecipeRefusal {
        RecipeRefusal::ClassNotAccepted {
            expected: expected.to_string(),
        }
    }

    #[test]
    fn the_gate_is_off_unless_it_carries_a_positive_byte_count() {
        let bytes = |value| tuned_recipe_image_bound_from(value).map(std::num::NonZeroU32::get);
        assert_eq!(bytes(None), None);
        assert_eq!(bytes(Some("")), None);
        assert_eq!(bytes(Some("0")), None);
        assert_eq!(bytes(Some("true")), None);
        assert_eq!(bytes(Some("50Mi")), None);
        assert_eq!(bytes(Some("-1")), None);
        assert_eq!(bytes(Some("52428800")), Some(52_428_800));
        assert_eq!(bytes(Some(" 52428800\n")), Some(52_428_800));
        // The largest bound the setting takes; anything above leaves
        // recipes off rather than silently meaning something else.
        assert_eq!(bytes(Some("4294967295")), Some(u32::MAX));
        assert_eq!(bytes(Some("4294967296")), None);
    }

    /// Row 1 and row 2: a standard app.
    #[tokio::test]
    async fn standard_recipe_makes_no_kube_or_registry_call() {
        let app = stored(Some(Recipe::Standard));
        for (class, expected) in [
            (ClassRequest::Fixed(DEFAULT), Ok(())),
            (ClassRequest::Negotiable, Ok(())),
            (ClassRequest::Unsigned, Ok(())),
            (ClassRequest::Fixed(SMALL), Err(mismatch(DEFAULT))),
        ] {
            for memory in ["512Mi", "1Gi", "8Gi"] {
                for profile in [RESTRICTED, SSH_RELAY, ROOTFUL] {
                    let probes = CountingProbes::eligible();
                    let resolved = resolve(&request(app, memory, profile, class), &probes).await;
                    assert_eq!(probes.calls(), (0, 0), "{class:?} {memory}");
                    match (&expected, resolved) {
                        (Ok(()), Ok(resolved)) => {
                            assert_eq!(resolved.recipe, Recipe::Standard);
                            assert_eq!(
                                resolved.render,
                                RenderInputs::v1(
                                    Recipe::Standard,
                                    InitMemoryProfile::Unknown,
                                    memory,
                                    DEFAULT
                                )
                            );
                        }
                        (Err(expected), Err(refusal)) => assert_eq!(&refusal, expected),
                        (expected, resolved) => panic!("{class:?}: {expected:?} vs {resolved:?}"),
                    }
                }
            }
        }

        // Below 512Mi a standard app is refused, whatever was signed.
        for class in [
            ClassRequest::Fixed(SMALL),
            ClassRequest::Fixed(DEFAULT),
            ClassRequest::Negotiable,
            ClassRequest::Unsigned,
        ] {
            let probes = CountingProbes::eligible();
            assert_eq!(
                resolve(&request(app, "256Mi", RESTRICTED, class), &probes).await,
                Err(RecipeRefusal::DownsizeUnsupported)
            );
            assert_eq!(probes.calls(), (0, 0));
        }
    }

    /// Row 3: a tuned app, at any size.
    #[tokio::test]
    async fn tuned_recipe_takes_the_small_class_and_checks_class_and_image() {
        let app = stored(Some(Recipe::Tuned));
        for memory in ["256Mi", "1Gi", "2Gi"] {
            for class in [ClassRequest::Fixed(SMALL), ClassRequest::Negotiable] {
                let probes = CountingProbes::eligible();
                let resolved = resolve(&request(app, memory, RESTRICTED, class), &probes)
                    .await
                    .expect("tuned app resolves");
                assert_eq!(probes.calls(), (1, 1));
                assert_eq!(resolved.recipe, Recipe::Tuned);
                let mut expected =
                    RenderInputs::v1(Recipe::Tuned, InitMemoryProfile::Unknown, memory, DEFAULT);
                expected.inputs.image_compressed_bytes = Some(43_264_811);
                expected.inputs.image_bound_bytes = Some(BOUND);
                assert_eq!(resolved.render, expected);
                assert_eq!(resolved.render.runtime_class, SMALL);
                // An existing app's volumes may carry an Argon2id key slot.
                assert_eq!(resolved.render.init_memory.1, "768Mi");
            }
        }

        // A class other than the small one is refused before any read.
        let probes = CountingProbes::eligible();
        assert_eq!(
            resolve(
                &request(app, "1Gi", RESTRICTED, ClassRequest::Fixed(DEFAULT)),
                &probes
            )
            .await,
            Err(mismatch(SMALL))
        );
        assert_eq!(probes.calls(), (0, 0));

        // A writable root: refused at 512Mi and up, kept below it.
        let probes = CountingProbes::eligible();
        assert_eq!(
            resolve(
                &request(app, "1Gi", ROOTFUL, ClassRequest::Fixed(SMALL)),
                &probes
            )
            .await,
            Err(RecipeRefusal::RequiresReadOnlyRoot)
        );
        assert_eq!(probes.calls(), (0, 0));
        let probes = CountingProbes::eligible();
        assert!(
            resolve(
                &request(app, "256Mi", ROOTFUL, ClassRequest::Fixed(SMALL)),
                &probes
            )
            .await
            .is_ok()
        );

        // Each failed read is its own refusal, and the image is not read
        // when the class is not admitted.
        for (admission, image, expected, calls) in [
            (
                ShapeAdmission::SmallRuntimeClassUnavailable,
                Ok(1),
                RecipeRefusal::SmallClass(ShapeAdmission::SmallRuntimeClassUnavailable),
                (1, 0),
            ),
            (
                ShapeAdmission::SmallRuntimeClassOverheadMismatch,
                Ok(1),
                RecipeRefusal::SmallClass(ShapeAdmission::SmallRuntimeClassOverheadMismatch),
                (1, 0),
            ),
            (
                ShapeAdmission::RuntimeClassUnreadable { status: Some(503) },
                Ok(1),
                RecipeRefusal::SmallClass(ShapeAdmission::RuntimeClassUnreadable {
                    status: Some(503),
                }),
                (1, 0),
            ),
            (
                ShapeAdmission::Admitted,
                Ok(BOUND + 1),
                RecipeRefusal::ImageTooLarge {
                    compressed_bytes: BOUND + 1,
                    bound_bytes: BOUND,
                },
                (1, 1),
            ),
            (
                ShapeAdmission::Admitted,
                Err(ImageSizeError::Unreadable { status: Some(429) }),
                RecipeRefusal::ImageSizeUnreadable { status: Some(429) },
                (1, 1),
            ),
            (
                ShapeAdmission::Admitted,
                Err(ImageSizeError::Unsupported),
                RecipeRefusal::ImageManifestUnsupported,
                (1, 1),
            ),
        ] {
            let probes = CountingProbes::new(admission, image);
            assert_eq!(
                resolve(
                    &request(app, "1Gi", RESTRICTED, ClassRequest::Fixed(SMALL)),
                    &probes
                )
                .await,
                Err(expected)
            );
            assert_eq!(probes.calls(), calls);
        }

        // Exactly at the bound is within it.
        let probes = CountingProbes::new(ShapeAdmission::Admitted, Ok(BOUND));
        assert!(
            resolve(
                &request(app, "1Gi", RESTRICTED, ClassRequest::Fixed(SMALL)),
                &probes
            )
            .await
            .is_ok()
        );
    }

    /// Row 4: an undecided app below 512Mi has only the small class.
    #[tokio::test]
    async fn undecided_app_below_512mi_becomes_tuned_or_is_refused() {
        let app = StoredRecipe::NEW_APP;
        for profile in [RESTRICTED, SSH_RELAY] {
            let probes = CountingProbes::eligible();
            let resolved = resolve(
                &request(app, "256Mi", profile, ClassRequest::Fixed(SMALL)),
                &probes,
            )
            .await
            .expect("new small app resolves");
            assert_eq!(probes.calls(), (1, 1));
            assert_eq!(resolved.recipe, Recipe::Tuned);
            // No volume exists yet: the fresh ones get the PBKDF2 key slot.
            assert_eq!(
                resolved.render.inputs.storage_profile,
                InitMemoryProfile::Pbkdf2
            );
            assert_eq!(resolved.render.init_memory.1, "128Mi");
        }

        // A writable root has no class to run on at this size.
        for class in [
            ClassRequest::Fixed(SMALL),
            ClassRequest::Negotiable,
            ClassRequest::Unsigned,
        ] {
            let probes = CountingProbes::eligible();
            assert_eq!(
                resolve(&request(app, "256Mi", ROOTFUL, class), &probes).await,
                Err(RecipeRefusal::RequiresReadOnlyRoot)
            );
            assert_eq!(probes.calls(), (0, 0));
        }

        let probes = CountingProbes::new(ShapeAdmission::Admitted, Ok(BOUND + 1));
        assert_eq!(
            resolve(
                &request(app, "256Mi", RESTRICTED, ClassRequest::Fixed(SMALL)),
                &probes
            )
            .await,
            Err(RecipeRefusal::ImageTooLarge {
                compressed_bytes: BOUND + 1,
                bound_bytes: BOUND
            })
        );
        let probes = CountingProbes::eligible();
        assert_eq!(
            resolve(
                &request(app, "256Mi", RESTRICTED, ClassRequest::Fixed(DEFAULT)),
                &probes
            )
            .await,
            Err(mismatch(SMALL))
        );
        assert_eq!(probes.calls(), (0, 0));
    }

    /// Row 5, signed for the default class: a released CLI's first deploy.
    #[tokio::test]
    async fn old_cli_first_deploy_at_1gi_is_standard_without_calls() {
        for profile in [RESTRICTED, SSH_RELAY, ROOTFUL] {
            for memory in ["512Mi", "1Gi", "2Gi"] {
                for class in [ClassRequest::Fixed(DEFAULT), ClassRequest::Unsigned] {
                    let probes = CountingProbes::eligible();
                    let resolved = resolve(
                        &request(StoredRecipe::NEW_APP, memory, profile, class),
                        &probes,
                    )
                    .await
                    .expect("default class is always accepted for a new app");
                    assert_eq!(probes.calls(), (0, 0), "{memory} {class:?}");
                    assert_eq!(resolved.recipe, Recipe::Standard);
                    assert_eq!(resolved.render.runtime_class, DEFAULT);
                    assert_eq!(
                        resolved.render,
                        RenderInputs::v1(
                            Recipe::Standard,
                            InitMemoryProfile::Pbkdf2,
                            memory,
                            DEFAULT
                        )
                    );
                }
            }
        }
    }

    /// Row 5, the small class: only while the app is eligible.
    #[tokio::test]
    async fn undecided_app_at_512mi_and_up_is_tuned_only_if_eligible() {
        let app = StoredRecipe::NEW_APP;

        // A client that follows the answer gets the small class when the
        // app is eligible, and the default class otherwise. It is never
        // refused: the default class always works for it.
        let probes = CountingProbes::eligible();
        let resolved = resolve(
            &request(app, "1Gi", RESTRICTED, ClassRequest::Negotiable),
            &probes,
        )
        .await
        .unwrap();
        assert_eq!(resolved.recipe, Recipe::Tuned);
        assert_eq!(resolved.render.runtime_class, SMALL);
        assert_eq!(resolved.render.app_memory_request, "1Gi");
        assert_eq!(resolved.render.init_memory.1, "128Mi");
        assert_eq!(probes.calls(), (1, 1));

        let probes = CountingProbes::eligible();
        let resolved = resolve(
            &request(app, "1Gi", ROOTFUL, ClassRequest::Negotiable),
            &probes,
        )
        .await
        .unwrap();
        assert_eq!(resolved.recipe, Recipe::Standard);
        assert_eq!(probes.calls(), (0, 0));

        // What the two reads return decides the rest. An outcome that is an
        // answer leaves the app standard (and a signed small class is told
        // the default one). A read that a retry can cure is a retryable
        // refusal either way: the recipe is fixed for the life of the app,
        // so it is not decided on a failure that may be gone in a minute.
        let class_unreadable = |status| ShapeAdmission::RuntimeClassUnreadable { status };
        let registry = |status| Err(ImageSizeError::Unreadable { status });
        for (admission, image, retryable) in [
            (ShapeAdmission::SmallRuntimeClassUnavailable, Ok(1), false),
            (
                ShapeAdmission::SmallRuntimeClassOverheadMismatch,
                Ok(1),
                false,
            ),
            (ShapeAdmission::Admitted, Ok(BOUND + 1), false),
            (
                ShapeAdmission::Admitted,
                Err(ImageSizeError::Unsupported),
                false,
            ),
            // A registry that answered: the repository is private or
            // missing, and cannot be sized now or later.
            (ShapeAdmission::Admitted, registry(Some(400)), false),
            (ShapeAdmission::Admitted, registry(Some(401)), false),
            (ShapeAdmission::Admitted, registry(Some(403)), false),
            (ShapeAdmission::Admitted, registry(Some(404)), false),
            (ShapeAdmission::Admitted, registry(Some(307)), false),
            // Reads a retry can cure.
            (class_unreadable(None), Ok(1), true),
            (class_unreadable(Some(503)), Ok(1), true),
            (class_unreadable(Some(403)), Ok(1), true),
            (ShapeAdmission::Admitted, registry(None), true),
            (ShapeAdmission::Admitted, registry(Some(408)), true),
            (ShapeAdmission::Admitted, registry(Some(429)), true),
            (ShapeAdmission::Admitted, registry(Some(500)), true),
            (ShapeAdmission::Admitted, registry(Some(503)), true),
            (ShapeAdmission::Admitted, registry(Some(599)), true),
        ] {
            let case = format!("{admission:?} {image:?}");
            let refusal = match (admission, image) {
                (ShapeAdmission::RuntimeClassUnreadable { .. }, _) => {
                    RecipeRefusal::SmallClass(admission)
                }
                (_, Err(ImageSizeError::Unreadable { status })) => {
                    RecipeRefusal::ImageSizeUnreadable { status }
                }
                _ => mismatch(DEFAULT),
            };
            assert_eq!(refusal.is_retryable_read(), retryable, "{case}");

            // A client that follows the answer.
            let probes = CountingProbes::new(admission, image);
            let resolved = resolve(
                &request(app, "1Gi", RESTRICTED, ClassRequest::Negotiable),
                &probes,
            )
            .await;
            if retryable {
                assert_eq!(resolved, Err(refusal.clone()), "{case}");
            } else {
                let resolved = resolved.expect("an answer leaves the app standard");
                assert_eq!(resolved.recipe, Recipe::Standard, "{case}");
                assert_eq!(resolved.render.runtime_class, DEFAULT, "{case}");
            }

            // The same app, with the small class already signed.
            let probes = CountingProbes::new(admission, image);
            assert_eq!(
                resolve(
                    &request(app, "1Gi", RESTRICTED, ClassRequest::Fixed(SMALL)),
                    &probes
                )
                .await,
                Err(if retryable {
                    refusal
                } else {
                    mismatch(DEFAULT)
                }),
                "{case}"
            );
        }

        // The retry rule is for the app whose recipe is being decided. Where
        // the tuned recipe is the only one (a tuned app, or a new app below
        // 512Mi), every failed read is a refusal, as before.
        for stored_app in [stored(Some(Recipe::Tuned)), StoredRecipe::NEW_APP] {
            let probes = CountingProbes::new(ShapeAdmission::Admitted, registry(Some(404)));
            assert_eq!(
                resolve(
                    &request(stored_app, "256Mi", RESTRICTED, ClassRequest::Negotiable),
                    &probes
                )
                .await,
                Err(RecipeRefusal::ImageSizeUnreadable { status: Some(404) })
            );
        }

        // Signed small and eligible: tuned.
        let probes = CountingProbes::eligible();
        let resolved = resolve(
            &request(app, "2Gi", SSH_RELAY, ClassRequest::Fixed(SMALL)),
            &probes,
        )
        .await
        .unwrap();
        assert_eq!(resolved.recipe, Recipe::Tuned);
        assert_eq!(probes.calls(), (1, 1));

        // Signed small with a writable root, or any third class: refused
        // without a read.
        for (profile, class) in [(ROOTFUL, SMALL), (RESTRICTED, "kata-qemu-coco-dev")] {
            let probes = CountingProbes::eligible();
            assert_eq!(
                resolve(
                    &request(app, "1Gi", profile, ClassRequest::Fixed(class)),
                    &probes
                )
                .await,
                Err(mismatch(DEFAULT))
            );
            assert_eq!(probes.calls(), (0, 0));
        }
    }

    /// An app that has rendered a workload and has no recorded recipe (any
    /// app from before recipes were turned on) is held to the shape of its
    /// persisted limit, and keeps the conservative storage profile.
    #[tokio::test]
    async fn rendered_app_without_a_recorded_recipe_follows_its_persisted_limit() {
        let straggler = |persisted_shape| StoredRecipe {
            recorded: None,
            storage_profile: InitMemoryProfile::Unknown,
            has_rendered: true,
            persisted_shape,
        };
        assert_eq!(straggler(Recipe::Standard).recipe(), Some(Recipe::Standard));
        assert_eq!(straggler(Recipe::Tuned).recipe(), Some(Recipe::Tuned));
        assert_eq!(StoredRecipe::NEW_APP.recipe(), None);
        assert_eq!(recipe_for_memory_limit("511Mi"), Recipe::Tuned);
        assert_eq!(recipe_for_memory_limit("512Mi"), Recipe::Standard);

        let probes = CountingProbes::eligible();
        assert_eq!(
            resolve(
                &request(
                    straggler(Recipe::Standard),
                    "256Mi",
                    RESTRICTED,
                    ClassRequest::Fixed(SMALL)
                ),
                &probes
            )
            .await,
            Err(RecipeRefusal::DownsizeUnsupported)
        );
        let resolved = resolve(
            &request(
                straggler(Recipe::Tuned),
                "256Mi",
                RESTRICTED,
                ClassRequest::Fixed(SMALL),
            ),
            &probes,
        )
        .await
        .unwrap();
        assert_eq!(
            resolved.render.inputs.storage_profile,
            InitMemoryProfile::Unknown
        );
        assert_eq!(resolved.render.init_memory.1, "768Mi");
    }

    fn body(response: (StatusCode, Json<serde_json::Value>)) -> (StatusCode, serde_json::Value) {
        (response.0, response.1.0)
    }

    /// The refusals as clients and the hosted relay see them: the status,
    /// the carrier code and the `reason` literal are the contract.
    #[test]
    fn refusals_answer_with_their_status_code_and_reason() {
        let reason_of = |refusal: RecipeRefusal| {
            let (status, body) = body(refusal_response(&refusal).expect("has a response"));
            (
                status.as_u16(),
                body["error"].as_str().unwrap().to_string(),
                body["reason"].as_str().unwrap().to_string(),
            )
        };
        let validation = |reason: &str| {
            (
                422,
                "deployment_validation_error".to_string(),
                reason.to_string(),
            )
        };
        assert_eq!(
            reason_of(RecipeRefusal::DownsizeUnsupported),
            (
                409,
                "deploy_blocked".to_string(),
                "small_shape_downsize_unsupported".to_string()
            )
        );
        assert_eq!(
            reason_of(RecipeRefusal::RequiresReadOnlyRoot),
            validation("recipe_requires_read_only_root")
        );
        assert_eq!(
            reason_of(RecipeRefusal::SmallClass(
                ShapeAdmission::SmallRuntimeClassUnavailable
            )),
            validation("small_runtime_class_unavailable")
        );
        assert_eq!(
            reason_of(RecipeRefusal::SmallClass(
                ShapeAdmission::SmallRuntimeClassOverheadMismatch
            )),
            validation("small_runtime_class_overhead_mismatch")
        );
        assert_eq!(
            reason_of(RecipeRefusal::SmallClass(
                ShapeAdmission::RuntimeClassUnreadable { status: Some(503) }
            )),
            validation("runtime_class_unreadable")
        );
        assert_eq!(
            reason_of(RecipeRefusal::ImageSizeUnreadable { status: None }),
            validation("image_size_unreadable")
        );
        assert_eq!(
            reason_of(RecipeRefusal::ImageManifestUnsupported),
            validation("image_manifest_unsupported")
        );
        assert!(refusal_response(&mismatch(DEFAULT)).is_none());

        // The oversize refusal names both sizes.
        let (status, too_large) = body(
            refusal_response(&RecipeRefusal::ImageTooLarge {
                compressed_bytes: 104_857_600,
                bound_bytes: BOUND,
            })
            .unwrap(),
        );
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(too_large["reason"], "image_too_large_for_recipe");
        assert_eq!(
            too_large["detail"],
            "the image's linux/amd64 layers are 104857600 bytes compressed (100.0 MiB), above \
             the 52428800 bytes (50.0 MiB) this app's recipe takes; use a smaller image"
        );

        // A registry failure carries a fixed sentence and a status only.
        let (_, unreadable) = body(
            refusal_response(&RecipeRefusal::ImageSizeUnreadable { status: Some(429) }).unwrap(),
        );
        assert_eq!(
            unreadable["detail"],
            "the image's registry manifest could not be read to check its size (HTTP 429); \
             retry the deployment"
        );
        // Where the registry answered and a retry gets the same answer, the
        // sentence does not ask for one.
        let (status, refused) = body(
            refusal_response(&RecipeRefusal::ImageSizeUnreadable { status: Some(401) }).unwrap(),
        );
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(refused["reason"], "image_size_unreadable");
        assert_eq!(
            refused["detail"],
            "the image's registry refused the read of its manifest (HTTP 401), so its size \
             cannot be checked; this app's recipe takes only an image the platform can size"
        );
    }

    /// CLIs released before class resolution match nothing in this answer;
    /// people read it. The sentence is pinned because it is the only
    /// instruction such a user gets.
    #[test]
    fn legacy_client_on_a_tuned_app_gets_the_upgrade_sentence() {
        let (status, refusal) = body(legacy_client_class_refusal(SMALL));
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(refusal["error"], "deployment_validation_error");
        assert_eq!(refusal["reason"], "runtime_class_mismatch");
        assert_eq!(
            refusal["detail"],
            "this app runs on the RuntimeClass kata-qemu-snp-small, which this version of the \
             enclava CLI cannot sign for; upgrade the CLI and deploy again"
        );
    }

    #[test]
    fn policy_without_the_baseline_key_is_refused() {
        let tuned = RenderInputs::v1(Recipe::Tuned, InitMemoryProfile::Pbkdf2, "1Gi", DEFAULT);
        let standard =
            RenderInputs::v1(Recipe::Standard, InitMemoryProfile::Pbkdf2, "1Gi", DEFAULT);
        let with_key = r#"policy_data := {"sandbox": {"annotations": {"io.katacontainers.config.hypervisor.default_memory": "704"}}}"#;
        let without_key = r#"policy_data := {"sandbox": {"annotations": {"io.katacontainers.config.hypervisor.default_vcpus": "1.5"}}}"#;
        assert!(policy_covers_render(with_key, &tuned));
        assert!(!policy_covers_render(without_key, &tuned));
        // A standard pod renders no baseline annotation, so needs no key.
        assert!(policy_covers_render(without_key, &standard));
        assert!(policy_covers_render(with_key, &standard));

        let (status, refusal) = body(signing_service_outdated_refusal());
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(refusal["error"], "deployment_validation_error");
        assert_eq!(refusal["reason"], "signing_service_outdated");
    }
}
