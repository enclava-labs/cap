-- cap#254: a successful create POST returns an exact UID, but a timed-out or
-- otherwise unresolved UID-pinned compensating DELETE used to only log that
-- UID. A mutating admission webhook can strip the creation stamp, and
-- failed-apply cleanup then correctly refuses to delete the unmarked object
-- by name. A crash loses the log. This table is the durable identity of that
-- object: kind, namespace/name, the POST-returned UID, and the failed
-- apply's deployment identity and generation.
--
-- Reconciliation may DELETE only the recorded UID, with a UID + resourceVersion
-- precondition and orphan propagation. A same-named replacement or a
-- pre-existing adopted object is never deleted by name. Rows are not deletion
-- authority for anything except that UID.
--
-- D7 (same-generation adoption, tom-h 2026-12-06): the row carries THREE
-- facts from the failed create. mutation_generation is the SERVED generation
-- (the POST response's own annotation - an admission rewrite can raise it
-- above the requested generation); requested_generation is the generation the
-- failed apply's lease acquired; created_resource_version is the POST
-- response's resourceVersion. When the served generation exceeds the
-- requested one, a live object at exactly the served generation is deleted
-- ONLY when its live resourceVersion still equals created_resource_version -
-- the proof it is the unchanged failed create and not a later apply the
-- webhook stamped. Otherwise the row stays unresolved with
-- 'adoption_ambiguous_same_generation' in last_error: fail-closed, never a
-- delete on generation alone.
-- No foreign key: dropping an app or deployment row must not drop the
-- obligation while the object may still exist. UIDs are cluster-unique.
CREATE TABLE unresolved_post_create_compensations (
    id BIGSERIAL PRIMARY KEY,
    app_id UUID NOT NULL,
    deployment_id UUID NOT NULL,
    kind TEXT NOT NULL,
    namespace TEXT,
    name TEXT NOT NULL,
    uid TEXT NOT NULL,
    mutation_generation BIGINT NOT NULL,
    requested_generation BIGINT NOT NULL,
    created_resource_version TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    resolved_at TIMESTAMPTZ,
    resolve_reason TEXT,
    attempt_count INTEGER NOT NULL DEFAULT 0,
    next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    last_error TEXT,
    CONSTRAINT unresolved_post_create_compensations_uid_key UNIQUE (uid),
    CONSTRAINT unresolved_post_create_compensations_uid_nonempty CHECK (uid <> ''),
    CONSTRAINT unresolved_post_create_compensations_name_nonempty CHECK (name <> ''),
    CONSTRAINT unresolved_post_create_compensations_resolve_reason_check
        CHECK (
            resolve_reason IS NULL
            OR resolve_reason IN (
                'absent',
                'deleted',
                'stale_replacement',
                'later_generation'
            )
        )
);

CREATE INDEX unresolved_post_create_compensations_due_idx
    ON unresolved_post_create_compensations (next_attempt_at)
    WHERE resolved_at IS NULL;
