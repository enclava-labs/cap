-- The pod shape becomes a stored property of the app instead of something
-- re-derived from its memory limit at every deploy.
--
-- workload_recipe: how the app's pod is sized.
--   standard  the deployment-default RuntimeClass and its 4Gi/1 overhead
--   tuned     the small RuntimeClass with its 704Mi baseline
-- NULL means no recipe has been recorded. Only a deployment accepted by an
-- API that is configured to record render inputs writes it, once, and it
-- never changes afterwards.
--
-- storage_profile: what is known about the key slots of the app's volumes,
-- which decides how much memory enclava-init needs to open them.
--   unknown  a volume may carry a 256-MiB Argon2id key slot: the 768Mi
--            enclava-init. Every existing app, because the key slot is not
--            visible outside the TEE.
--   pbkdf2   every volume was formatted with the PBKDF2 key slot. Written
--            only at the first accepted deployment of an app that never
--            rendered a workload.
--
-- Nothing is backfilled, on purpose. An existing app keeps deriving its
-- shape from its memory limit for as long as recipes are off, and that limit
-- can cross 512Mi in either direction in the meantime. A recipe copied from
-- the limit at migration time would be stale by the time it is first read.
-- An app without a recorded recipe is instead held to the shape of the
-- memory limit it has when its first recording deployment is accepted.
--
-- Neither column is read by this release's render path. Neither is part of
-- the `App` row that is serialized into deployment job payloads, so adding
-- them changes no stored or hashed payload. The only `apps` triggers watch
-- the signer columns (0067, 0068); writing these columns fires none and does
-- not move `updated_at`.
ALTER TABLE apps
    ADD COLUMN workload_recipe text
        CHECK (workload_recipe IS NULL OR workload_recipe IN ('standard', 'tuned')),
    ADD COLUMN storage_profile text NOT NULL DEFAULT 'unknown'
        CHECK (storage_profile IN ('unknown', 'pbkdf2'));
