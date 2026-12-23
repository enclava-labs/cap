-- The pod shape becomes a stored property of the app instead of something
-- re-derived from its memory limit at every deploy.
--
-- workload_recipe: how the app's pod is sized. NULL means undecided: the app
-- has not rendered a workload yet, and its first accepted deployment decides.
--   standard  the deployment-default RuntimeClass and its 4Gi/1 overhead
--   tuned     the small RuntimeClass with its 704Mi baseline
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
-- Neither column is read by this release's render path: deployments keep
-- deriving their shape from the memory limit until an API is configured to
-- record render inputs. Neither column is part of the `App` row that is
-- serialized into deployment job payloads, so adding them changes no stored
-- or hashed payload. The only `apps` triggers watch the signer columns
-- (0067, 0068); writing these columns fires none and does not move
-- `updated_at`.
ALTER TABLE apps
    ADD COLUMN workload_recipe text
        CHECK (workload_recipe IS NULL OR workload_recipe IN ('standard', 'tuned')),
    ADD COLUMN storage_profile text NOT NULL DEFAULT 'unknown'
        CHECK (storage_profile IN ('unknown', 'pbkdf2'));

-- Backfill: an app that has rendered a workload keeps the shape it renders
-- today, which is the engine's rule on its persisted memory limit: below
-- 512Mi is the small shape (tuned), anything else standard. The comparison is
-- done in double precision on purpose: it is the engine's own arithmetic
-- (`shape_for_memory_limit` parses to f64 and multiplies by the unit), so the
-- two agree on every limit the API admits. A limit outside that grammar
-- renders the standard shape in the engine, and is standard here.
--
-- "Has rendered a workload" is the predicate the deploy path already uses for
-- an app's first rendered deployment: any deployment that did not fail, or
-- that failed after its manifest was rendered.
UPDATE apps a
   SET workload_recipe = CASE
           WHEN r.memory_limit ~ '^[0-9]+(\.[0-9]+)?(Mi|MiB)$'
            AND regexp_replace(r.memory_limit, '(Mi|MiB)$', '')::double precision < 512
               THEN 'tuned'
           WHEN r.memory_limit ~ '^[0-9]+(\.[0-9]+)?(Gi|GiB)$'
            AND regexp_replace(r.memory_limit, '(Gi|GiB)$', '')::double precision * 1024 < 512
               THEN 'tuned'
           WHEN r.memory_limit ~ '^[0-9]+(\.[0-9]+)?(Ti|TiB)$'
            AND regexp_replace(r.memory_limit, '(Ti|TiB)$', '')::double precision * 1048576 < 512
               THEN 'tuned'
           ELSE 'standard'
       END
  FROM app_resources r
 WHERE r.app_id = a.id
   AND EXISTS (
           SELECT 1
             FROM deployments d
            WHERE d.app_id = a.id
              AND (d.status <> 'failed'::deploy_status_enum OR d.manifest_hash IS NOT NULL)
       );
