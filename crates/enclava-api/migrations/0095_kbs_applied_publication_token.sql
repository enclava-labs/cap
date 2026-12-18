-- cap#439 route O2: durable record of the publication token under which the
-- applied generation was proven (pod-template roll completed, or the live
-- policy-reload fence observed the body being re-read and accepted).
--
-- The idle-pass shortcut in the signed-policy reconciler requires the live
-- ConfigMap's publication token to still match this value: a same-generation
-- repair (an externally overwritten ConfigMap restored by CAP) mints a fresh
-- token, and treating the pre-repair applied record as proof for it would
-- skip Trustee convergence while an image without the reload task keeps
-- serving the overwritten body.
ALTER TABLE kbs_signed_policy_reconciliation
    ADD COLUMN IF NOT EXISTS applied_publication_token text;
