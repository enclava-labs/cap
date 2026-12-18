-- cap#379 (hybrid, TOFU): the TEE chip_id pin for unlock-mode transitions.
-- The first attested transition pins the reporting chip; a later transition
-- on a different chip is refused until an owner clears the pin. Starts
-- empty: existing apps pin on their next attested contact (NULL = no pin).
CREATE TABLE app_tee_chip_pins (
    app_id uuid PRIMARY KEY REFERENCES apps(id) ON DELETE CASCADE,
    chip_id bytea NOT NULL CHECK (octet_length(chip_id) = 64),
    pinned_at timestamptz NOT NULL DEFAULT now(),
    last_seen_at timestamptz NOT NULL DEFAULT now()
);
