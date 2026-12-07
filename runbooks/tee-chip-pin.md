# TEE chip pin (unlock-mode transitions)

The first attested unlock-mode transition pins the reporting SNP chip
(`app_tee_chip_pins`): proof that the app's TEE lives on that physical
chip. A later attested transition on a different chip is refused with
`409 app_chip_pin_mismatch` until an owner clears the pin; the next
attested transition then re-pins.

- A pod restart on the same node needs nothing (same chip).
- A node drain/reschedule needs nothing (it never touches unlock mode).
- A deliberate unlock-mode transition on a new node (a moved or replaced
  machine): run `enclava tee-chip-pin clear --app <app>`, then retry the
  transition — the retry re-pins.

The refusal is `409 app_chip_pin_mismatch` with
`reason: "the app's pinned TEE chip changed; clear the pin to re-pin on
the next attested transition"`. Clearing the pin never sources a
chip_id: the owner only authorizes the next attested contact to pin.

Migrations: `0094_app_tee_chip_pins.sql` (starts empty — existing apps
pin on their next attested contact).
