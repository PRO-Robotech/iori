-- +goose Up
SET LOCAL ROLE iori_owner;

-- Existing row-level policy restricts these coordinates to the bound Environment.
GRANT SELECT (expected_policy_id, expected_policy_revision, expected_policy_digest,
    expected_assignment_generation, expected_controller, expected_revision,
    new_policy_id, new_policy_revision, new_policy_digest, successor_generation,
    assignment_operation_id, targets_digest) ON iori.trusted_build_transitions TO iori_runtime;

RESET ROLE;

-- +goose Down
SET LOCAL ROLE iori_owner;
REVOKE SELECT (expected_policy_id, expected_policy_revision, expected_policy_digest,
    expected_assignment_generation, expected_controller, expected_revision,
    new_policy_id, new_policy_revision, new_policy_digest, successor_generation,
    assignment_operation_id, targets_digest) ON iori.trusted_build_transitions FROM iori_runtime;
RESET ROLE;
