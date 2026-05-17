# Schemas

These JSON Schemas publish the V1 artifact contract. The Python validator is the
authoritative implementation for V1 rule behavior, while these schemas define the
portable artifact shapes that other agents or tools can emit.

All V1 records share:

- `schema_version`
- `artifact_type`
- `id`
- `created_at`
- `provenance`
- `privacy_classification`

