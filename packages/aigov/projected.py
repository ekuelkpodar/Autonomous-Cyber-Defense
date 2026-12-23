"""SQL fragments the graph projection and the RDF mapping share for AI records, so both show the same thing.

Constants only: no caller input reaches them, and this module imports nothing.
"""
# A component's approval as the API derives it (``supply._derive``): "approved" only while the stated digest is the one
# that was approved. The digests are compared here and never projected.
COMPONENT_STATE = ("CASE WHEN approval_state = 'approved' AND (digest_sha256 IS NULL OR digest_sha256 IS DISTINCT FROM approved_digest) "
                   "THEN 'approval_outdated' ELSE approval_state END")
# What a listed cloud resource is called outside PostgreSQL: its type and the first characters of the digest of its
# identifier. No part of the identifier itself is shown: any segment of it can hold an account, a subscription or a
# project (a bucket named after its account, a project resource named by its project). The inventory view, which only
# people who may read the listing see, gives the full identifier next to the same digest. Needs ``ai_cloud_resources r``.
RESOURCE_LABEL = "r.resource_type || ' ' || left(r.resource_id_sha256, 12)"
