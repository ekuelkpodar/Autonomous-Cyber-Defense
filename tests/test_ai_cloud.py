"""Cloud resource identifiers from operator-supplied listings: allow-listed fields, nothing fetched, an inventory and not coverage."""
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from packages.aigov import cloud
from packages.core.db import scalar

D = Path(__file__).parent.parent / "fixtures/synthetic/cloud"
AWS = json.loads((D / "aws_tagging.json").read_text())
AZURE = json.loads((D / "azure_resources.json").read_text())
GCP = (D / "gcp_assets.ndjson").read_text()
ACCOUNT = "000000000000"


def test_every_entry_is_read_rejected_with_a_reason_or_skipped_as_a_repeat():
    for fmt, doc in (("aws-tagging", AWS), ("azure-resources", AZURE), ("gcp-assets", GCP)):
        r = cloud.read(fmt, doc, owner_tag="owner")
        assert len(r["resources"]) + r["rejected_count"] + r["skipped_repeats"] == r["entries"], fmt
        assert r["rejected_count"] == len(r["rejected"]) == 1 and r["gap"], fmt
        # Only the allow-listed fields come out: no other tag value travels with a resource.
        assert all(set(x) == {"resource_id", "account_ref", "resource_type", "region", "owner", "provider"} for x in r["resources"])
        assert "must not keep" not in json.dumps(r)
    aws = {x["resource_id"].split(":", 5)[5]: x for x in cloud.read("aws-tagging", AWS, owner_tag="owner")["resources"]}
    assert aws["agent/FIXTUREAGENT1"] == {"resource_id": f"arn:aws:bedrock:eu-west-1:{ACCOUNT}:agent/FIXTUREAGENT1", "account_ref": ACCOUNT,
                                          "resource_type": "bedrock:agent", "region": "eu-west-1", "owner": "dispatch-team (synthetic)",
                                          "provider": "aws"}
    # An ARN that names no account or region keeps them empty; nothing is guessed.
    assert aws["fixture-route-data"]["account_ref"] == "" and aws["fixture-route-data"]["region"] is None
    assert aws["fixture-route-data"]["resource_type"] == "s3"
    assert cloud.read("aws-tagging", AWS)["skipped_repeats"] == 1
    # Without a named owner tag no owner is taken, whatever the tags say.
    assert all(x["owner"] is None for x in cloud.read("aws-tagging", AWS)["resources"])
    azure = cloud.read("azure-resources", {"value": AZURE}, owner_tag="owner")["resources"]
    assert [(x["account_ref"], x["resource_type"], x["region"], x["owner"]) for x in azure] == [
        ("00000000-0000-0000-0000-00000000f1c7", "Microsoft.CognitiveServices/accounts", "westeurope", "dispatch-team (synthetic)"),
        ("00000000-0000-0000-0000-00000000f1c7", "Microsoft.Storage/storageAccounts", "westeurope", None)]
    gcp = cloud.read("gcp-assets", [json.loads(line) for line in GCP.splitlines()], owner_tag="owner")["resources"]
    assert [(x["account_ref"], x["region"], x["owner"]) for x in gcp] == [
        ("projects/100000000001", "europe-west1", None), ("projects/100000000001", None, None), ("projects/100000000001", "europe-west1-b", None)]


def test_a_wrong_or_partial_file_is_refused_as_a_whole():
    for fmt, doc in (("aws-tagging", {"Resources": []}), ("aws-tagging", {**AWS, "PaginationToken": "more"}),
                     ("azure-resources", {"value": AZURE, "nextLink": "https://fixture.invalid/next"}), ("azure-resources", "text"),
                     ("gcp-assets", "{not json"), ("gcp-assets", {"assets": []}), ("other", [])):
        with pytest.raises(cloud.CloudExportError):
            cloud.read(fmt, doc)
    with pytest.raises(cloud.CloudExportError, match="more than"):
        cloud.read("azure-resources", [{}] * (cloud.MAX_ENTRIES + 1))


def _post(tenant, fmt, doc, when, role="analyst", **kw):
    return tenant.post("/ai/cloud/exports", {"format": fmt, "data_label": "synthetic", "exported_at": when.isoformat(), "document": doc,
                                             **kw}, role=role)


def test_listings_are_recorded_and_shown_as_an_inventory_with_its_age_and_gaps(tenant_a, tenant_b):
    tenant_a.seed()
    tenant_b.seed()
    empty = tenant_a.get("/ai/cloud").json()
    assert empty["accounts"] == [] and empty["totals"]["resources"] == 0 and "not coverage" in empty["note"]
    taken = datetime.now(UTC) - timedelta(days=3, hours=1)
    assert _post(tenant_a, "aws-tagging", AWS, taken, role="viewer").status_code == 403
    r = _post(tenant_a, "aws-tagging", AWS, taken, owner_tag="owner")
    assert r.status_code == 201, r.text
    out = r.json()
    assert out["recorded"] == 4 and out["rejected_count"] == 1 and out["skipped_repeats"] == 1 and out["accounts"] == ["", ACCOUNT]
    assert "resources" not in out and "never tagged" in out["gap"]
    assert _post(tenant_a, "azure-resources", AZURE, taken, owner_tag="owner").status_code == 201
    assert _post(tenant_a, "gcp-assets", GCP, taken).status_code == 201
    v = tenant_a.get("/ai/cloud", role="viewer").json()
    assert v["totals"] == {"accounts": 4, "resources": 9, "without_owner": 5, "type_on_ai_list": 4, "not_in_newest_export": 0}
    aws = next(a for a in v["accounts"] if a["provider"] == "aws" and a["account_ref"] == ACCOUNT)
    assert aws["resources"] == 3 and aws["newest_export_age_days"] == 3 and aws["data_label"] == "synthetic" and aws["type_on_ai_list"] == 2
    assert v["ai_type_rule"]["name"] == "type_prefix_on_maintainers_list" and "not how the resource is used" in v["ai_type_rule"]["note"]
    assert len(v["imports"]) == 3 and all(len(i["file_sha256"]) == 64 for i in v["imports"])
    listed = tenant_a.get("/ai/cloud/resources", params={"provider": "aws", "account": ACCOUNT}).json()["items"]
    assert {x["resource_type"] for x in listed} == {"bedrock:agent", "sagemaker:endpoint", "lambda:function"}
    with tenant_a.conn() as c:
        # No tag other than the named owner tag reaches the database, and the file itself is not kept.
        assert scalar(c, "SELECT count(*) FROM ai_cloud_resources WHERE owner LIKE '%must not keep%'") == 0
        assert scalar(c, "SELECT string_agg(column_name, ',') FROM information_schema.columns WHERE table_name = 'ai_cloud_imports' "
                         "AND column_name IN ('document', 'body', 'content')") is None
        assert scalar(c, "SELECT count(*) FROM audit_log WHERE action = 'ai.cloud.import'") == 3
        with pytest.raises(Exception, match="permission denied"), c.begin_nested():
            c.exec_driver_sql("UPDATE ai_cloud_imports SET recorded = 0")
        with pytest.raises(Exception, match="permission denied"), c.begin_nested():
            c.exec_driver_sql("DELETE FROM ai_cloud_resources")
    # Another tenant sees none of it.
    other = tenant_b.get("/ai/cloud").json()
    assert other["accounts"] == [] and tenant_b.get("/ai/cloud/resources").json()["items"] == []
    # Refusals record nothing.
    assert _post(tenant_a, "aws-tagging", {"ResourceTagMappingList": [{"ResourceARN": "x"}]}, taken).status_code == 422
    assert _post(tenant_a, "aws-tagging", AWS, datetime.now(UTC) + timedelta(days=1)).status_code == 422
    assert len(tenant_a.get("/ai/cloud").json()["imports"]) == 3


def test_a_resource_missing_from_a_later_export_is_kept_and_an_older_export_never_overwrites_a_newer_one(tenant_a):
    tenant_a.seed()
    old, new = datetime.now(UTC) - timedelta(days=10), datetime.now(UTC) - timedelta(days=1)
    assert _post(tenant_a, "aws-tagging", AWS, old, owner_tag="owner").status_code == 201
    later = {"ResourceTagMappingList": [e for e in AWS["ResourceTagMappingList"] if "sagemaker" not in e["ResourceARN"]
                                        and e["ResourceARN"].startswith("arn:")][:3]}
    later["ResourceTagMappingList"][0] = {**later["ResourceTagMappingList"][0], "Tags": [{"Key": "owner", "Value": "platform-team (synthetic)"}]}
    assert _post(tenant_a, "aws-tagging", later, new, owner_tag="owner").status_code == 201
    v = tenant_a.get("/ai/cloud").json()
    aws = next(a for a in v["accounts"] if a["account_ref"] == ACCOUNT)
    # The endpoint the later file did not list is still on record, and is said to be missing from the newest export.
    assert aws["resources"] == 3 and aws["not_in_newest_export"] == 1 and aws["newest_export_age_days"] == 1
    assert "may have been deleted, or the later export had a narrower scope" in v["note"]
    items = {x["resource_type"]: x for x in tenant_a.get("/ai/cloud/resources", params={"account": ACCOUNT}).json()["items"]}
    assert items["sagemaker:endpoint"]["not_in_newest_export"] is True and items["bedrock:agent"]["not_in_newest_export"] is False
    assert items["bedrock:agent"]["owner"] == "platform-team (synthetic)"
    # Importing the older file again does not move anything backwards.
    assert _post(tenant_a, "aws-tagging", AWS, old, owner_tag="owner").status_code == 201
    again = {x["resource_type"]: x for x in tenant_a.get("/ai/cloud/resources", params={"account": ACCOUNT}).json()["items"]}
    assert again["bedrock:agent"]["owner"] == "platform-team (synthetic)"
    assert again["bedrock:agent"]["last_exported_at"] == items["bedrock:agent"]["last_exported_at"]
    assert again["sagemaker:endpoint"]["not_in_newest_export"] is True
