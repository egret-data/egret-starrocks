"""Write what the fake Ranger serves:
policies.py <servicedef.json> <tag-servicedef.json> <policies.json> <tags.json> [--probe [--version N] [--revoke loader]]

alice: SELECT everywhere, no mask or filter (control).
bob:   SELECT everywhere, MASK_NULL on demo.customers.phone and ice.sales.orders.email,
       row filters id = 1 on demo.customers and region = 'us' on ice.sales.orders.
eve:   nothing.
tina:  SELECT on demo.* and ice.sales.* by resource policy; her masks, row filter and deny come ONLY from tag
       policies (PII -> MASK_NULL on customers.phone and orders.email, EU_RESTRICTED -> row filter
       region = 'us' on orders, SECRET -> deny on customers.grade), served the way Ranger Admin serves a
       service linked to a tag service: a TagEnricher in the service def, a tagPolicies block and the tags
       on /service/tags/download.
svc:   IMPERSONATE on every user (the way egret's delegator queries as the user).
seeder: INSERT on ice.sales.orders only: stack.sh fills it, as root's row filter refuses rows it hides.
egret_audit: INSERT on the audit table only, the AuditLoader plugin's stream-load user.
merle: SELECT on demo.* and ice.sales.*, the mask and row filter bob has on orders, the same on ice.sales.m_tgt
       and demo.o_mask, the row filter only on ice.sales.m_rf, demo.o_pk and demo.o_dup, and INSERT, UPDATE and
       DELETE on those and on ice.sales.m_sink and demo.o_sink (merge_checks.py). alice may write them too.
mallory: bob's grant, mask and row filter on demo.customers, and she may create and fill tables, views and
       materialized views in demo: the write paths (CTAS, INSERT ... SELECT, views, materialized views) must
       not carry data past her policy.
root:  the orders row filter too. Root is still subject to row filters and masks, and Iceberg metadata
       collect jobs (plan_mode = distributed) read t$logical_iceberg_metadata as root, so this makes the
       "guard" check fail if patch 0001 ever stops exempting those jobs.

With no flag the output is exactly what run.sh's checks expect. The probe flags (probe.sh) add:
--probe        loader (INSERT on demo.s_target, r_target and pk_target, the row filter id = 1 on pk_target)
               and, on hive, jdbc and paimon, the policies ice.sales.orders has: alice reads all, bob and
               mallory get MASK_NULL on email and the row filter region = 'us', eve nothing.
--version N    policyVersion N (the plugin reloads when it grows), for a run that revokes a grant.
--revoke loader  leave out loader's INSERT items (needs --probe; the row filter stays).
"""
import json
import os
import sys

ACCESS = [{"type": "select", "isAllowed": True}]

args = sys.argv[1:]
PROBE = "--probe" in args


def flag_value(name, default):
    return args[args.index(name) + 1] if name in args else default


POLICY_VERSION = int(flag_value("--version", 1))
REVOKE = flag_value("--revoke", None)
positional = [a for i, a in enumerate(args) if not a.startswith("--") and (i == 0 or args[i - 1] not in ("--version", "--revoke"))]
if len(positional) != 4 or (not PROBE and (POLICY_VERSION != 1 or REVOKE)) or REVOKE not in (None, "loader"):
    sys.exit(__doc__)
SERVICE_DEF, TAG_DEF, POLICIES_OUT, TAGS_OUT = positional


def values(v):
    return {"values": [v], "isExcludes": False, "isRecursive": False}


def res(catalog, db, table, column=None):
    r = {"catalog": values(catalog), "database": values(db), "table": values(table)}
    if column:
        r["column"] = values(column)
    return r


def item(users, accesses=ACCESS, **extra):
    return dict({"roles": [], "users": users, "groups": [], "accesses": accesses, "delegateAdmin": False}, **extra)


policies = []


def policy(name, policy_type, resources, **items):
    policies.append(dict({
        "id": len(policies) + 1, "name": name, "service": "e2e", "serviceType": "starrocks",
        "isEnabled": True, "policyType": policy_type, "resources": resources, "policyItems": [],
        "denyPolicyItems": [], "allowExceptions": [], "denyExceptions": [], "policyPriority": 0,
        "isDenyAllElse": False, "policyLabels": [], "additionalResources": [], "description": "", "version": 1,
    }, **items))


for catalog, db in (("default_catalog", "demo"), ("ice", "sales")):
    policy(f"grant-{catalog}", 0, res(catalog, db, "*", "*"), policyItems=[item(["alice", "bob", "tina", "merle"])])
policy("grant-mallory-select", 0, res("default_catalog", "demo", "*", "*"), policyItems=[item(["mallory"])])
policy("grant-mallory-tables", 0, res("default_catalog", "demo", "*"),
       policyItems=[item(["mallory"], accesses=[{"type": a, "isAllowed": True}
                                                for a in ("insert", "drop", "refresh", "alter")])])
policy("grant-mallory-create", 0, {"catalog": values("default_catalog"), "database": values("demo")},
       policyItems=[item(["mallory"], accesses=[{"type": a, "isAllowed": True}
                                                for a in ("create table", "create view",
                                                          "create materialized view")])])
policy("grant-mallory-mvs", 0, {"catalog": values("default_catalog"), "database": values("demo"),
                                "materialized_view": values("*")},
       policyItems=[item(["mallory"], accesses=[{"type": a, "isAllowed": True}
                                                for a in ("refresh", "drop", "alter")])])
policy("grant-mallory-views", 0, {"catalog": values("default_catalog"), "database": values("demo"),
                                  "view": values("*")},
       policyItems=[item(["mallory"], accesses=[{"type": "drop", "isAllowed": True}])])
# EXPORT (checks.py): mallory may export demo.customers, which her row filter and mask apply to.
policy("grant-mallory-export", 0, res("default_catalog", "demo", "customers"),
       policyItems=[item(["mallory"], accesses=[{"type": "export", "isAllowed": True}])])
policy("mask-phone", 1, res("default_catalog", "demo", "customers", "phone"),
       dataMaskPolicyItems=[item(["bob", "mallory"], dataMaskInfo={"dataMaskType": "MASK_NULL"})])
policy("mask-email", 1, res("ice", "sales", "orders", "email"),
       dataMaskPolicyItems=[item(["bob", "merle"], dataMaskInfo={"dataMaskType": "MASK_NULL"})])
policy("filter-customers", 2, res("default_catalog", "demo", "customers"),
       rowFilterPolicyItems=[item(["bob", "mallory"], rowFilterInfo={"filterExpr": "id = 1"})])
policy("filter-orders", 2, res("ice", "sales", "orders"),
       rowFilterPolicyItems=[item(["bob", "root", "merle"], rowFilterInfo={"filterExpr": "region = 'us'"})])
# MERGE INTO / UPDATE / DELETE (merge_checks.py): merle writes ice.sales.m_tgt under the policies orders has,
# ice.sales.m_rf under its row filter only, and ice.sales.m_sink with none; alice writes all three with no policy.
policy("grant-merge-write", 0, {"catalog": values("ice"), "database": values("sales"),
                                "table": {"values": ["m_tgt", "m_sink", "m_rf"], "isExcludes": False, "isRecursive": False}},
       policyItems=[item(["merle", "alice"], accesses=[{"type": a, "isAllowed": True}
                                                       for a in ("insert", "update", "delete")])])
policy("mask-email-m-tgt", 1, res("ice", "sales", "m_tgt", "email"),
       dataMaskPolicyItems=[item(["merle"], dataMaskInfo={"dataMaskType": "MASK_NULL"})])
policy("filter-m-tgt", 2, res("ice", "sales", "m_tgt"),
       rowFilterPolicyItems=[item(["merle"], rowFilterInfo={"filterExpr": "region = 'us'"})])
policy("filter-m-rf", 2, res("ice", "sales", "m_rf"),
       rowFilterPolicyItems=[item(["merle"], rowFilterInfo={"filterExpr": "region = 'us'"})])
# The same in default_catalog, on OLAP tables (merge_checks.py): demo.o_pk (primary key) and demo.o_dup (duplicate
# key) under merle's row filter only, demo.o_mask (primary key) under a mask and the row filter, demo.o_sink with none.
policy("grant-olap-write", 0, {"catalog": values("default_catalog"), "database": values("demo"),
                               "table": {"values": ["o_pk", "o_dup", "o_mask", "o_sink", "o_sub", "o_lam"],
                                         "isExcludes": False,
                                         "isRecursive": False}},
       policyItems=[item(["merle", "alice"], accesses=[{"type": a, "isAllowed": True}
                                                       for a in ("insert", "update", "delete")])])
for olap_table in ("o_pk", "o_dup", "o_mask"):
    policy(f"filter-{olap_table}", 2, res("default_catalog", "demo", olap_table),
           rowFilterPolicyItems=[item(["merle"], rowFilterInfo={"filterExpr": "region = 'us'"})])
# Row filters an INSERT cannot or can check on its own rows (merge_checks.py): demo.o_sub's reads another table,
# demo.o_regions, so an INSERT is refused (error 5216); demo.o_lam's has a lambda, whose argument is not a column.
policy("filter-o_sub", 2, res("default_catalog", "demo", "o_sub"),
       rowFilterPolicyItems=[item(["merle"], rowFilterInfo={
           "filterExpr": "region IN (SELECT region FROM default_catalog.demo.o_regions)"})])
policy("filter-o_lam", 2, res("default_catalog", "demo", "o_lam"),
       rowFilterPolicyItems=[item(["merle"], rowFilterInfo={"filterExpr": "any_match(x -> x = region, ['us'])"})])
policy("mask-email-o-mask", 1, res("default_catalog", "demo", "o_mask", "email"),
       dataMaskPolicyItems=[item(["merle"], dataMaskInfo={"dataMaskType": "MASK_NULL"})])
policy("seeder", 0, res("ice", "sales", "orders"),
       policyItems=[item(["seeder"], accesses=[{"type": "insert", "isAllowed": True}])])
policy("audit-loader", 0, res("default_catalog", "starrocks_audit_db__", "starrocks_audit_tbl__"),
       policyItems=[item(["egret_audit"], accesses=[{"type": "insert", "isAllowed": True}])])
policy("impersonate", 0, {"user": values("*")},
       policyItems=[item(["svc"], accesses=[{"type": "impersonate", "isAllowed": True}])])

if PROBE:
    def grants(*types):
        return [{"type": t, "isAllowed": True} for t in types]

    policy("filter-pk-target", 2, res("default_catalog", "demo", "pk_target"),
           rowFilterPolicyItems=[item(["loader"], rowFilterInfo={"filterExpr": "id = 1"})])
    # The policies of ice.sales.orders, on the other catalogs. Not root's filter: that one exists for the
    # Iceberg metadata collect jobs, which these connectors do not run.
    for catalog in ("hive", "jdbc", "paimon"):
        policy(f"grant-{catalog}", 0, res(catalog, "sales", "*", "*"), policyItems=[item(["alice", "bob", "mallory"])])
        policy(f"mask-email-{catalog}", 1, res(catalog, "sales", "orders", "email"),
               dataMaskPolicyItems=[item(["bob", "mallory"], dataMaskInfo={"dataMaskType": "MASK_NULL"})])
        policy(f"filter-orders-{catalog}", 2, res(catalog, "sales", "orders"),
               rowFilterPolicyItems=[item(["bob", "mallory"], rowFilterInfo={"filterExpr": "region = 'us'"})])
    # Last, so that revoking them leaves every other policy id where it was.
    for table in ("s_target", "r_target", "pk_target"):
        if REVOKE != "loader":
            policy(f"grant-loader-insert-{table}", 0, res("default_catalog", "demo", table),
                   policyItems=[item(["loader"], accesses=grants("insert"))])

# Tag policies (service e2e_tag, the tag service-def) and the tags they match.
tag_policies = []


def tag_policy(name, policy_type, tag, **items):
    tag_policies.append(dict({
        "id": 1000 + len(tag_policies), "name": name, "service": "e2e_tag", "serviceType": "tag",
        "isEnabled": True, "policyType": policy_type,
        "resources": {"tag": {"values": [tag], "isExcludes": False, "isRecursive": False}},
        "policyItems": [], "denyPolicyItems": [], "allowExceptions": [], "denyExceptions": [],
        "dataMaskPolicyItems": [], "rowFilterPolicyItems": [], "policyPriority": 0, "isDenyAllElse": False,
        "policyLabels": [], "additionalResources": [], "conditions": [], "description": "", "version": 1,
    }, **items))


tag_policy("tag-pii-mask", 1, "PII",
           dataMaskPolicyItems=[item(["tina"], dataMaskInfo={"dataMaskType": "MASK_NULL"})])
tag_policy("tag-eu-filter", 2, "EU_RESTRICTED",
           rowFilterPolicyItems=[item(["tina"], rowFilterInfo={"filterExpr": "region = 'us'"})])
tag_policy("tag-secret-deny", 0, "SECRET", denyPolicyItems=[item(["tina"])])

TAGGED = [  # (tag, resource elements)
    ("PII", {"catalog": "default_catalog", "database": "demo", "table": "customers", "column": "phone"}),
    ("PII", {"catalog": "ice", "database": "sales", "table": "orders", "column": "email"}),
    ("EU_RESTRICTED", {"catalog": "ice", "database": "sales", "table": "orders"}),
    ("SECRET", {"catalog": "default_catalog", "database": "demo", "table": "customers", "column": "grade"}),
]
tag_names = sorted({t for t, _ in TAGGED})
service_tags = {
    "op": "add_or_update", "serviceName": "e2e", "tagVersion": 1, "isDelta": False,
    "tagDefinitions": {str(i + 1): {"id": i + 1, "name": n, "source": "e2e", "attributeDefs": []}
                       for i, n in enumerate(tag_names)},
    "tags": {str(i + 1): {"id": i + 1, "type": n, "attributes": {}} for i, n in enumerate(tag_names)},
    "serviceResources": [
        {"id": i + 1, "serviceName": "e2e", "isEnabled": True,
         "resourceElements": {k: {"values": [v], "isExcludes": False, "isRecursive": False} for k, v in r.items()}}
        for i, (_, r) in enumerate(TAGGED)],
    "resourceToTagIds": {str(i + 1): [tag_names.index(t) + 1] for i, (t, _) in enumerate(TAGGED)},
}

service_def = json.load(open(SERVICE_DEF))
# What Ranger Admin adds to the definition of a service linked to a tag service.
service_def["contextEnrichers"] = [{
    "itemId": 1, "name": "TagEnricher", "enricher": "org.apache.ranger.plugin.contextenricher.RangerTagEnricher",
    "enricherOptions": {"tagRetrieverClassName": "org.apache.ranger.plugin.contextenricher.RangerAdminTagRetriever",
                        "tagRefresherPollingInterval": "10000"}}]
tag_def = json.load(open(TAG_DEF))


def write_atomically(path, document):
    """fakeranger.py reads the files on every request, also while a run publishes a new version: write a
    temporary file in the same directory and rename it over the served one, so a reader never sees half a file."""
    tmp = os.path.join(os.path.dirname(os.path.abspath(path)), f".{os.path.basename(path)}.tmp")
    with open(tmp, "w") as f:
        json.dump(document, f)
    os.replace(tmp, path)


write_atomically(POLICIES_OUT, {
    "serviceName": "e2e", "serviceId": 1, "policyVersion": POLICY_VERSION, "serviceDef": service_def,
    "policies": policies, "auditMode": "audit-default",
    "tagPolicies": {"serviceName": "e2e_tag", "serviceId": 2, "policyVersion": 1, "serviceDef": tag_def,
                    "policies": tag_policies, "auditMode": "audit-default"}})
write_atomically(TAGS_OUT, service_tags)
print(f"wrote {len(policies)} policies, {len(tag_policies)} tag policies to {POLICIES_OUT}, "
      f"{len(TAGGED)} tag attachments to {TAGS_OUT}")
