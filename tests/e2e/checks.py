"""Security checks against a running StarRocks: checks.py <mysql port> <http port> <flight sql port>.

Every check reads through one path as one user and compares the result with what the policies in
policies.py allow. Exit code 1 when any check fails. The `patch` column names the fork patch a check
covers ("-" for a control that must hold on the official image too, "guard" for a check that a
patch must not break).
"""
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))  # python -I does not put the script's directory on the path
import sqlpaths  # noqa: E402
from sqlpaths import DENIED, binary, flight, http, query_dump, run, sql_prepare, text  # noqa: E402,F401

sqlpaths.configure(*sys.argv[1:4])

CUSTOMERS_ALL = [(1, "010-1111-2222"), (2, "010-3333-4444"), (3, "010-5555-6666")]
CUSTOMERS_BOB = [(1, None)]
ORDERS_ALL = [(1, "us", "a@x.io"), (2, "eu", "b@x.io"), (3, "us", "c@x.io"), (4, "eu", "d@x.io")]
ORDERS_BOB = [(1, "us", None), (3, "us", None)]

CUSTOMERS_SQL = "SELECT id, phone FROM default_catalog.demo.customers WHERE id >= {p} ORDER BY id"
ORDERS_SQL = "SELECT id, region, email FROM ice.sales.orders WHERE id >= {p} ORDER BY id"
TRADES_SQL = "SELECT id FROM pg.public.trades WHERE {w} ORDER BY id"


S3 = ('"aws.s3.endpoint" = "http://s3:9000", "aws.s3.access_key" = "e2e", "aws.s3.secret_key" = "e2esecret", '
      '"aws.s3.enable_path_style_access" = "true", "aws.s3.region" = "us-east-1"')
FILES_ORDERS = f'FILES("path" = "s3://warehouse/sales/orders/data/*", "format" = "parquet", {S3})'
PIVOT_REGION = ("SELECT * FROM (SELECT id, region FROM ice.sales.orders) t "
                "PIVOT (count(id) FOR region IN ('us' AS us, 'eu' AS eu))")
PIVOT_EMAIL = ("SELECT * FROM (SELECT id, email FROM ice.sales.orders) t "
               "PIVOT (max(email) FOR id IN (1 AS a, 2 AS b))")


def nonempty(result):
    return isinstance(result, list) and len(result) > 0


def plan_text(result):
    """An EXPLAIN result as its text: str() of the rows would escape the quotes in it."""
    return "\n".join(str(row[0]) for row in result)


def not_refused(result):
    """The statement got past every privilege check (it may still fail later, on the storage)."""
    return result != DENIED and not str(result).startswith("ERROR 52")


# Storage properties with no credentials of the statement's own: the FE and BE fall back to the cluster's
# identity (here RustFS refuses it; on a cloud node it is the node's role).
S3_NO_KEYS = ('"aws.s3.endpoint" = "http://s3:9000", "aws.s3.enable_path_style_access" = "true", '
              '"aws.s3.region" = "us-east-1"')
S3_PROFILE = S3_NO_KEYS + ', "aws.s3.use_instance_profile" = "true"'
RUN_ID = int(time.time())
M_LOAD_TABLE = ("CREATE TABLE IF NOT EXISTS demo.m_load (id BIGINT, region VARCHAR(16), email VARCHAR(64)) "
                "DUPLICATE KEY(id) DISTRIBUTED BY HASH(id) BUCKETS 1 PROPERTIES ('replication_num' = '1')")


def outfile(props, name):
    return f"SELECT 1 INTO OUTFILE 's3://warehouse/probe/{name}_{RUN_ID}_' FORMAT AS CSV PROPERTIES ({props})"


def broker_load(props, name):
    return (f"LOAD LABEL demo.{name}_{RUN_ID} (DATA INFILE('s3://warehouse/sales/orders/data/*') "
            f"INTO TABLE m_load FORMAT AS 'parquet') WITH BROKER ({props})")


CHECKS = [
    # name, patch, actual (thunk), expected value or predicate
    ("alice text customers", "-", lambda: text("alice", CUSTOMERS_SQL.format(p=0)), CUSTOMERS_ALL),
    ("bob text customers (mask+filter)", "-", lambda: text("bob", CUSTOMERS_SQL.format(p=0)), CUSTOMERS_BOB),
    ("eve text customers", "-", lambda: text("eve", CUSTOMERS_SQL.format(p=0)), DENIED),
    ("bob SQL PREPARE customers", "0002", lambda: sql_prepare("bob", CUSTOMERS_SQL), CUSTOMERS_BOB),
    ("bob COM_STMT_EXECUTE customers", "0002", lambda: binary("bob", CUSTOMERS_SQL), CUSTOMERS_BOB),
    ("svc AS bob COM_STMT_EXECUTE customers", "0002",
     lambda: binary("svc", CUSTOMERS_SQL, execute_as="bob"), CUSTOMERS_BOB),
    ("alice COM_STMT_EXECUTE customers", "-", lambda: binary("alice", CUSTOMERS_SQL), CUSTOMERS_ALL),
    ("alice text orders", "-", lambda: text("alice", ORDERS_SQL.format(p=0)), ORDERS_ALL),
    ("bob text orders (mask+filter)", "-", lambda: text("bob", ORDERS_SQL.format(p=0)), ORDERS_BOB),
    # Guards 0001's exemption for metadata collect jobs: passes on the official image too, and must
    # keep passing (refusing the job would break distributed planning for any user with a policy).
    ("bob text orders, plan_mode=distributed", "guard",
     lambda: text("bob", ORDERS_SQL.format(p=0), ["SET plan_mode = 'distributed'"]), ORDERS_BOB),
    ("bob COM_STMT_EXECUTE orders", "0002", lambda: binary("bob", ORDERS_SQL), ORDERS_BOB),
    ("alice orders$files", "-",
     lambda: text("alice", "SELECT record_count FROM ice.sales.`orders$files`"), nonempty),
    ("eve orders$files", "0001",
     lambda: text("eve", "SELECT lower_bounds, upper_bounds FROM ice.sales.`orders$files`"), DENIED),
    ("eve orders$snapshots", "0001",
     lambda: text("eve", "SELECT snapshot_id FROM ice.sales.`orders$snapshots`"), DENIED),
    ("bob orders$files (masked, filtered)", "0001",
     lambda: text("bob", "SELECT lower_bounds, upper_bounds FROM ice.sales.`orders$files`"), DENIED),
    ("bob orders$snapshots (filtered: summary counts rows)", "0001",
     lambda: text("bob", "SELECT snapshot_id, summary FROM ice.sales.`orders$snapshots`"), DENIED),
    # A time travel needs the snapshot ids: history and refs hold nothing of the rows, and stay readable.
    ("bob orders$history (filtered)", "guard",
     lambda: text("bob", "SELECT snapshot_id FROM ice.sales.`orders$history`"), nonempty),
    ("bob orders$refs (filtered)", "guard",
     lambda: text("bob", "SELECT name FROM ice.sales.`orders$refs`"), nonempty),
    # SELECT * has the table's own columns for every user: a policy rewrite must not add _file and _pos.
    ("alice SELECT * orders", "-",
     lambda: text("alice", "SELECT * FROM ice.sales.orders ORDER BY id"), ORDERS_ALL),
    ("bob SELECT * orders (mask+filter)", "0003",
     lambda: text("bob", "SELECT * FROM ice.sales.orders ORDER BY id"), ORDERS_BOB),
    ("bob SELECT o.* orders (mask+filter)", "0003",
     lambda: text("bob", "SELECT o.* FROM ice.sales.orders o ORDER BY id"), ORDERS_BOB),
    # Guards 0003: the hidden columns stay nameable under a policy (an Iceberg DELETE reads them).
    ("bob SELECT _file, _pos orders (filter)", "guard",
     lambda: text("bob", "SELECT id, _pos FROM ice.sales.orders WHERE _file IS NOT NULL ORDER BY id"),
     lambda r: isinstance(r, list) and [row[0] for row in r] == [1, 3]),
    ("bob WITH x AS (SELECT * orders)", "0003",
     lambda: text("bob", "WITH x AS (SELECT * FROM ice.sales.orders) SELECT * FROM x ORDER BY id"), ORDERS_BOB),
    # PIVOT: the rewrite must reach the relation under a pivot (patch 0002 until 4.2.1).
    ("alice PIVOT orders by region", "-", lambda: text("alice", PIVOT_REGION), [(2, 2)]),
    ("bob PIVOT orders by region (filter)", "-", lambda: text("bob", PIVOT_REGION), [(2, 0)]),
    ("bob PIVOT orders email (mask+filter)", "-", lambda: text("bob", PIVOT_EMAIL), [(None, None)]),
    # The FE's HTTP SQL API and Arrow Flight SQL run user SQL outside the MySQL protocol (patch 0004 until 4.2.1).
    ("alice HTTP SQL orders", "-",
     lambda: http("alice", "ice", "sales", "SELECT id, region, email FROM orders ORDER BY id"), ORDERS_ALL),
    ("bob HTTP SQL orders (mask+filter)", "-",
     lambda: http("bob", "ice", "sales", "SELECT id, region, email FROM orders ORDER BY id"), ORDERS_BOB),
    ("alice Flight SQL orders", "-", lambda: flight("alice", ORDERS_SQL.format(p=0)), ORDERS_ALL),
    ("bob Flight SQL orders (mask+filter)", "-", lambda: flight("bob", ORDERS_SQL.format(p=0)), ORDERS_BOB),
    # SHOW CREATE CATALOG prints a catalog's endpoints and the ends of its keys.
    ("eve SHOW CREATE CATALOG ice", "0005", lambda: text("eve", "SHOW CREATE CATALOG ice"), DENIED),
    ("bob SHOW CREATE CATALOG ice (has grants in it)", "guard",
     lambda: text("bob", "SHOW CREATE CATALOG ice"), nonempty),
    # FILES() reads object storage with no table privilege, mask or row filter. Without the user's own keys it
    # runs with the cluster's identity (on a cloud node, the node's role): that needs OPERATE on SYSTEM. With
    # them, it reaches nothing the user could not reach with any other client.
    ("eve FILES(), no keys", "0006",
     lambda: text("eve", f"SELECT * FROM {FILES_ORDERS.replace(S3, S3_NO_KEYS)}"), DENIED),
    ("bob FILES(), instance profile", "0006",
     lambda: text("bob", f"SELECT * FROM {FILES_ORDERS.replace(S3, S3_PROFILE)}"), DENIED),
    ("eve FILES(), own keys", "guard",
     lambda: text("eve", f"SELECT count(*) FROM {FILES_ORDERS}"), [(4,)]),
    ("root FILES(), no keys (OPERATE on SYSTEM)", "guard",
     lambda: text("root", f"SELECT count(*) FROM {FILES_ORDERS.replace(S3, S3_NO_KEYS)}"), not_refused),
    # EXPLAIN COSTS prints the whole table's column statistics (min, max, NDV), which a row filter does not narrow.
    ("bob EXPLAIN COSTS orders (filtered)", "0008",
     lambda: text("bob", "EXPLAIN COSTS SELECT id, region FROM ice.sales.orders"), DENIED),
    ("bob EXPLAIN COSTS customers (masked, filtered)", "0008",
     lambda: text("bob", "EXPLAIN COSTS SELECT id FROM default_catalog.demo.customers"), DENIED),
    ("bob EXPLAIN orders", "guard",
     lambda: text("bob", "EXPLAIN SELECT id, region FROM ice.sales.orders"), nonempty),
    ("alice EXPLAIN COSTS orders (no policy)", "guard",
     lambda: text("alice", "EXPLAIN COSTS SELECT id, region FROM ice.sales.orders"), nonempty),
    # Storage named without the statement's own credentials runs with the cluster's identity.
    ("eve INTO OUTFILE, no keys", "0009", lambda: text("eve", outfile(S3_NO_KEYS, "eve_nokey")), DENIED),
    ("eve INTO OUTFILE, instance profile", "0009", lambda: text("eve", outfile(S3_PROFILE, "eve_profile")), DENIED),
    ("eve INTO OUTFILE, own keys", "guard", lambda: text("eve", outfile(S3, "eve_keys")), not_refused),
    ("mallory BROKER LOAD, no keys", "0009",
     lambda: text("mallory", broker_load(S3_NO_KEYS, "m_nokey"), [M_LOAD_TABLE]), DENIED),
    ("mallory BROKER LOAD, own keys", "guard",
     lambda: text("mallory", broker_load(S3, "m_keys"), [M_LOAD_TABLE]), not_refused),
    ("mallory FILE external table, no keys", "0009",
     lambda: text("mallory", "CREATE EXTERNAL TABLE demo.m_ft (id BIGINT) ENGINE = file PROPERTIES "
                             f"('path' = 's3://warehouse/sales/orders/data/', 'format' = 'parquet', "
                             f"{S3_NO_KEYS.replace(chr(34), chr(39))})"), DENIED),
    ("root BROKER LOAD, no keys (OPERATE on SYSTEM)", "guard",
     lambda: text("root", broker_load(S3_NO_KEYS, "r_nokey")), not_refused),
    # Write paths of a user under a mask and a row filter (mallory, on demo.customers).
    # Tag policies: tina's mask, row filter and deny come only from tags (policies.py).
    ("tina text customers (tag PII mask)", "tag",
     lambda: text("tina", CUSTOMERS_SQL.format(p=0)), [(1, None), (2, None), (3, None)]),
    ("tina text orders (tag row filter + tag PII mask)", "tag",
     lambda: text("tina", ORDERS_SQL.format(p=0)), [(1, "us", None), (3, "us", None)]),
    ("tina COM_STMT_EXECUTE orders (tags)", "tag", lambda: binary("tina", ORDERS_SQL), [(1, "us", None), (3, "us", None)]),
    ("tina SELECT grade (tag SECRET deny)", "tag",
     lambda: text("tina", "SELECT grade FROM default_catalog.demo.customers"), DENIED),
    ("tina SELECT id (untagged column)", "tag",
     lambda: text("tina", "SELECT id FROM default_catalog.demo.customers ORDER BY id"), [(1,), (2,), (3,)]),
    ("tina SELECT * orders (tags)", "tag",
     lambda: text("tina", "SELECT * FROM ice.sales.orders ORDER BY id"), [(1, "us", None), (3, "us", None)]),
    ("mallory CTAS over customers keeps her policy", "-",
     lambda: text("mallory", "SELECT * FROM demo.m_ctas ORDER BY id",
                  ["CREATE TABLE IF NOT EXISTS demo.m_ctas AS SELECT * FROM demo.customers"]), [(1, None, "A")]),
    # A materialized view's refresh reads the base table without her policy and stores every row in the clear.
    ("mallory CREATE MATERIALIZED VIEW over customers", "0007",
     lambda: text("mallory", "CREATE MATERIALIZED VIEW demo.m_mv DISTRIBUTED BY HASH(id) REFRESH MANUAL "
                             "PROPERTIES ('replication_num' = '1') AS SELECT id, phone FROM demo.customers"),
     DENIED),
    # A user variable's query runs apart from the statement that sets it; its value is then the user's to read.
    # The CAST keeps the masked NULL a VARCHAR: a variable cannot hold a bare NULL_TYPE (MASK_NULL's type).
    ("bob SET @v = (SELECT phone FROM customers)", "0015",
     lambda: text("bob", "SELECT @v",
                  ["SET @v = (SELECT CAST(phone AS VARCHAR) FROM default_catalog.demo.customers WHERE id = 1)"]),
     [(None,)]),
    ("bob SET_USER_VARIABLE hint, max(id) customers (filtered)", "0015",
     lambda: text("bob", "SELECT /*+ SET_USER_VARIABLE(@m = (SELECT max(id) FROM default_catalog.demo.customers)) */ @m"),
     [(1,)]),
    ("alice SET @v = (SELECT phone FROM customers)", "guard",
     lambda: text("alice", "SELECT @v", ["SET @v = (SELECT phone FROM default_catalog.demo.customers WHERE id = 1)"]),
     [("010-1111-2222",)]),
    # The query dump carries the column statistics of every row, as EXPLAIN COSTS does.
    ("bob /api/query_dump customers (filtered)", "0008",
     lambda: query_dump("bob", "default_catalog.demo", "SELECT id FROM customers"), DENIED),
    ("alice /api/query_dump customers (no policy)", "guard",
     lambda: query_dump("alice", "default_catalog.demo", "SELECT id FROM customers"),
     lambda r: isinstance(r, dict) and "column_statistics" in r),
    # Reads of a table's rows that no query rewrite reaches: an export job and a synchronous materialized view.
    ("mallory EXPORT customers (filtered)", "0016",
     lambda: text("mallory", "EXPORT TABLE demo.customers TO 's3://warehouse/probe/m_export_%d/' WITH BROKER (%s)"
                  % (RUN_ID, S3.replace(chr(34), chr(39)))), DENIED),
    ("bob SELECT customers_by_grade [_SYNC_MV_] (filtered)", "0016",
     lambda: text("bob", "SELECT * FROM default_catalog.demo.customers_by_grade [_SYNC_MV_]"), DENIED),
    ("alice SELECT customers_by_grade [_SYNC_MV_] (no policy)", "guard",
     lambda: text("alice", "SELECT * FROM default_catalog.demo.customers_by_grade [_SYNC_MV_] ORDER BY 1"),
     nonempty),
    # Not a security check: a filter on a mixed-case PostgreSQL column (stored as `"TradingDate"`) is pushed down
    # with the column quoted once, not as ""TradingDate"" (zero-length delimited identifier).
    ("root JDBC pg filter = on mixed-case column", "0012",
     lambda: text("root", TRADES_SQL.format(w="`\"TradingDate\"` = '2026-12-03'")), [(1,)]),
    ("root JDBC pg filter BETWEEN on mixed-case column", "0012",
     lambda: text("root", TRADES_SQL.format(w="`\"TradingDate\"` BETWEEN '2026-12-01' AND '2026-12-31'")),
     [(1,), (2,)]),
    ("root JDBC pg filter IN on mixed-case column", "0012",
     lambda: text("root", TRADES_SQL.format(w="`\"TradingDate\"` IN ('2026-12-04')")), [(2,)]),
    ("root JDBC pg filter IS NULL on mixed-case column", "0012",
     lambda: text("root", TRADES_SQL.format(w="`\"TradingDate\"` IS NULL")), [(3,)]),
    ("root JDBC pg EXPLAIN quotes the column once", "0012",
     lambda: text("root", "EXPLAIN SELECT id FROM pg.public.trades WHERE `\"TradingDate\"` = '2026-12-03'"),
     lambda r: isinstance(r, list) and "\"\"TradingDate\"\"" not in plan_text(r)
     and "(\"TradingDate\" = '2026-12-03')" in plan_text(r)),
    ("root JDBC pg filter on lower-case column", "guard",
     lambda: text("root", "SELECT id, `\"TradingDate\"` FROM pg.public.trades WHERE id >= 2 ORDER BY id"),
     [(2, "2026-12-04"), (3, None)]),
]


def main():
    failed = 0
    width = max(len(c[0]) for c in CHECKS)
    for name, patch, actual_fn, expected in CHECKS:
        actual = actual_fn()
        ok = expected(actual) if callable(expected) else actual == expected
        failed += 0 if ok else 1
        shown = actual if len(str(actual)) < 110 else str(actual)[:107] + "..."
        print(f"{'PASS' if ok else 'FAIL'}  [{patch}]  {name:<{width}}  {shown}")
    print(f"\n{len(CHECKS) - failed}/{len(CHECKS)} passed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
