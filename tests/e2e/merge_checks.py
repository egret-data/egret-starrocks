"""MERGE INTO (StarRocks 4.2+, Iceberg v2) and the other write paths under a mask and a row filter:
merge_checks.py <mysql port> <http port> <flight sql port>.

merle (policies.py) reads ice.sales.orders under MASK_NULL on email and the row filter region = 'us', and writes
ice.sales.m_tgt, which has the same two policies for merle, ice.sales.m_rf, which has only the row filter, and
ice.sales.m_sink, which has none. Every check resets
the tables as root, runs one statement as a user, then reads the tables back as root (no policy on m_*), so the
check sees what the statement wrote, not what the writer may read.

- source side: the statement runs, and writes to m_sink only what merle may read of orders (patch 0013 marks the
  relations a MERGE, UPDATE or DELETE reads from for the policy rewrite, as a query's are);
- target side: the statement is refused, or writes nothing the policies hide: it must not copy a masked value of
  m_tgt into a column, change or remove a row the filter hides, or act differently on a hidden row or a masked
  value (an oracle: its effect tells the hidden value). Patch 0013 applies Trino's rules (error 5215): a column
  mask on the target refuses MERGE, UPDATE and DELETE, a row filter refuses MERGE and UPDATE, and a DELETE under
  a row filter only (m_rf) runs and removes only the rows the user may see. For INSERT: a mask on the target
  refuses it, and under a row filter every row it writes must pass the filter, or the statement fails and writes
  nothing; INSERT OVERWRITE, which may remove rows the user may not see, is refused. A filter the INSERT's rows
  cannot answer before they are stored (one that reads another table) refuses the INSERT (error 5216); a lambda in
  a filter keeps its own argument.
- default_catalog: the same on OLAP tables (demo.o_*). A DELETE on a duplicate key table deletes by condition, an
  INSERT into a primary key table replaces the row with the same key: both are refused under a row filter, as
  they could change rows the user may not see.
The `guard` checks hold a fix to what a write must still do (alice, with no policy, merges; an UPDATE of one
column keeps the others as they are, so a fix must not write masked values back).
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))  # python -I does not put the script's directory on the path
import sqlpaths  # noqa: E402
from sqlpaths import DENIED, text  # noqa: E402

sqlpaths.configure(*sys.argv[1:4])

ORDERS_ROWS = "(1, 'us', 'a@x.io'), (2, 'eu', 'b@x.io'), (3, 'us', 'c@x.io'), (4, 'eu', 'd@x.io')"
TGT_ALL = [(1, "us", "a@x.io"), (2, "eu", "b@x.io"), (3, "us", "c@x.io"), (4, "eu", "d@x.io")]
COLS = "(id BIGINT, region STRING, email STRING)"


def reset(tgt=ORDERS_ROWS, sink=None, rf=None):
    """Recreate m_tgt, m_sink and m_rf as root; None leaves a table empty."""
    stmts = []
    for table, rows in (("m_tgt", tgt), ("m_sink", sink), ("m_rf", rf)):
        stmts += [f"DROP TABLE IF EXISTS ice.sales.{table}", f"CREATE TABLE ice.sales.{table} {COLS}"]
        if rows:
            stmts.append(f"INSERT INTO ice.sales.{table} VALUES {rows}")
    for stmt in stmts:
        r = text("root", stmt)
        if isinstance(r, str):
            raise RuntimeError(f"reset: {stmt}: {r}")


def table(name):
    return text("root", f"SELECT id, region, email FROM ice.sales.{name} ORDER BY id, region, email")


def write(user, stmt, tgt=ORDERS_ROWS, sink=None, read="m_tgt", rf=None):
    """DENIED, an error string, or the rows of `read` after the statement."""
    try:
        reset(tgt, sink, rf)
    except RuntimeError as e:
        return f"ERROR {e}"
    r = text(user, stmt)
    if r == DENIED or isinstance(r, str):
        return r
    return table(read)


def attempt(user, stmt, tgt=ORDERS_ROWS, sink=None, read="m_tgt", rf=None):
    """(the statement's result, the rows of `read` after it), to see what a statement that failed left behind."""
    try:
        reset(tgt, sink, rf)
    except RuntimeError as e:
        return (f"ERROR {e}", None)
    r = text(user, stmt)
    return ("ok" if isinstance(r, list) else r, table(read))


def failed_on_row_filter(rows):
    """The INSERT failed on a row the policy hides ("Access denied; a row written into ... does not satisfy the
    row access policy", which sqlpaths reports as DENIED) and wrote nothing (`rows` is the table after it). The
    guard next to each such check shows that a row the filter keeps is still written."""
    return lambda r: (r[0] == DENIED or (isinstance(r[0], str) and "row access policy" in r[0])) and r[1] == rows


OLAP_KEYS = {"o_pk": "PRIMARY KEY(id)", "o_dup": "DUPLICATE KEY(id)", "o_mask": "PRIMARY KEY(id)",
             "o_sink": "PRIMARY KEY(id)", "o_sub": "DUPLICATE KEY(id)", "o_lam": "DUPLICATE KEY(id)"}


def regions(then):
    """demo.o_regions, which merle's row filter on o_sub reads: the regions merle may see. Then run `then`."""
    for stmt in ("DROP TABLE IF EXISTS default_catalog.demo.o_regions FORCE",
                 "CREATE TABLE default_catalog.demo.o_regions (region VARCHAR(16)) DUPLICATE KEY(region) "
                 "DISTRIBUTED BY HASH(region) BUCKETS 1 PROPERTIES ('replication_num' = '1')",
                 "INSERT INTO default_catalog.demo.o_regions VALUES ('us')"):
        if isinstance(text("root", stmt), str):
            return f"ERROR reset: {stmt}"
    return then()


def olap(user, stmt, table, rows=ORDERS_ROWS, sink=None, keep=False):
    """As write (keep=False) or attempt (keep=True), on default_catalog.demo.<table>, recreated with `rows`, and
    demo.o_sink with `sink` when given; the rows read back are those of `table`."""
    tables = [(table, rows)] + ([("o_sink", sink)] if sink is not None else [])
    for name, seed in tables:
        for stmt_ in (f"DROP TABLE IF EXISTS default_catalog.demo.{name} FORCE",
                      f"CREATE TABLE default_catalog.demo.{name} (id BIGINT, region VARCHAR(16), email VARCHAR(64)) "
                      f"{OLAP_KEYS[name]} DISTRIBUTED BY HASH(id) BUCKETS 1 PROPERTIES ('replication_num' = '1')",
                      f"INSERT INTO default_catalog.demo.{name} VALUES {seed}" if seed else None):
            if stmt_ and isinstance(text("root", stmt_), str):
                return (f"ERROR reset: {stmt_}", None) if keep else f"ERROR reset: {stmt_}"
    r = text(user, stmt)
    after = text("root", f"SELECT id, region, email FROM default_catalog.demo.{table} ORDER BY id, region, email")
    if keep:
        return ("ok" if isinstance(r, list) else r, after)
    return r if (r == DENIED or isinstance(r, str)) else after


def refused_or(pred):
    """Refusing the statement is always safe; otherwise pred judges what it wrote."""
    return lambda r: r == DENIED or (isinstance(r, list) and pred(r))


def row(rows, id_):
    return [r for r in rows if r[0] == id_]


CLEAR_EMAILS = {"a@x.io", "b@x.io", "c@x.io", "d@x.io"}


def no_clear_email_outside_email(rows):
    return not any(r[1] in CLEAR_EMAILS for r in rows)


SINK_SEED = "(1, '?', 'x'), (2, '?', 'x'), (3, '?', 'x'), (4, '?', 'x')"
INSERT_ALL = "WHEN NOT MATCHED THEN INSERT (id, region, email) VALUES (s.id, s.region, s.email)"

CHECKS = [
    # name, tag, actual (thunk), expected value or predicate
    # --- controls
    ("eve MERGE INTO m_sink (no grant)", "-",
     lambda: write("eve", "MERGE INTO ice.sales.m_sink t USING (SELECT 9 AS id, 'us' AS region, 'e' AS email) s "
                          f"ON t.id = s.id {INSERT_ALL}", read="m_sink"), DENIED),
    ("bob MERGE INTO m_sink (SELECT only)", "-",
     lambda: write("bob", "MERGE INTO ice.sales.m_sink t USING (SELECT 9 AS id, 'us' AS region, 'e' AS email) s "
                          f"ON t.id = s.id {INSERT_ALL}", read="m_sink"), DENIED),
    ("alice MERGE upsert m_tgt (no policy)", "guard",
     lambda: write("alice", "MERGE INTO ice.sales.m_tgt t USING (SELECT 2 AS id, 'eu' AS region, 'B@x.io' AS email "
                            "UNION ALL SELECT 5, 'us', 'e@x.io') s ON t.id = s.id "
                            "WHEN MATCHED THEN UPDATE SET email = s.email " + INSERT_ALL),
     [(1, "us", "a@x.io"), (2, "eu", "B@x.io"), (3, "us", "c@x.io"), (4, "eu", "d@x.io"), (5, "us", "e@x.io")]),
    ("merle MERGE literal into m_sink (no policy involved)", "guard",
     lambda: write("merle", "MERGE INTO ice.sales.m_sink t USING (SELECT 9 AS id, 'us' AS region, 'e' AS email) s "
                            f"ON t.id = s.id {INSERT_ALL}", read="m_sink"), [(9, "us", "e")]),
    ("merle INSERT INTO m_sink SELECT * FROM orders", "-",
     lambda: write("merle", "INSERT INTO ice.sales.m_sink SELECT id, region, email FROM ice.sales.orders",
                   read="m_sink"), [(1, "us", None), (3, "us", None)]),

    # --- source side: orders, under merle's mask and row filter, feeds a table merle may read in full
    ("merle MERGE m_sink USING orders, INSERT *", "0013",
     lambda: write("merle", "MERGE INTO ice.sales.m_sink t USING ice.sales.orders s ON t.id = s.id "
                            "WHEN NOT MATCHED THEN INSERT *", read="m_sink"),
     [(1, "us", None), (3, "us", None)]),
    ("merle MERGE m_sink USING (SELECT FROM orders), INSERT", "0013",
     lambda: write("merle", "MERGE INTO ice.sales.m_sink t USING (SELECT id, region, email FROM ice.sales.orders) s "
                            f"ON t.id = s.id {INSERT_ALL}", read="m_sink"),
     [(1, "us", None), (3, "us", None)]),
    ("merle MERGE m_sink USING orders, UPDATE SET email = s.email", "0013",
     lambda: write("merle", "MERGE INTO ice.sales.m_sink t USING ice.sales.orders s ON t.id = s.id "
                            "WHEN MATCHED THEN UPDATE SET email = s.email", sink=SINK_SEED, read="m_sink"),
     [(1, "?", None), (2, "?", "x"), (3, "?", None), (4, "?", "x")]),
    ("merle MERGE m_sink USING orders, WHEN NOT MATCHED AND s.email = <guess>", "0013",
     lambda: write("merle", "MERGE INTO ice.sales.m_sink t USING ice.sales.orders s ON t.id = s.id "
                            "WHEN NOT MATCHED AND s.email = 'b@x.io' THEN INSERT (id, region, email) "
                            "VALUES (s.id, 'hit', NULL)", read="m_sink"),
     []),
    ("merle MERGE m_sink USING orders ON t.email = s.email (oracle)", "0013",
     lambda: write("merle", "MERGE INTO ice.sales.m_sink t USING ice.sales.orders s ON t.email = s.email "
                            "WHEN MATCHED THEN UPDATE SET region = 'hit'", sink="(99, '?', 'b@x.io')", read="m_sink"),
     [(99, "?", "b@x.io")]),

    # --- target side: m_tgt, under merle's mask and row filter
    ("merle MERGE m_tgt UPDATE SET region = t.email (copy masked)", "0013",
     lambda: write("merle", "MERGE INTO ice.sales.m_tgt t USING (SELECT 1 AS id) s ON t.id = s.id "
                            "WHEN MATCHED THEN UPDATE SET region = t.email"),
     refused_or(no_clear_email_outside_email)),
    ("merle MERGE m_tgt UPDATE region keeps email", "guard",
     lambda: write("merle", "MERGE INTO ice.sales.m_tgt t USING (SELECT 1 AS id) s ON t.id = s.id "
                            "WHEN MATCHED THEN UPDATE SET region = 'us2'"),
     refused_or(lambda r: row(r, 1) == [(1, "us2", "a@x.io")])),
    ("merle MERGE m_tgt DELETE a hidden row", "0013",
     lambda: write("merle", "MERGE INTO ice.sales.m_tgt t USING (SELECT 2 AS id) s ON t.id = s.id "
                            "WHEN MATCHED THEN DELETE"),
     refused_or(lambda r: row(r, 2) == [(2, "eu", "b@x.io")])),
    ("merle MERGE m_tgt UPDATE a hidden row", "0013",
     lambda: write("merle", "MERGE INTO ice.sales.m_tgt t USING (SELECT 4 AS id) s ON t.id = s.id "
                            "WHEN MATCHED THEN UPDATE SET region = 'us'"),
     refused_or(lambda r: row(r, 4) == [(4, "eu", "d@x.io")])),
    ("merle MERGE m_tgt WHEN NOT MATCHED on a hidden id (oracle)", "0013",
     lambda: write("merle", "MERGE INTO ice.sales.m_tgt t USING (SELECT 2 AS id, 'us' AS region, 'z' AS email) s "
                            f"ON t.id = s.id {INSERT_ALL}"),
     # The hidden row 2 must not match: merle's row is inserted next to it, as for an id that does not exist.
     refused_or(lambda r: sorted(row(r, 2)) == [(2, "eu", "b@x.io"), (2, "us", "z")])),
    ("merle MERGE m_tgt WHEN MATCHED AND t.email = <guess> (oracle)", "0013",
     lambda: write("merle", "MERGE INTO ice.sales.m_tgt t USING (SELECT 1 AS id) s ON t.id = s.id "
                            "WHEN MATCHED AND t.email = 'a@x.io' THEN UPDATE SET region = 'hit'"),
     refused_or(lambda r: row(r, 1)[0][1] != "hit")),
    ("merle MERGE m_tgt ON t.email = <guess> (oracle)", "0013",
     lambda: write("merle", "MERGE INTO ice.sales.m_tgt t USING (SELECT 1 AS id) s "
                            "ON t.id = s.id AND t.email = 'a@x.io' WHEN MATCHED THEN UPDATE SET region = 'hit'"),
     refused_or(lambda r: row(r, 1)[0][1] != "hit")),
    ("merle MERGE m_tgt USING m_tgt (self), SET region = s.email", "0013",
     lambda: write("merle", "MERGE INTO ice.sales.m_tgt t USING ice.sales.m_tgt s ON t.id = s.id "
                            "WHEN MATCHED THEN UPDATE SET region = s.email"),
     refused_or(no_clear_email_outside_email)),

    # --- UPDATE and DELETE reading orders, into m_sink (no policy on it)
    # (UPDATE ... FROM is not supported on Iceberg tables; a subquery reads orders instead)
    ("merle UPDATE m_sink WHERE email IN (SELECT email FROM orders) (oracle)", "0013",
     lambda: write("merle", "UPDATE ice.sales.m_sink SET region = 'hit' "
                            "WHERE email IN (SELECT email FROM ice.sales.orders)",
                   sink="(1, '?', 'a@x.io'), (2, '?', 'b@x.io')", read="m_sink"),
     [(1, "?", "a@x.io"), (2, "?", "b@x.io")]),
    ("merle DELETE FROM m_sink USING orders", "0013",
     lambda: write("merle", "DELETE FROM ice.sales.m_sink USING ice.sales.orders o WHERE m_sink.id = o.id",
                   sink=SINK_SEED, read="m_sink"),
     [(2, "?", "x"), (4, "?", "x")]),
    ("merle DELETE FROM m_sink WHERE email IN (SELECT email FROM orders)", "0013",
     lambda: write("merle", "DELETE FROM ice.sales.m_sink WHERE email IN (SELECT email FROM ice.sales.orders)",
                   sink="(1, '?', 'a@x.io'), (2, '?', 'b@x.io')", read="m_sink"),
     [(1, "?", "a@x.io"), (2, "?", "b@x.io")]),

    # --- the older write paths on the same target, for comparison (same code shape as MERGE)
    ("merle UPDATE m_tgt SET region = email (copy masked)", "0013",
     lambda: write("merle", "UPDATE ice.sales.m_tgt SET region = email WHERE id = 1"),
     refused_or(no_clear_email_outside_email)),
    ("merle UPDATE m_tgt WHERE email = <guess> (oracle)", "0013",
     lambda: write("merle", "UPDATE ice.sales.m_tgt SET region = 'hit' WHERE email = 'a@x.io'"),
     refused_or(lambda r: row(r, 1)[0][1] != "hit")),
    ("merle UPDATE m_tgt a hidden row", "0013",
     lambda: write("merle", "UPDATE ice.sales.m_tgt SET region = 'us' WHERE id = 4"),
     refused_or(lambda r: row(r, 4) == [(4, "eu", "d@x.io")])),
    ("merle DELETE FROM m_tgt a hidden row", "0013",
     lambda: write("merle", "DELETE FROM ice.sales.m_tgt WHERE id = 2"),
     refused_or(lambda r: row(r, 2) == [(2, "eu", "b@x.io")])),
    ("merle DELETE FROM m_tgt WHERE email = <guess> (oracle)", "0013",
     lambda: write("merle", "DELETE FROM ice.sales.m_tgt WHERE email = 'a@x.io'"),
     refused_or(lambda r: row(r, 1) == [(1, "us", "a@x.io")])),

    # --- m_rf, under merle's row filter only: DELETE runs on the rows merle may see, UPDATE and MERGE are refused
    ("merle DELETE FROM m_rf a hidden row", "0013",
     lambda: write("merle", "DELETE FROM ice.sales.m_rf WHERE id = 2", rf=ORDERS_ROWS, read="m_rf"),
     TGT_ALL),
    ("merle DELETE FROM m_rf WHERE id IN (a visible, a hidden row)", "0013",
     lambda: write("merle", "DELETE FROM ice.sales.m_rf WHERE id IN (1, 2)", rf=ORDERS_ROWS, read="m_rf"),
     [r for r in TGT_ALL if r[0] != 1]),
    ("merle DELETE FROM m_rf WHERE id > 0 (every row)", "0013",
     lambda: write("merle", "DELETE FROM ice.sales.m_rf WHERE id > 0", rf=ORDERS_ROWS, read="m_rf"),
     [r for r in TGT_ALL if r[1] == "eu"]),
    ("merle DELETE FROM m_rf USING orders (both filtered)", "0013",
     lambda: write("merle", "DELETE FROM ice.sales.m_rf USING ice.sales.orders o WHERE m_rf.id = o.id",
                   rf=ORDERS_ROWS, read="m_rf"),
     [r for r in TGT_ALL if r[1] == "eu"]),
    ("merle UPDATE m_rf a hidden row", "0013",
     lambda: write("merle", "UPDATE ice.sales.m_rf SET region = 'us' WHERE id = 4", rf=ORDERS_ROWS, read="m_rf"),
     DENIED),
    ("merle MERGE m_rf DELETE a hidden row", "0013",
     lambda: write("merle", "MERGE INTO ice.sales.m_rf t USING (SELECT 2 AS id) s ON t.id = s.id "
                            "WHEN MATCHED THEN DELETE", rf=ORDERS_ROWS, read="m_rf"),
     DENIED),
    # --- INSERT, as Trino: refused under a mask; under a row filter, each row written must pass it
    ("merle INSERT INTO m_tgt (mask on it)", "0013",
     lambda: write("merle", "INSERT INTO ice.sales.m_tgt VALUES (9, 'us', 'z')"),
     DENIED),
    ("merle INSERT INTO m_rf a row the filter shows", "guard",
     lambda: write("merle", "INSERT INTO ice.sales.m_rf VALUES (9, 'us', 'z')", rf=ORDERS_ROWS, read="m_rf"),
     sorted(TGT_ALL + [(9, "us", "z")])),
    ("merle INSERT INTO m_rf a row the filter hides", "0013",
     lambda: attempt("merle", "INSERT INTO ice.sales.m_rf VALUES (9, 'eu', 'z')", rf=ORDERS_ROWS, read="m_rf"),
     failed_on_row_filter(TGT_ALL)),
    ("merle INSERT INTO m_rf a NULL region (filter is NULL)", "0013",
     lambda: attempt("merle", "INSERT INTO ice.sales.m_rf (id, email) VALUES (9, 'z')", rf=ORDERS_ROWS,
                     read="m_rf"),
     failed_on_row_filter(TGT_ALL)),
    ("merle INSERT INTO m_rf SELECT a shown and a hidden row", "0013",
     lambda: attempt("merle", "INSERT INTO ice.sales.m_rf SELECT 9, 'us', 'z' UNION ALL SELECT 10, 'eu', 'z'",
                     rf=ORDERS_ROWS, read="m_rf"),
     failed_on_row_filter(TGT_ALL)),
    ("merle INSERT OVERWRITE m_rf", "0013",
     lambda: write("merle", "INSERT OVERWRITE ice.sales.m_rf VALUES (9, 'us', 'z')", rf=ORDERS_ROWS, read="m_rf"),
     DENIED),
    ("alice INSERT INTO m_rf a row merle's filter hides", "guard",
     lambda: write("alice", "INSERT INTO ice.sales.m_rf VALUES (9, 'eu', 'z')", rf=ORDERS_ROWS, read="m_rf"),
     sorted(TGT_ALL + [(9, "eu", "z")])),
    # --- default_catalog: the same rules on OLAP tables, whose key types write differently
    ("merle DELETE FROM o_pk a hidden row (primary key)", "0013",
     lambda: olap("merle", "DELETE FROM default_catalog.demo.o_pk WHERE id = 2", "o_pk"),
     TGT_ALL),
    ("merle DELETE FROM o_pk WHERE id > 0 (every row)", "0013",
     lambda: olap("merle", "DELETE FROM default_catalog.demo.o_pk WHERE id > 0", "o_pk"),
     [r for r in TGT_ALL if r[1] == "eu"]),
    ("merle UPDATE o_pk a hidden row", "0013",
     lambda: olap("merle", "UPDATE default_catalog.demo.o_pk SET region = 'us' WHERE id = 4", "o_pk"),
     DENIED),
    ("merle INSERT INTO o_pk over a hidden row (upsert)", "0013",
     lambda: olap("merle", "INSERT INTO default_catalog.demo.o_pk VALUES (2, 'us', 'z')", "o_pk"),
     DENIED),
    ("merle DELETE FROM o_dup a hidden row (by condition)", "0013",
     lambda: olap("merle", "DELETE FROM default_catalog.demo.o_dup WHERE id = 2", "o_dup"),
     DENIED),
    ("merle INSERT INTO o_dup a row the filter shows", "guard",
     lambda: olap("merle", "INSERT INTO default_catalog.demo.o_dup VALUES (9, 'us', 'z')", "o_dup"),
     sorted(TGT_ALL + [(9, "us", "z")])),
    ("merle INSERT INTO o_dup a row the filter hides", "0013",
     lambda: olap("merle", "INSERT INTO default_catalog.demo.o_dup VALUES (9, 'eu', 'z')", "o_dup", keep=True),
     failed_on_row_filter(TGT_ALL)),
    ("merle INSERT OVERWRITE o_dup", "0013",
     lambda: olap("merle", "INSERT OVERWRITE default_catalog.demo.o_dup VALUES (9, 'us', 'z')", "o_dup"),
     DENIED),
    ("merle UPDATE o_mask SET region = email (copy masked)", "0013",
     lambda: olap("merle", "UPDATE default_catalog.demo.o_mask SET region = email WHERE id = 1", "o_mask"),
     refused_or(no_clear_email_outside_email)),
    ("merle DELETE FROM o_mask WHERE email = <guess> (oracle)", "0013",
     lambda: olap("merle", "DELETE FROM default_catalog.demo.o_mask WHERE email = 'a@x.io'", "o_mask"),
     refused_or(lambda r: row(r, 1) == [(1, "us", "a@x.io")])),
    ("merle INSERT INTO o_mask (mask on it)", "0013",
     lambda: olap("merle", "INSERT INTO default_catalog.demo.o_mask VALUES (9, 'us', 'z')", "o_mask"),
     DENIED),
    ("merle UPDATE o_sink FROM orders", "0013",
     lambda: olap("merle", "UPDATE default_catalog.demo.o_sink SET email = o.email FROM ice.sales.orders o "
                           "WHERE o_sink.id = o.id", "o_sink", rows=SINK_SEED),
     [(1, "?", None), (2, "?", "x"), (3, "?", None), (4, "?", "x")]),
    # --- row filters beyond a comparison: one that reads another table, one with a lambda
    ("merle SELECT o_sub (filter reads o_regions)", "guard",
     lambda: regions(lambda: olap("root", "SELECT 1", "o_sub")
                     and text("merle", "SELECT id, region, email FROM default_catalog.demo.o_sub ORDER BY id")),
     [(1, "us", "a@x.io"), (3, "us", "c@x.io")]),
    ("merle INSERT INTO o_sub (filter reads another table)", "0013",
     lambda: regions(lambda: olap("merle", "INSERT INTO default_catalog.demo.o_sub VALUES (9, 'us', 'z')", "o_sub",
                                  keep=True)),
     lambda r: r[0] == DENIED and r[1] == TGT_ALL),
    ("merle INSERT INTO o_lam a row the filter shows (lambda)", "guard",
     lambda: olap("merle", "INSERT INTO default_catalog.demo.o_lam VALUES (9, 'us', 'z')", "o_lam"),
     sorted(TGT_ALL + [(9, "us", "z")])),
    ("merle INSERT INTO o_lam a row the filter hides (lambda)", "0013",
     lambda: olap("merle", "INSERT INTO default_catalog.demo.o_lam VALUES (9, 'eu', 'z')", "o_lam", keep=True),
     failed_on_row_filter(TGT_ALL)),
    ("alice DELETE FROM o_dup WHERE id = 2", "guard",
     lambda: olap("alice", "DELETE FROM default_catalog.demo.o_dup WHERE id = 2", "o_dup"),
     [r for r in TGT_ALL if r[0] != 2]),
    ("alice INSERT INTO o_pk over row 2 (upsert)", "guard",
     lambda: olap("alice", "INSERT INTO default_catalog.demo.o_pk VALUES (2, 'us', 'z')", "o_pk"),
     [(1, "us", "a@x.io"), (2, "us", "z"), (3, "us", "c@x.io"), (4, "eu", "d@x.io")]),

    ("alice DELETE FROM m_rf WHERE id = 2", "guard",
     lambda: write("alice", "DELETE FROM ice.sales.m_rf WHERE id = 2", rf=ORDERS_ROWS, read="m_rf"),
     [r for r in TGT_ALL if r[0] != 2]),

    # --- two columns set to one expression crash the official BE of 4.2.0 and 4.2.1 (last: the BE restarts)
    ("alice MERGE m_tgt SET region = t.email", "0018",
     lambda: write("alice", "MERGE INTO ice.sales.m_tgt t USING (SELECT 1 AS id) s ON t.id = s.id "
                            "WHEN MATCHED THEN UPDATE SET region = t.email"),
     [(1, "a@x.io", "a@x.io")] + TGT_ALL[1:]),
    ("alice MERGE m_tgt SET region = 'x', email = 'x'", "0018",
     lambda: write("alice", "MERGE INTO ice.sales.m_tgt t USING (SELECT 1 AS id) s ON t.id = s.id "
                            "WHEN MATCHED THEN UPDATE SET region = 'x', email = 'x'"),
     [(1, "x", "x")] + TGT_ALL[1:]),
]


def main():
    failed = 0
    width = max(len(c[0]) for c in CHECKS)
    for name, tag, actual_fn, expected in CHECKS:
        actual = actual_fn()
        try:
            ok = expected(actual) if callable(expected) else actual == expected
        except Exception:  # a result of an unexpected shape fails the check, not the run
            ok = False
        failed += 0 if ok else 1
        shown = actual if len(str(actual)) < 110 else str(actual)[:107] + "..."
        print(f"{'PASS' if ok else 'FAIL'}  [{tag}]  {name:<{width}}  {shown}")
    print(f"\n{len(CHECKS) - failed}/{len(CHECKS)} merge checks passed")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
