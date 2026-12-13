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
  a row filter only (m_rf) runs and removes only the rows the user may see.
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
    ("alice DELETE FROM m_rf WHERE id = 2", "guard",
     lambda: write("alice", "DELETE FROM ice.sales.m_rf WHERE id = 2", rf=ORDERS_ROWS, read="m_rf"),
     [r for r in TGT_ALL if r[0] != 2]),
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
