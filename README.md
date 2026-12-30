# egret-starrocks

StarRocks images with security patches that egret needs before StarRocks can serve governed data
(Ranger grants, column masks, row filters) to users who write their own SQL.

This is **not an official StarRocks build**. It is the official release image of the tag in
[`UPSTREAM`](UPSTREAM) with two FE jars (`fe-core`, `fe-spi`) rebuilt from that tag plus
[`patches/`](patches). Every other file in the image, and the CN/BE images, are the official ones.

This repository and its images are public. Patch `0001` fixes an issue that was reported privately to
the StarRocks security team on 2026-11-02 and published here the same day, before an upstream fix:
until a StarRocks release contains it, any StarRocks with Iceberg catalogs is exposed (see the table).

## Patches

| Patch | Fixes | Upstream |
|---|---|---|
| `0001` | Iceberg metadata tables (`t$files`, `t$entries`, `t$manifests`, `t$partitions`, `t$snapshots`, ...) were read without any privilege check, exposing per-column bounds, partition values and row counts of `t` to any user, and the bounds of masked columns and filtered rows to masked/filtered users. Reading one now needs table-level SELECT on `t` and is refused (error 5210) when a row access or masking policy on `t` applies to the user. Since `4.2.0-egret.2` the four that hold nothing of `t`'s rows stay readable under a policy, as a time travel needs them to find a snapshot: `history`, `refs`, `metadata_log_entries` and `properties`; every other type, `snapshots` included (its summary counts records and can list partition values) and any type added later, is refused. | Reported to the StarRocks security team on 2026-11-02; no upstream issue or fix yet. Published here 2026-11-02. |
| `0002` | Ranger column masks and row filters were not applied to statements run through `PREPARE`/`EXECUTE` or the MySQL binary protocol (`COM_STMT_PREPARE`/`COM_STMT_EXECUTE`), which egret's StarRocks connector uses for parameterised queries. | Public: issue [#78176](https://github.com/StarRocks/starrocks/issues/78176), PR [#78368](https://github.com/StarRocks/starrocks/pull/78368) (original author kept; since `4.2.1-egret.1` only its `PrepareStmt` part, as 4.2.1 has the `PIVOT` part). |
| `0003` | A row access or column masking policy rewrote an Iceberg table into a subquery that selected the hidden columns `_file` (the data file's object-store path) and `_pos` as ordinary ones, so `SELECT *` returned two extra columns only for users under a policy: a different result shape per user, broken `INSERT ... SELECT *`, and Iceberg views over `SELECT *` failing for those users. `*` now skips them under a policy as it does without one; a statement can still name them (an Iceberg DELETE reads them through the same rewrite). | No upstream issue or fix yet (found 2026-11-02; egret KI-337/KI-304). |
| `0005` | `SHOW CREATE CATALOG` had no privilege check: any user who could log in read every external catalog's properties (endpoints, warehouse, the first and last characters of its keys). It now needs a privilege on the catalog, as `SHOW CATALOGS` does to list it. | No upstream issue or fix yet. |
| `0006` | `FILES()` had no privilege: any user read and wrote object storage through it with no table privilege, mask or row filter, and with `aws.s3.use_instance_profile` through the BE's own cloud identity. A use of it (`SELECT ... FROM FILES`, `INSERT INTO FILES`, `DESC FILES`) now needs OPERATE on SYSTEM (error 5211) when it would run with the cluster's identity, by the rule of `0009`: since `4.2.0-egret.2`, with the user's own credentials for the store it needs no privilege, as it reaches nothing the user could not reach with any other client (`4.2.0-egret.1` refused every use). HDFS and local paths always need it. | Open upstream: [#79980](https://github.com/StarRocks/starrocks/issues/79980), [#80233](https://github.com/StarRocks/starrocks/issues/80233). |
| `0007` | A materialized view's refresh reads its base tables without its user's masks and row filters and stores the result, so a user under both could create a materialized view over the table and read it all in the clear. Creating one over a table where such a policy applies to the creator is refused (error 5212), and a refresh stops once its user comes under one. Strict by design: the refusal does not look at which columns the view reads. Not covered: rows a refresh stored before its user came under a policy stay in the view, readable by whoever may read the view. | No upstream issue or fix yet. |
| `0008` | `EXPLAIN COSTS` printed the optimizer's column statistics of every table a statement reads (minimum, maximum, null fraction, distinct count over all rows), so a user under a row filter read the range and cardinality of the rows it hides. It is now refused (error 5213) when a row access or column masking policy on such a table applies to the user; the other EXPLAIN levels print no column statistics and stay allowed. The same statistics reached the user two other ways, closed in `4.2.0-egret.2`: the plan a profile embeds with `enable_explain_in_profile` now leaves them out for such a statement, and `/api/query_dump`, which planned the query without the user's policies, applies them and is refused (HTTP 403) when the query reads such a table. | No upstream issue or fix yet. |
| `0009` | `BROKER LOAD`, `EXPORT`, `SELECT ... INTO OUTFILE` and `CREATE EXTERNAL TABLE ... ENGINE = file` accepted storage properties with no credentials of their own and then ran with the cluster's identity: an instance profile, the AWS default credential chain (which the S3 client uses whenever no keys are given), a web identity token, an Azure managed identity, a GCE service account, a keytab on the server, or the keys in be.conf. Any user, even one with no privilege, could write query results to any bucket that identity reaches. These statements now need OPERATE on SYSTEM (error 5214) unless every location is on an object store and the properties carry that store's own credentials and turn on no cluster-identity switch (the switches take precedence over keys). HDFS and local paths always need it. Since `4.2.0-egret.2` a credential counts only under the exact, case-sensitive property name the storage client reads (`AWS.S3.ACCESS_KEY` left the S3 client on the cluster's identity and got past the check), and a statement through a named broker (`WITH BROKER 'name'`, or `broker.name` for OUTFILE) always needs OPERATE: the broker reads only the Hadoop `fs.*` keys and otherwise uses its own host's credentials. | No upstream issue or fix yet. |
| `0010` | A Paimon system table (`orders$files`, `$snapshots`, `$partitions`, ...) is a separate table to Ranger, so the base table's row filter and column mask did not apply to it: a user under a row filter read every partition value, file path and per-column minimum/maximum, and the snapshot history, of the rows the filter hides (probe check C14-paimon, H7). It is now refused when a row access or column masking policy on the base table applies to the user; a user with no policy on it reads the system tables as before. Since `4.2.0-egret.2` a branch (`orders$branch_b1`), also read under a name of its own that Ranger knows no policy for, is refused the same way: the policies on `orders` did not apply to the rows of its branches. | No upstream issue or fix yet. |
| `0011` | Not a security fix. `DROP TABLE ... FORCE` on an Iceberg REST catalog ignored `FORCE`: StarRocks sent `DELETE .../tables/<t>` without `purgeRequested=true`, so the catalog server (Polaris, ...) removed only the catalog entry and every data, manifest and metadata file stayed in object storage. `FORCE` now sends `purgeRequested=true`. A plain `DROP TABLE` is unchanged. A server that refuses the purge (Polaris without `polaris.config.drop-with-purge.enabled`) fails the statement and keeps the table; since `4.2.0-egret.2` the error carries the server's reason (`Failed to purge table using REST Catalog: <reason>`), which was dropped before. Reproduced on 4.1.7 with Polaris 1.5.0 (tcpdump of the REST calls, object counts in storage before and after). | No upstream issue or fix yet; 4.2.0 and `main` still ignore the argument (checked 2026-12-13). |
| `0012` | Not a security fix. On a PostgreSQL JDBC catalog, a filter on a column whose name is not all lower case failed with `zero-length delimited identifier`: StarRocks stores such a column under its quoted name (`` `"TradingDate"` ``) and quoted it a second time in the pushed-down `WHERE` (`""TradingDate""`), while the select list kept it as is. The filter now quotes a column name only when it is not already quoted, as the select list does. Column names are unchanged, so queries on existing catalogs keep working. | No upstream issue or fix yet; `main` has the same code (checked 2026-12-04), and so does 4.2.0. |
| `0013` | `MERGE INTO` (new in 4.2.0), `UPDATE` and `DELETE` were analyzed without the user's masks and row filters: the policy marking ran before the analyzer built their query, so it reached none of their relations. A user under a mask and a row filter copied every row of a table in the clear into a table they may read (`MERGE INTO t USING orders ... INSERT *`, `UPDATE t ... FROM orders`), tested hidden values through `WHEN`/`ON`/`WHERE` conditions, copied a masked column into another (`UPDATE SET region = email`), and changed or removed rows the filter hides. The relations these statements read from are now rewritten as a query's are, and the target follows Trino's rules (error 5215 when refused): a column mask on the target refuses `MERGE INTO`, `UPDATE` and `DELETE`, since a mask cannot be applied to a write without writing the masked values back or matching on them; a row filter refuses `MERGE INTO` and `UPDATE`; a `DELETE` under a row filter only runs and removes only the rows the user may see (a duplicate, aggregate or unique key table deletes by condition without reading rows, so it is refused there, and an Iceberg `DELETE` under a filter is never turned into a metadata delete of whole files). Statements the FE runs itself (statistics, history) are not marked and not checked. Measured on 4.2.0 with Iceberg v2 tables (`tests/e2e/merge_checks.py`). An `INSERT` into a table under a policy for its user wrote any row: one the user's row filter hides, or one into a table whose columns are masked for them. As in Trino, a column mask on the target now refuses the `INSERT` (error 5215), and under a row filter every row is checked as it will be stored (defaults filled in, cast to the column types): the statement fails on the first row the filter does not keep, `NULL` included, and writes nothing. An `INSERT` that can change a row already in the table is refused under a row filter: `INSERT OVERWRITE`, and an `INSERT` into a primary, unique or aggregate key table, which replaces or merges into the row with the same key. Only duplicate key, Iceberg and Hive tables are checked row by row. An `INSERT` under a row filter that reads another table (a subquery), or into a table with an `AUTO_INCREMENT` column, is refused (error 5216): its rows cannot be checked before they are stored. Measured on 4.2.0 in `default_catalog` and on Iceberg (`tests/e2e/merge_checks.py`). | Contributed upstream as [StarRocks#86939](https://github.com/StarRocks/starrocks/pull/86939) (error codes 5210 and 5211 there); subquery row filters on `INSERT`: [StarRocks#86943](https://github.com/StarRocks/starrocks/issues/86943). |
| `0014` | Not a security fix. A query on an Iceberg REST catalog table failed now and then with `Failed to get iceberg table` and a `ConcurrentModificationException` ([#15](https://github.com/egret-data/egret-starrocks/issues/15)): the table cache weighed an entry by walking the whole Iceberg `Table`, into objects its `TableOperations` shares with the catalog's other tables, and a commit in another session changed a list in there during the walk; the cache weighs inside the load, so the exception failed the statement. 4.2.1 fixes the cause ([StarRocks#82416](https://github.com/StarRocks/starrocks/pull/82416): an entry is charged only for the metadata it owns), which this patch backported to 4.2.0. What is left of the patch is a guard: the weigher never throws, a walk that fails charges the entry its shallow size and logs a warning. | The cause is fixed in 4.2.1; the guard has no upstream issue. |
| `0015` | `SET @v = (SELECT phone FROM customers)` read the table without the user's masks and row filters, and `SELECT @v` then returned the value in the clear; the same with a `SET_USER_VARIABLE` hint, whose queries run before the statement. The relations a user variable's query reads are now marked for the policy rewrite as a query's are. | No upstream issue or fix yet; `main` has the same code. |
| `0016` | Two reads of a table's rows that no policy rewrite reaches: an `EXPORT` job copies the table's tablets as stored, so a user under a row filter who holds `EXPORT` exported every row in the clear; a `[_SYNC_MV_]` read scans a synchronous materialized view's index, which holds the base table's rows and which the policy rewrite skips. Both are now refused (error 5217) when a row access or column masking policy on the table applies to the user. | No upstream issue or fix yet; `main` has the same code. |
| `0017` | Since `0002`, a statement prepared with `PREPARE` or `COM_STMT_PREPARE` was analyzed under its user's masks and row filters, but only once: the analyzer replaces a table under a policy with the policy's subquery in the prepared statement itself, and every later `EXECUTE` analyzed that statement again, so it kept the policies of the first analysis. A policy added, tightened or removed after the `PREPARE` never reached a statement prepared before it, for as long as the connection lived (a connection pool or a driver that prepares once). An `EXECUTE` of a client's prepared statement now runs the statement parsed again from the `PREPARE`'s text, under the policies in force at that `EXECUTE`; its plan is not cached, which costs the point-query plan cache for client statements. | No upstream issue or fix yet; `main` has the same code. |
| `0018` | Not a policy fix, but any user who may `MERGE` into an Iceberg table could crash the BE. The BE sink of 4.2.0 and 4.2.1 reads the `op_code` column by position. Two columns set to the same expression (`SET region = t.email`, `SET a = 'x', b = 'x'`) shared one column in the plan, and the BE read past the end of the chunk (SIGSEGV; the client gets `Backend node not found`). A source column with a low-cardinality dictionary put a decoded column behind `op_code`, and the `MERGE` failed with `Unknown op_code` or, as reported upstream, wrote nothing or the wrong operation. Every output column of a `MERGE` now has its own column, `op_code` last, and a `MERGE` is planned without the low-cardinality rewrite. | Issues [#89024](https://github.com/StarRocks/starrocks/issues/89024), [#86814](https://github.com/StarRocks/starrocks/issues/86814). Fixed in the BE by [#86845](https://github.com/StarRocks/starrocks/pull/86845) ([#87179](https://github.com/StarRocks/starrocks/pull/87179) on `branch-4.2`), in no 4.2 release as of 2026-12-30; drop the patch on a release that has it. |

Drop a patch when the upstream release in `UPSTREAM` contains it; the numbers of the others do not change. Checked
against 4.2.1 on 2026-12-30:

- `0004` (policies on HTTP SQL and Arrow Flight SQL) is dropped: 4.2.1 has
  [#78049](https://github.com/StarRocks/starrocks/pull/78049), which marks the relations at the same four places.
- `0014` is reduced to its guard: 4.2.1 has [#82425](https://github.com/StarRocks/starrocks/pull/82425).
- `0002` is reduced to prepared statements: 4.2.1 has the `PIVOT` part. The release notes list prepared statements as
  fixed too, but `AstTraverser` does not descend into a `PrepareStmt` there, and [#78368](https://github.com/StarRocks/starrocks/pull/78368) is open.
- The others were rebased; 4.2.1 contains none of them.

4.2.0 adds Iceberg metadata tables (`entries`, `all_data_files`, `all_delete_files`, `all_manifests`, `all_entries`,
`properties`); they are `MetadataTable`s, so `0001` covers them. `GET_PRESIGNED_URL` and `GET_PRESIGNED_FILE`, new in
4.2.1, sign with a storage volume's credentials and need USAGE on that volume, so they need no patch.

## Images

| Image | Base | Use |
|---|---|---|
| `ghcr.io/egret-data/egret-starrocks-fe:<tag>-egret.<n>` | `starrocks/fe-ubuntu:<tag>` | FE for the kube-starrocks operator (egret's provisioner) |
| `ghcr.io/egret-data/egret-starrocks-allin1:<tag>-egret.<n>` | `starrocks/allin1-ubuntu:<tag>` | compose / local, and the e2e |

Use the official `starrocks/cn-ubuntu:<tag>` for compute nodes: no patch touches BE/CN.
`/opt/starrocks/fe/EGRET-PATCHES.txt` (allin1: `/data/deploy/starrocks/fe/EGRET-PATCHES.txt`) lists the
patches an image carries.

## Build

Published images are built only by CI (`.github/workflows/build.yml`): every push builds and runs the
e2e, and a tag `<UPSTREAM_TAG>-egret.<EGRET_PATCH_LEVEL>` also pushes both images to GHCR. CI builds with
JDK 21, as the official jars since 4.2.0 (Java 17 bytecode), and with the thrift compiler version
of the tag's `thirdparty/vars.sh` (0.24.0 for 4.2.1); Ubuntu's `thrift-compiler` package is too old.

A local build is for development only. It needs git, JDK 21, Maven 3.9, `thrift` (same version as
CI) and `protoc` on `PATH`, Python 3, Docker.

```bash
scripts/apply.sh          # fetch the tag in UPSTREAM into work/starrocks, verify its commit, apply patches/
scripts/build-fe.sh       # build fe-spi + fe-core, copy the jars to out/
scripts/build-images.sh   # build both images (REGISTRY=... to change the registry)
tests/e2e/run.sh ghcr.io/egret-data/egret-starrocks-allin1:4.2.1-egret.1
```

## Security e2e

`tests/e2e/run.sh <allin1-image>` starts RustFS, an Iceberg REST catalog and the StarRocks image with
`access_control = ranger` on a private Docker network, and a stand-in Ranger Admin on the host that
serves the policies in `tests/e2e/policies.py`. `tests/e2e/checks.py` then reads through every path
(text protocol, SQL `PREPARE`, binary protocol, `EXECUTE AS` + binary protocol, Iceberg tables with
`plan_mode = distributed`, metadata tables) as users with no policy, with a mask and a row filter,
and with plain grants, and fails on any result the policies do not allow. `tests/e2e/merge_checks.py` does the
same for `MERGE INTO`, `UPDATE`, `DELETE` and `INSERT`, on Iceberg v2 tables and on OLAP tables in
`default_catalog`: what they read from a table under a policy, and what they may do to a target under one.

Run it against the official image too: the checks tagged with a patch number must fail there, which
shows that each check detects what its patch fixes. Checks tagged `-` (controls) and `guard` (a
behaviour a patch must not break) pass on both.

Result on 2026-12-30 with `0018` added (to be `4.2.1-egret.2`): 69/69 checks, 60/60 `MERGE INTO`/`UPDATE`/`DELETE`/
`INSERT` checks and 10/10 audit checks passed. Against the official `starrocks/allin1-ubuntu:4.2.1`: 36/69 and 14/60;
both `0018` checks fail there with the BE crash.

Result on 2026-12-30 against `4.2.1-egret.1`: 69/69 checks, 58/58 `MERGE INTO`/`UPDATE`/`DELETE`/`INSERT` checks and
10/10 audit checks passed. Against the official `starrocks/allin1-ubuntu:4.2.1`: 36/69 and 14/58, the controls and
guards; every check tagged with a patch number fails there, and no control or guard does. The four `0002` checks read
clear values through `PREPARE` and the binary protocol there, so 4.2.1 does not fix prepared statements. The HTTP SQL,
Arrow Flight SQL and `PIVOT` checks pass on it and are controls now. One `0013` check (`UPDATE SET region = t.email`)
fails there with a BE error rather than with a masked value copied, so it does not show the leak by itself
(the BE crash `0018` works around).

Result on 2026-12-14 against `4.2.0-egret.2` (patches `0001` to `0017`): 69/69 checks, 58/58 `MERGE INTO`/`UPDATE`/
`DELETE`/`INSERT` checks and 10/10 audit checks passed. Against the official `starrocks/allin1-ubuntu:4.2.0`: 32/69
and 14/58, the controls and guards; every check tagged with a patch number fails there, and no control or guard
does. The audit checks fail there because the official image has no AuditLoader. `0017` has no e2e check: it needs a
policy changed between a `PREPARE` and its `EXECUTE`, which the stack's fixed Ranger policies cannot do; its unit
test (`PreparedStatementPolicyTest`) covers it.

Earlier, on 2026-12-13 against `4.2.0-egret.1` (patches `0001` to `0012` rebased onto 4.2.0): 57/57 checks and
10/10 audit checks passed, locally and in CI. Against the official `starrocks/allin1-ubuntu:4.2.0`, run with the
51 checks before `0012`'s: 25/51, and every `0001` to `0009`
check failed as on 4.1.7 (bob read clear phone numbers through `PREPARE` and the binary protocol, eve read
`orders$files` bounds, bob read every row and column through the HTTP SQL API and Arrow Flight SQL, ...), plus
the two `[tag]` checks that go through those paths; the audit checks fail there because the official image has no
AuditLoader.

With `0013` and `0014` on the same day: 57/57 checks, 54/54 `MERGE INTO`/`UPDATE`/`DELETE`/`INSERT` checks and
10/10 audit checks against `4.2.0-egret.1`. The official 4.2.0 image passes 12/54 of these, the controls and guards:
every `0013` and `0014` check fails there (merle copied `orders` in the clear into a table through `MERGE INTO ...
INSERT *`, tested hidden values through `WHEN`, `ON` and `WHERE`, copied a masked column into another, updated or
deleted rows the row filter hides, upserted over one in a primary key table, and inserted rows the filter hides).
The stack seeds `orders` as `seeder`, a user with no policy on it: root's row filter there refuses the rows it
hides since `0014`.

Result on 2026-11-03 against `4.1.7-egret.3` (patches `0001` to `0007`) with the checks for `0008` and
`0009` added: 45/51 passed, and the 6 failures were exactly those checks (bob, under a row filter, read
`id-->[1.0, 4.0, ...]` through `EXPLAIN COSTS` on orders while he may see ids 1 and 3; eve, with no grant,
reached the object store through `INTO OUTFILE` with no keys and with `aws.s3.use_instance_profile`;
mallory's `BROKER LOAD` and `ENGINE = file` table with no keys were accepted, and the load's FE then
tried the environment's credential providers). The OUTFILE and BROKER LOAD keys are redacted in
`fe.audit.log`.

Result on 2026-11-02 against `4.1.7-egret.2` (patches `0001` to `0003`) with the checks for `0004` to
`0007` added: 28/34 passed, and the 6 failures were exactly those checks (bob read clear emails and `eu`
rows through the HTTP SQL API and Arrow Flight SQL; eve, with no grant, read `SHOW CREATE CATALOG ice`;
eve and bob read the orders parquet files through `FILES()`; mallory, under a mask and a row filter,
created a materialized view over `customers`, whose refresh stored all three rows with clear phone numbers).

Result on 2026-11-02 against the official `starrocks/allin1-ubuntu:4.1.7` with the `0003` checks
added: 10/19 passed, every `0001`/`0002`/`0003` check failed; bob's `SELECT *` on `orders` returned
`_file` (`s3://warehouse/sales/orders/data/...parquet`) and `_pos` after the table's three columns.

Earlier result (patches `0001`/`0002`, 15 checks) against the official image: 8/15 passed, every
`0001`/`0002` check failed (bob read clear phone numbers and every row through `PREPARE`, the binary
protocol and `EXECUTE AS`; eve, with no policy, read `orders$files` bounds and `orders$snapshots`).
Against `ghcr.io/egret-data/egret-starrocks-allin1:4.1.7-egret.1`: 15/15 passed. With 0001's
exemption for metadata collect jobs removed (a mutation build), the `guard` check failed: bob's
Iceberg query with `plan_mode = distributed` was refused, because the collect job runs as root and the
orders row filter also applies to root.

On 4.1.7 the local build used JDK 21 with `--release 17` while the official jars were built with JDK 17 and
contained 681 more synthetic `$N` switch-map classes (no other class differed in name). From 4.2.0 the official
images run and build the FE with JDK 21, and so does CI.

## Probe: unmeasured paths

`tests/e2e/probe.sh <allin1-image>` is a second, read-oriented harness that measures paths the
patch checks above do not reach: non-Iceberg catalogs (JDBC, Hive, Paimon), stream and routine
load, and the CN/BE/FE ports from inside the engine's network namespace. Unlike `run.sh` it is
not a gate — every check prints a verdict (`ENFORCED`, `LEAK`, `BLIND`, `N/A`, `SKIP`, `ERROR`,
see `tests/e2e/probe_lib.py`); the run fails only on `BLIND` or `ERROR`. `BE_HTTP_AUTH=1` runs the
`enable_http_auth` mitigation variant. The probe starts Hive Metastore, PostgreSQL, Kafka and the
object store as the paths need them, on the `egs-probe-net` network.

Result on 2026-11-09 (verdict counts; 0 `BLIND`, 0 `ERROR` in all three runs):

| Run | ENFORCED | LEAK | N/A |
|---|---|---|---|
| official `4.1.7` | 47 | 34 | 3 |
| egret `4.1.7-egret.4` | 68 | 14 | 2 |
| egret + `enable_http_auth` | 81 | 8 | 2 |

The fork closes the catalog policy-rewrite family (C3–C13 on every connector) that leaks on the
official image; `enable_http_auth` closes the anonymous BE-HTTP family (N2–N5, N11, S8-anon);
eight leaks survive both and are tracked as follow-ups FU-1…FU-11 in the probe findings report.

Result on 2026-11-12 against `4.1.7-egret.5` (patches `0001` to `0010`), catalog group only
(`PROBE_SKIP=stream-load,routine-load,in-namespace`): 46 `ENFORCED`, 0 `LEAK`, 0 `BLIND`, 2 `N/A`,
0 `ERROR`. `C14-paimon` is now `ENFORCED` (bob and eve are refused on `orders$files`, `$snapshots` and
`$partitions`), so the catalog `LEAK` count drops by one from the `4.1.7-egret.4` run; the same group on the
official `4.1.7` image still reads `C14-paimon` as `LEAK`. `run.sh` stays green (51/51 checks, 10/10 audit).
The probe files that carry a confirmed leak are held on the `test/probe-unmeasured-paths` branch
and are not published here until those follow-ups land.

## Known limits (not patched)

- `root` is not checked by Ranger (upstream [#72198](https://github.com/StarRocks/starrocks/issues/72198)); it
  is still subject to masks and row filters. Keep its password with the operator.
- Tag policies work with no patch (measured, `[tag]` checks): when the policy download carries a
  `TagEnricher` in the service definition and a `tagPolicies` block, as Ranger Admin serves a service
  linked to a tag service, the plugin fetches `/service/tags/download/<service>` on its own and applies
  tag masks, tag row filters and tag denies, through every path. The tag attachments must use the
  StarRocks resource names (`catalog`, `database`, `table`, `column`). Without the enricher it never
  requests the tags (upstream [#67458](https://github.com/StarRocks/starrocks/issues/67458) asks for
  this; PR [#70883](https://github.com/StarRocks/starrocks/pull/70883) documents it).
- Every EXPLAIN level shows a user the estimated row count (`cardinality`) and the text of the user's own row
  filter, and `SHOW STATS META` shows the row count in the statistics: table-level metadata, as in Trino.
  The column statistics are what `0008` refuses.
- A catalog, storage volume, resource or repository an administrator creates with the cluster's identity is
  used by whoever may use it; that is the administrator's choice and `0009` does not touch it.
- Arrow Flight SQL fails on the official images unless the FE JVM gets
  `--add-opens=java.base/java.nio=ALL-UNNAMED`; the e2e adds it to test Flight SQL.
- The 4.2 images up to `4.2.1-egret.1` have the two `MERGE INTO` bugs `0018` works around: a BE crash, and
  `Unknown op_code`. On those, make the expressions of two columns differ (`concat(t.email, '')`), and run a `MERGE`
  from a native table as `MERGE /*+ SET_VAR(cbo_enable_low_cardinality_optimize=false) */ INTO ...`. The bugs are in the
  official BE, so `0018` protects only statements this FE plans.

## Moving to a new upstream release

1. Set `UPSTREAM_TAG`/`UPSTREAM_COMMIT` (and `JAR_SUFFIX` on a minor bump), reset `EGRET_PATCH_LEVEL` to 1.
2. `scripts/apply.sh`; drop patches upstream now contains, rebase the others
   (`git format-patch` from a branch on the new tag).
3. Build, run the e2e against the new official image (patch checks fail) and the new egret image
   (all pass), then tag.

## License

Apache License 2.0, as StarRocks. `NOTICE.upstream.txt` is StarRocks' NOTICE.
