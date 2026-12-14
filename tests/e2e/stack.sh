# The start-up of the StarRocks e2e stack, shared by run.sh and probe.sh. Source it; it runs nothing.
#
# The caller sets: IMAGE HERE NAME NET WORK PY SR_PORT SR_HTTP_PORT FE_FLIGHT_PORT BE_FLIGHT_PORT S3_PORT
# RANGER_PORT REST_IMAGE S3_IMAGE FE_CONF BE_CONF, and RANGER_PID= (set here by stack_fake_ranger).
# It may set, before calling the functions:
#   POLICY_ARGS    extra arguments of policies.py (probe.sh: --probe)
#   SR_RUN_ARGS    extra arguments of the StarRocks `docker run` (published ports, mounts)
#   STACK_CONTAINERS  the containers stack_cleanup removes (default: the three of run.sh)
# The functions are meant to be called in the order of this file.
POLICY_ARGS=()
SR_RUN_ARGS=()
# PostgreSQL, pinned by tag and digest (docker buildx imagetools inspect, 2026-11-12), and its JDBC driver from
# Maven Central, pinned by version and sha256 (its sha1 matches the .sha1 Maven Central publishes).
PG_IMAGE=postgres:17.6@sha256:00bc86618629af00d2937fdc5a5d63db3ff8450acf52f0636ec813c7f4902929
PG_DRIVER=postgresql-42.7.8.jar
PG_DRIVER_URL=https://repo1.maven.org/maven2/org/postgresql/postgresql/42.7.8/$PG_DRIVER
PG_DRIVER_SHA256=2a32a9dcbc42d67a50ad3a0de5efd102c8d2be46720045f2cbd6689f160ab7c7
STACK_CONTAINERS=("$NAME-sr" "$NAME-rest" "$NAME-s3")

stack_cleanup() {
    if [ "${KEEP:-0}" = 1 ]; then
        echo "KEEP=1: containers $NAME-* and fake Ranger (pid $RANGER_PID) left running; work dir $WORK"
        return
    fi
    [ -n "$RANGER_PID" ] && kill "$RANGER_PID" 2>/dev/null || true
    docker rm -f "${STACK_CONTAINERS[@]}" >/dev/null 2>&1 || true
    docker network rm "$NET" >/dev/null 2>&1 || true
    rm -rf "$WORK"
}

stack_venv() {
    if [ ! -x "$HERE/.venv/bin/python" ]; then
        python3 -m venv "$HERE/.venv"
        "$HERE/.venv/bin/pip" -q install -r "$HERE/requirements.txt"
        "$HERE/.venv/bin/pip" -q install --no-deps -r "$HERE/requirements-paimon.txt"
    fi
}

# Write the policies and tags, and serve them from a fake Ranger Admin on the host.
stack_fake_ranger() {
    "$PY" -I "$HERE/policies.py" "$HERE/servicedef-starrocks.json" "$HERE/servicedef-tag.json" "$WORK/policies.json" \
        "$WORK/tags.json" ${POLICY_ARGS[@]+"${POLICY_ARGS[@]}"}
    "$PY" -I "$HERE/fakeranger.py" "$WORK/policies.json" "$WORK/tags.json" "$RANGER_PORT" 2> "$WORK/ranger.log" &
    RANGER_PID=$!
}

stack_network() {
    docker rm -f "${STACK_CONTAINERS[@]}" >/dev/null 2>&1 || true
    docker network rm "$NET" >/dev/null 2>&1 || true
    docker network create "$NET" >/dev/null
}

stack_rustfs() {
    docker run -d --name "$NAME-s3" --network "$NET" --network-alias s3 -p "$S3_PORT:9000" \
        -e RUSTFS_ACCESS_KEY=e2e -e RUSTFS_SECRET_KEY=e2esecret "$S3_IMAGE" >/dev/null
}

stack_iceberg_rest() {
    docker run -d --name "$NAME-rest" --network "$NET" --network-alias iceberg-rest \
        -e CATALOG_WAREHOUSE=s3://warehouse/ -e CATALOG_IO__IMPL=org.apache.iceberg.aws.s3.S3FileIO \
        -e CATALOG_S3_ENDPOINT=http://s3:9000 -e CATALOG_S3_PATH__STYLE__ACCESS=true \
        -e AWS_ACCESS_KEY_ID=e2e -e AWS_SECRET_ACCESS_KEY=e2esecret -e AWS_REGION=us-east-1 \
        "$REST_IMAGE" >/dev/null
}

# PostgreSQL on the network as pg:5432, database sales, user postgres / pgsecret. The caller adds $NAME-pg to
# STACK_CONTAINERS.
stack_postgres() {
    docker run -d --name "$NAME-pg" --network "$NET" --network-alias pg \
        -e POSTGRES_PASSWORD=pgsecret -e POSTGRES_DB=sales "$PG_IMAGE" >/dev/null
    for _ in $(seq 1 30); do
        # Over TCP: the image's init server listens on the socket only, and restarts before it is ready.
        docker exec "$NAME-pg" pg_isready -h 127.0.0.1 -U postgres -d sales >/dev/null 2>&1 && return 0
        sleep 2
    done
    echo "Postgres never became ready" >&2
    return 1
}

# stack_pg_driver <dir>: download the PostgreSQL JDBC driver into <dir> and check its sha256. Maven Central
# answers an error now and then (a tag build failed on one with curl exit 22): retry before failing the run.
stack_pg_driver() {
    curl -sSfL --retry 4 --retry-all-errors --retry-delay 5 -o "$1/$PG_DRIVER" "$PG_DRIVER_URL"
    echo "$PG_DRIVER_SHA256  $1/$PG_DRIVER" | shasum -a 256 -c - >/dev/null \
        || { echo "$PG_DRIVER: sha256 mismatch" >&2; exit 1; }
}

# Take fe.conf and be.conf out of the image and edit them into $WORK.
stack_conf() {
    docker run --rm --entrypoint cat "$IMAGE" "$FE_CONF/fe.conf" > "$WORK/fe.conf"
    printf '\naccess_control = ranger\narrow_flight_port = %s\n' "$FE_FLIGHT_PORT" >> "$WORK/fe.conf"
    # Arrow needs java.nio opened; the official fe.conf does not, so Flight SQL fails without it.
    sed -i.bak 's#^JAVA_OPTS="#JAVA_OPTS="--add-opens=java.base/java.nio=ALL-UNNAMED #' "$WORK/fe.conf"
    docker run --rm --entrypoint cat "$IMAGE" "$BE_CONF/be.conf" > "$WORK/be.conf"
    printf '\narrow_flight_port = %s\n' "$BE_FLIGHT_PORT" >> "$WORK/be.conf"
}

stack_starrocks() {
    docker run -d --name "$NAME-sr" --network "$NET" -p "$SR_PORT:9030" -p "$SR_HTTP_PORT:8030" \
        -p "$FE_FLIGHT_PORT:$FE_FLIGHT_PORT" -p "$BE_FLIGHT_PORT:$BE_FLIGHT_PORT" \
        --add-host host.docker.internal:host-gateway \
        -v "$WORK/fe.conf:$FE_CONF/fe.conf" -v "$WORK/be.conf:$BE_CONF/be.conf" \
        -v "$HERE/ranger-starrocks-security.xml:$FE_CONF/ranger-starrocks-security.xml:ro" \
        -v "$HERE/ranger-starrocks-audit.xml:$FE_CONF/ranger-starrocks-audit.xml:ro" \
        ${SR_RUN_ARGS[@]+"${SR_RUN_ARGS[@]}"} \
        "$IMAGE" >/dev/null
}

root() { docker exec -i "$NAME-sr" mysql -h127.0.0.1 -P9030 -uroot "$@"; }

stack_wait_starrocks() {
    echo "waiting for StarRocks ($IMAGE)"
    for _ in $(seq 1 90); do
        if root -e 'SHOW BACKENDS\G' 2>/dev/null | grep -q 'Alive: true'; then break; fi
        if docker ps -a --filter "name=$NAME-sr" --format '{{.Status}}' | grep -q Exited; then
            docker logs "$NAME-sr" 2>&1 | tail -20
            exit 1
        fi
        sleep 5
    done
    root -N -e 'SELECT current_version()'
}

stack_bucket() {
    "$PY" -I - "$S3_PORT" <<'EOF'
import sys, boto3
s3 = boto3.client("s3", endpoint_url=f"http://127.0.0.1:{sys.argv[1]}", aws_access_key_id="e2e",
                  aws_secret_access_key="e2esecret", region_name="us-east-1")
s3.create_bucket(Bucket="warehouse")
EOF
}

stack_seed() {
    root <<'EOF'
CREATE DATABASE demo;
CREATE TABLE demo.customers (id BIGINT, phone VARCHAR(64), grade VARCHAR(16))
    DUPLICATE KEY(id) DISTRIBUTED BY HASH(id) BUCKETS 1 PROPERTIES ('replication_num' = '1');
INSERT INTO demo.customers VALUES (1, '010-1111-2222', 'A'), (2, '010-3333-4444', 'A'), (3, '010-5555-6666', 'B');
CREATE MATERIALIZED VIEW demo.customers_by_grade AS SELECT grade, count(id) FROM demo.customers GROUP BY grade;
CREATE EXTERNAL CATALOG ice PROPERTIES (
    "type" = "iceberg", "iceberg.catalog.type" = "rest", "iceberg.catalog.uri" = "http://iceberg-rest:8181",
    "aws.s3.endpoint" = "http://s3:9000", "aws.s3.enable_path_style_access" = "true",
    "aws.s3.access_key" = "e2e", "aws.s3.secret_key" = "e2esecret", "aws.s3.region" = "us-east-1");
CREATE DATABASE ice.sales;
CREATE TABLE ice.sales.orders (id BIGINT, region STRING, email STRING);
CREATE USER alice IDENTIFIED BY 'alicepw';
CREATE USER bob IDENTIFIED BY 'bobpw';
CREATE USER eve IDENTIFIED BY 'evepw';
CREATE USER svc IDENTIFIED BY 'svcpw';
CREATE USER mallory IDENTIFIED BY 'mallorypw';
CREATE USER tina IDENTIFIED BY 'tinapw';
CREATE USER merle IDENTIFIED BY 'merlepw';
CREATE USER seeder IDENTIFIED BY 'seederpw';
EOF
    # root's row filter on orders (policies.py) refuses the eu rows (patch 0013): seeder has no policy on it.
    docker exec -i "$NAME-sr" mysql -h127.0.0.1 -P9030 -useeder -pseederpw <<'EOF'
INSERT INTO ice.sales.orders VALUES (1, 'us', 'a@x.io'), (2, 'eu', 'b@x.io'), (3, 'us', 'c@x.io'), (4, 'eu', 'd@x.io');
EOF
}

# The AuditLoader plugin, when the image ships it (egret's images do, the official ones do not): the
# table egret creates on every engine, a loader user with INSERT on it only, a 5 second batch.
stack_auditloader() {
    if docker exec "$NAME-sr" test -f /opt/egret/auditloader.zip; then
        root < "$HERE/audit-table.sql"
        root -e "CREATE USER egret_audit IDENTIFIED BY 'auditpw'"
        root -e 'INSTALL PLUGIN FROM "/opt/egret/auditloader.zip" PROPERTIES ("user" = "egret_audit", "password" = "auditpw", "max_batch_interval_sec" = "5", "frontend_host_port" = "127.0.0.1:8030")'
        root -e 'SHOW PLUGINS\G' | grep -E 'Name: AuditLoader|Status' | head -4
        # StarRocks hands audit events only to the audit plugins it knew at its last refresh, once a minute
        # (AuditEventProcessor.UPDATE_PLUGIN_INTERVAL_MS): wait until a probe statement reaches the table.
        echo "waiting for the AuditLoader to receive events"
        for _ in $(seq 1 60); do
            root -N -e "SELECT 'egret-audit-probe'" >/dev/null
            n=$(root -N -e "SELECT count(*) FROM starrocks_audit_db__.starrocks_audit_tbl__ WHERE stmt LIKE '%egret-audit-probe%' AND \`user\` = 'root' AND stmt NOT LIKE '%starrocks_audit_tbl__%'")
            if [ "$n" != 0 ]; then
                echo "AuditLoader is loading"
                AUDITLOADER_LOADING=1
                break
            fi
            sleep 2
        done
    else
        echo "this image ships no AuditLoader: the audit checks will fail"
    fi
}

# stack_wait_policies [version [after]]: wait (60 s) until the plugin asks with lastKnownVersion=<version>
# (default 1), on a ranger.log line after the first <after> lines (default 0: the whole log). A caller that
# publishes a new version passes the log's line count from before the publish, so an older line cannot match.
stack_wait_policies() {
    local version=${1:-1} after=${2:-0}
    echo "waiting for the Ranger plugin to load the policies (version $version)"
    for _ in $(seq 1 30); do
        stack_policy_seen "$version" "$after" && break
        sleep 2
    done
    stack_policy_seen "$version" "$after" || { echo "plugin never loaded policy version $version" >&2; exit 1; }
}

# One awk over the file, not tail | grep -q: under pipefail an early grep exit can fail the pipeline.
stack_policy_seen() {
    awk -v v="$1" -v after="$2" 'NR > after && $0 ~ ("lastKnownVersion=" v "([^0-9]|$)") { found = 1 }
        END { exit !found }' "$WORK/ranger.log" 2>/dev/null
}

stack_wait_tags() {
    # A service whose definition carries a TagEnricher makes the plugin fetch the tags on its own poll.
    echo "waiting for the Ranger plugin to download the tags"
    for _ in $(seq 1 30); do
        grep -q '/tags/' "$WORK/ranger.log" 2>/dev/null && break
        sleep 2
    done
    if grep -q '/tags/' "$WORK/ranger.log"; then
        echo "tag downloads: $(grep -c '/tags/' "$WORK/ranger.log") ($(grep '/tags/' "$WORK/ranger.log" | head -1))"
    else
        echo "the plugin never requested the tags"
    fi
}
