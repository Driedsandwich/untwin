# Examples

Four experiments to try untwin on, with every command. Run them in Bash on the worker, as a user who can use `vx`, `jq` and `python3`, with `VIRTAX_API`, `VIRTAX_API_KEY` and the `untwin` alias set as in the main README:

    cd examples
    source lab.sh

With several workers, set `UNTWIN_WORKER` to this host's name from `vx node list`. `setup` then passes it to `vx machine create --on`. Also start each example untwin command with `untwin ${UNTWIN_WORKER:+--worker "$UNTWIN_WORKER"}`.

`lab.sh` makes the machines and writes every returned id to `~/untwin-lab/ids`. When you are done, or if a step failed, this removes exactly those. If a create was never answered, `lab_clean` names it, leaves it to you and returns 1:

    lab_clean

## Redis: a read that writes

    setup redis docker.io/library/redis:7.4 redis-server --save "" --appendonly no &&
      ready redis-cli ping &&
      vx machine exec "$M" -- redis-cli -e eval 'for i=0,299999 do redis.call("SET","k:"..i,string.rep("x",100)) end return redis.call("DBSIZE")' 0 &&
      ready sh -c "redis-cli info memory | grep -q 'mem_overhead_db_hashtable_rehashing:0'" &&
      point

The `DBSIZE` line should say 300000. The last wait lets Redis finish growing its key table. A point captured in the middle of that keeps some of the work for every fork to repeat, and the numbers then depend on the moment of the capture. [`get.sh`](get.sh) only reads those keys. [`get-no-touch.sh`](get-no-touch.sh) differs in one word: `CLIENT NO-TOUCH on` where the first says `off`. Both fail unless all 300,000 keys were there.

    untwin trace --point "$POINT" --command-file get.sh
    untwin compare --point "$POINT" --repeat 5 --before "$(cat get.sh)" --after "$(cat get-no-touch.sh)"

## Python: the same loop over two layouts

[`python_read.py`](python_read.py) holds 400,000 numbers and only reads them, first with each number in its own small list, then all in one array.

    LIST= ARRAY=
    READ='rm -f /done; echo read > /cmd; while [ ! -s /done ]; do sleep .05; done'
    layout() {
      setup "py-$1" docker.io/library/python:3.13-slim env KIND=$1 python3 -c "$(cat python_read.py)" &&
        ready test -e /ready && point
    }
    layout list && LIST=$POINT
    layout array && ARRAY=$POINT

    untwin trace --point "$LIST" -- sh -c "$READ"
    untwin compare --repeat 5 --point "$LIST" --point-after "$ARRAY" --before "$READ" --after "$READ"

## Postgres: a cache every fork fills again

The fix here is not in the command but in the moment of the capture. One machine gives two points: one right after the table was loaded, when the shared buffers hold about a tenth of it, and one after `pg_prewarm` has read all of it into them.

    sql() { vx machine exec "$M" -- psql -U postgres postgres -Atc "$1" </dev/null; }
    COLD= WARM=
    MEMORY=512M setup postgres docker.io/library/postgres:17 env POSTGRES_PASSWORD=x docker-entrypoint.sh postgres -c shared_buffers=256MB &&
      ready env PGPASSWORD=x psql -h 127.0.0.1 -U postgres -c 'select 1' &&
      vx machine exec "$M" -- pgbench -i -s 10 -U postgres postgres </dev/null &&
      sql "create extension pg_prewarm" && sql checkpoint &&
      point && COLD=$POINT &&
      sql "select sum(pg_prewarm(c)) from unnest(array['pgbench_accounts', 'pgbench_accounts_pkey']::regclass[]) c" &&
      point && WARM=$POINT

Run the rest only if `echo "$COLD $WARM"` shows two points:

    BENCH='pgbench -n -S -c 4 -t 10000 --random-seed=1 -U postgres postgres'
    untwin trace --point "$COLD" -- $BENCH
    untwin compare --repeat 5 --point "$COLD" --point-after "$WARM" --before "$BENCH" --after "$BENCH"

The connection in `ready` goes over TCP because the image's setup phase answers only on the socket. `select heap_blks_read, idx_blks_read from pg_statio_user_tables` before and after the `pgbench` run in a fork shows how much it read into the shared buffers.

## Known writers: does untwin name the right one?

[`known_writers.c`](known_writers.c) writes a fixed set of pages from each of its functions. Before the capture it writes down which guest page each function will touch, so [`check_known.py`](check_known.py) can check untwin's report page by page. It needs `gcc` with a static libc, and root inside the guest to read page numbers, which this image gives.

    gcc -O1 -static -o "$UNTWIN_LAB/known_writers" known_writers.c &&
      setup known docker.io/library/busybox:1.37 sleep 1000000 &&
      vx machine fs write "$M" /known_writers --mode 755 --input "$UNTWIN_LAB/known_writers" &&
      vx machine exec "$M" -- sh -c 'setsid /known_writers serve >/serve.log 2>&1 &' &&
      ready test -e /run-first-ready -a -e /run-second-ready &&
      vx machine exec "$M" -- cat /pages-first /pages-second > "$UNTWIN_LAB/pages.txt" &&
      point

    untwin --json trace --point "$POINT" -- /known_writers go > "$UNTWIN_LAB/known.json" &&
      python3 check_known.py "$UNTWIN_LAB/known.json" "$UNTWIN_LAB/pages.txt"

If it does not become ready, `vx machine exec "$M" -- cat /serve.log` says why.
