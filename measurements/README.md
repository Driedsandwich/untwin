# Measurements

`virtax-0.1.26.tar.xz` holds the reports of our sessions on 30 December 2026. `python3 summary.py` recomputes the README's numbers from the JSON ones. `postgres-compare-3.txt` and `postgres-buffers.txt` hold their numbers as they are.

The host was a virtual machine (3 CPUs, 6 GB, Linux 7.0.0-48, nested KVM on an Intel N100) running Virtax 0.1.26 with one worker. The physical machine was busy with other jobs. The machines were built with the commands in [examples/](../examples/README.md): `redis:7.4`, `python:3.13-slim` and `busybox:1.37` with 256 MiB, `postgres:17` with 512 MiB. Each file is the standard output of one command. The table leaves out `--point` and the before and after commands, which are in [examples/](../examples/README.md):

| File | Command |
|---|---|
| `redis-get.txt` | `untwin trace --command-file get.sh` |
| `redis-get.jsonl`, `redis-no-touch.jsonl` | `untwin --json trace --repeat 3` with `get.sh`, then `get-no-touch.sh` |
| `redis-sleep.jsonl` | `untwin --json trace --repeat 3 -- sleep 3`, same point |
| `redis-compare-1.json`, `redis-compare-2.json` | `untwin --json compare --repeat 5`, on that point and on one from a second new machine |
| `python-list.jsonl`, `python-array.jsonl` | `untwin --json trace --repeat 3`, one point for each layout |
| `python-compare.json` | `untwin --json compare --repeat 5 --point-after`, the same two points |
| `known1.json` to `known3.json` | `untwin --json trace -- /known_writers go`; check them with `python3 ../examples/check_known.py known1.json known-pages.txt` |
| `postgres-cold.jsonl`, `postgres-warm.jsonl` | `untwin --json trace --repeat 3 -- pgbench -n -S -c 4 -t 10000 --random-seed=1 -U postgres postgres`, on the point captured before `pg_prewarm` and the one after it |
| `postgres-compare-1.json`, `postgres-compare-2.json` | `untwin --json compare --repeat 5 --point-after`, on those two points and on two from a second new machine |
| `postgres-compare-3.txt` | the second of those comparisons run again, without `--json` |
| `postgres-buffers.txt` | no untwin: what Postgres says is in its shared buffers at each capture, and what each of three forks of a point reads into them during the same `pgbench` run. A third new machine. Progress lines are removed |
| `postgres-default.jsonl` | the same traces on a machine with the default `shared_buffers`, not in the main README |

The pages in `docs/` come from these files too. Unpack them first, here in `measurements/`:

    tar -xJf virtax-0.1.26.tar.xz
    untwin page --before redis-get.jsonl --after redis-no-touch.jsonl --compare redis-compare-1.json \
      --title "Redis: 300,000 GETs, no write command" --before-label "300,000 GETs" \
      --after-label "The same with CLIENT NO-TOUCH on" --highlight lookupKey > redis.html

The reports do not record the image digests or the Virtax version. Those are written here by hand.
