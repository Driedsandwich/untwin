# shellcheck shell=bash
# Source this in Bash: it makes the example machines, and removes them again. It needs jq, flock and timeout.
# Each create is noted in $UNTWIN_LAB/ids before the request, and its id when the answer comes.
export UNTWIN_LAB=${UNTWIN_LAB:-$HOME/untwin-lab}
mkdir -p "$UNTWIN_LAB"

_lab_locked() (
  flock 9 && "$@"
) 9>>"$UNTWIN_LAB/lock"

_same_api() {   # the ids in $UNTWIN_LAB belong to one API address
  [ -n "$VIRTAX_API" ] || { echo "set VIRTAX_API first" >&2; return 1; }
  touch "$UNTWIN_LAB/ids" || return 1
  if [ ! -s "$UNTWIN_LAB/ids" ]; then   # a rename, so a second shell never reads a half-written file
    echo "$VIRTAX_API" >"$UNTWIN_LAB/api.$BASHPID" && mv -f "$UNTWIN_LAB/api.$BASHPID" "$UNTWIN_LAB/api" || return 1
  fi
  [ "$(cat "$UNTWIN_LAB/api")" = "$VIRTAX_API" ] ||
    { echo "$UNTWIN_LAB/ids was made on $(cat "$UNTWIN_LAB/api"), not $VIRTAX_API" >&2; return 1; }
}

_lab_append() {
  _same_api && printf '%s\n' "$@" >>"$UNTWIN_LAB/ids"
}

_made() {   # _made KIND NAME COMMAND...: run a create with --json, keep its id and leave it in $ID
  local kind=$1 name=$2 out tag=$BASHPID.$RANDOM$RANDOM
  shift 2
  ID=
  _lab_locked _lab_append "pending $tag $kind $name" || return 1
  out=$("$@") || return 1
  ID=$(jq -er '.id' <<<"$out") || { echo "no id in the answer to: $*" >&2; return 1; }
  _lab_locked _lab_append "answered $tag" "$kind $ID" ||
    { echo "could not note $kind $ID, remove it yourself" >&2; return 1; }
}

_lab_wait() {
  local status=0
  timeout -k 5 "${UNTWIN_WAIT_TIMEOUT:-300}" vx "$1" wait "$2" || status=$?
  case $status in
    124|137) echo "timed out waiting for $1 $2" >&2; return 1 ;;
  esac
  return "$status"
}

setup() {   # setup NAME IMAGE [COMMAND...]: a machine from an image, $MEMORY or 256 MiB, its id in $M
  M='' POINT=''
  local name=untwin-$1 image=$2 net disk
  local -a worker=()
  [ -z "${UNTWIN_WORKER:-}" ] || worker=(--on "$UNTWIN_WORKER")
  shift 2
  _made network "$name" vx network create --name "$name" --json && net=$ID || return 1
  _made disk "$name" vx disk from-image "$image" --name "$name" --json && disk=$ID || return 1
  _lab_wait disk "$disk" || return 1
  _made machine "$name" vx machine create "$disk" --name "$name" "${worker[@]}" --cpus 2 --memory "${MEMORY:-256M}" \
    --net "eth0=$net" --json -- "$@" && M=$ID || return 1
  ready true
}

ready() {   # ready COMMAND...: wait up to about a minute until COMMAND succeeds in $M
  local end=$((SECONDS + 60))
  while [ $SECONDS -lt $end ]; do
    timeout -k 5 10 vx machine exec "$M" -- "$@" </dev/null >/dev/null 2>&1 && return 0
    sleep 1
  done
  echo "$M was not ready after a minute: $*" >&2
  return 1
}

point() {   # capture $M, the point's id in $POINT
  POINT=
  # shellcheck disable=SC2034
  _made point untwin-point vx machine capture "$M" --name untwin-point --json && _lab_wait point "$ID" && POINT=$ID
}

lab_clean() {   # stop and remove what $UNTWIN_LAB/ids lists, and nothing else
  local kind id tag name out left=0
  _lab_locked _same_api || return 1
  while read -r _ tag kind name; do
    if grep -qxF "answered $tag" "$UNTWIN_LAB/ids"; then
      _lab_locked sed -i "/^pending $tag /d; /^answered $tag\$/d" "$UNTWIN_LAB/ids" || left=1
    else
      echo "this create was never answered: $kind $name. Look for it yourself, then delete its line from $UNTWIN_LAB/ids" >&2
      left=1
    fi
  done < <(grep '^pending ' "$UNTWIN_LAB/ids")
  for kind in machine point disk network; do
    while read -r id; do
      [ "$kind" = machine ] && vx machine stop "$id" --force --wait </dev/null >/dev/null 2>&1 || :
      # An id leaves the file only when the remove itself says it worked, or that there is no such thing.
      if out=$(vx "$kind" remove "$id" </dev/null 2>&1) || grep -q "^error: no such $kind" <<<"$out"; then
        _lab_locked sed -i "/^$kind $id\$/d" "$UNTWIN_LAB/ids" || left=1
      else
        echo "still there: $kind $id: $out" >&2
        left=1
      fi
    done < <(sed -n "s/^$kind //p" "$UNTWIN_LAB/ids")
  done
  return $left
}
