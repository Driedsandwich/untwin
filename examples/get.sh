# Read 300,000 keys and require a hit for each one.
answer=$(redis-cli --raw <<'EOF'
CLIENT NO-TOUCH off
EVAL "local hits=0; for i=0,299999 do if redis.call('GET','k:'..i) then hits=hits+1 end end; return hits" 0
EOF
) || exit 1
test "$answer" = "$(printf 'OK\n300000')"
