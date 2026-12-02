#!/bin/sh
# Runtime preparation for the FlClash stack (called from init.d before start).
#
# Keeps the writable /etc/flclash surface tiny: only configs, profiles and the
# API secret live on flash. Caches and sockets live on tmpfs so a busy fake-IP
# cache cannot wear out the overlay.

DATA_DIR=/etc/flclash
RUN_DIR=/var/run/flclash
CACHE_LINK=$DATA_DIR/cache.db
CACHE_FILE=$RUN_DIR/cache.db

umask 077
mkdir -p "$DATA_DIR" "$RUN_DIR" 2>/dev/null
chmod 0700 "$DATA_DIR" "$RUN_DIR" 2>/dev/null

# Redirect mihomo's fake-IP/selected cache to tmpfs. A symlink works for the
# IPC core (it opens <home>/cache.db) without patching the Go sources.
if [ ! -L "$CACHE_LINK" ]; then
	rm -f "$CACHE_LINK" 2>/dev/null
	ln -s "$CACHE_FILE" 2>/dev/null
fi
# Create the database if missing, but NEVER truncate an existing one: mihomo
# keeps cache.db mmap'd (bbolt) and shrinking it under a live core faults the
# mapping — the next write transaction dies with SIGBUS in `bbolt.(*DB).meta`.
# /var/run is tmpfs, so a reboot already starts from an empty file; a reload
# keeps the running core and its selected/fake-IP state on purpose.
[ -e "$CACHE_FILE" ] || : > "$CACHE_FILE" 2>/dev/null
chmod 0600 "$CACHE_FILE" 2>/dev/null

# Generated configs and profiles contain credentials.
for file in "$DATA_DIR/config.yaml" "$DATA_DIR/mixin.yaml" "$DATA_DIR/index.json" \
	"$DATA_DIR/profiles.json" "$DATA_DIR/api.secret"; do
	[ -f "$file" ] && chmod 0600 "$file" 2>/dev/null
done
for file in "$DATA_DIR"/profiles/*.yaml; do
	[ -f "$file" ] && chmod 0600 "$file" 2>/dev/null
done

exit 0
