#!/bin/sh
# t2c-sante : sonde de santé du relais T2C (lancée par t2c-sante.timer).
# Interroge GET /v1/health sur l'adresse privée -mesh-listen du relais.
# - relais malade ou injoignable : message de priorité err dans le journal
#   (journalctl -t t2c-sante), à chaque passage tant que le problème dure ;
# - notification facultative (T2C_ALERT_URL), seulement au changement d'état
#   (sain -> malade, malade -> sain).
# Réglages : /etc/t2c/sante.env (voir infra/ALERTE-SANTE.md).
set -u

TAG=t2c-sante
STATE_DIR=${RUNTIME_DIRECTORY:-/run/t2c-sante}
STATE_FILE=$STATE_DIR/etat
TIMEOUT=${T2C_HEALTH_TIMEOUT:-10}

log() { # log <priorité> <message>
	logger -p "user.$1" -t "$TAG" -- "$2" 2>/dev/null || printf '%s: %s\n' "$1" "$2" >&2
}

notify() { # notify <titre> <message> <priorité ntfy>
	[ -n "${T2C_ALERT_URL:-}" ] || return 0
	case $T2C_ALERT_URL in
	http://* | https://*)
		# format ntfy : corps = message, en-têtes Title et Priority
		if ! curl -fsS --max-time "$TIMEOUT" -o /dev/null \
			-H "Title: $1" -H "Priority: $3" --data-binary "$2" \
			"$T2C_ALERT_URL" 2>/dev/null; then
			log err "notification non envoyée (T2C_ALERT_URL injoignable)"
		fi
		;;
	/*)
		# commande locale : reçoit le titre puis le message en arguments
		if ! "$T2C_ALERT_URL" "$1" "$2"; then
			log err "notification non envoyée (échec de $T2C_ALERT_URL)"
		fi
		;;
	*)
		log err "T2C_ALERT_URL ignorée : ni URL http(s)://, ni chemin absolu de commande"
		;;
	esac
}

if [ -z "${T2C_HEALTH_URL:-}" ]; then
	log err "T2C_HEALTH_URL non définie (voir /etc/t2c/sante.env)"
	exit 1
fi

host=$(uname -n)
body=$(mktemp) || { log err "mktemp impossible"; exit 1; }
trap 'rm -f "$body"' EXIT

code=$(curl -sS --max-time "$TIMEOUT" -o "$body" -w '%{http_code}' "$T2C_HEALTH_URL" 2>/dev/null)
rc=$?

if [ "$rc" -ne 0 ]; then
	state=ko
	reason="relais injoignable (curl code $rc)"
elif [ "$code" = 200 ] && grep -q '"healthy":true' "$body"; then
	state=ok
	reason=
else
	state=ko
	# liste "problems" du JSON, sans dépendre de jq
	problems=$(tr -d '\n' <"$body" | sed -n 's/.*"problems":\[\([^]]*\)\].*/\1/p' | sed 's/","/ ; /g; s/^"//; s/"$//')
	reason="HTTP $code${problems:+ : $problems}"
fi

prev=
[ -r "$STATE_FILE" ] && prev=$(cat "$STATE_FILE")

if [ "$state" = ko ]; then
	log err "relais malade sur $host : $reason"
else
	log info "relais sain sur $host"
fi

if [ "$state" != "$prev" ]; then
	if [ "$state" = ko ]; then
		notify "T2C : relais malade ($host)" "$reason" high
	elif [ -n "$prev" ]; then
		# pas de notification « sain » au tout premier passage
		notify "T2C : relais OK ($host)" "le relais répond de nouveau normalement" default
	fi
	if [ -d "$STATE_DIR" ]; then
		printf '%s\n' "$state" >"$STATE_FILE.tmp" && mv -f "$STATE_FILE.tmp" "$STATE_FILE"
	fi
fi

exit 0
