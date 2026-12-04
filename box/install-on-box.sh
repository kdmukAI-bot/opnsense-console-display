#!/bin/sh
# Runs on the box, as root, from the folder install.sh unpacked there.
# usage: install-on-box.sh install|remove
#
# install: checks the box can run the display, puts the files in place, and (re)starts it.
# remove: stops the display and deletes everything install put on the box, including the
# list of devices already seen. Neither changes any OPNsense setting.

set -eu

here=$(cd "$(dirname "$0")" && pwd)
SHARE=/usr/local/share/console-display
CONF=/usr/local/etc/console-display.conf
HOOK=/usr/local/etc/rc.syshook.d/start/90-console-display
PIDFILE=/var/run/console-display.pid
STATE=/var/db/console-display
PYTHON=/usr/local/bin/python3

stop_display() {
	if [ -f "${PIDFILE}" ]; then
		pid=$(cat "${PIDFILE}")
		kill "${pid}" 2>/dev/null || true
		i=0
		while [ ${i} -lt 20 ] && kill -0 "${pid}" 2>/dev/null; do
			sleep 0.5
			i=$((i + 1))
		done
		rm -f "${PIDFILE}"
	fi
}

case "${1:-}" in
install)
	if [ "$(id -u)" -ne 0 ]; then
		echo "install-on-box.sh: needs root" >&2
		exit 1
	fi
	if [ ! -x "${PYTHON}" ]; then
		echo "install-on-box.sh: ${PYTHON} is missing; nothing installed" >&2
		exit 1
	fi
	if [ ! -c /dev/ttyv8 ]; then
		echo "install-on-box.sh: /dev/ttyv8 (the ninth console screen) is missing;" \
		    "nothing installed" >&2
		exit 1
	fi
	# The status field turns a login on as "on", "onifconsole", or "onifexists".
	if grep -Eq '^ttyv8[[:space:]].*[[:space:]]on' /etc/ttys; then
		echo "install-on-box.sh: /etc/ttys runs a login on ttyv8; nothing installed" >&2
		exit 1
	fi
	"${PYTHON}" "${here}/console_display.py" --check-settings \
	    "${here}/console-display.conf"
	install -d -m 0755 "${SHARE}"
	install -m 0755 "${here}/console_display.py" "${SHARE}/console_display.py"
	install -m 0644 "${here}/terminus-12x24b.fnt" "${SHARE}/terminus-12x24b.fnt"
	install -m 0644 "${here}/OFL.TXT" "${SHARE}/OFL.TXT"
	install -m 0644 "${here}/console-display.conf" "${CONF}"
	install -d -m 0755 "$(dirname "${HOOK}")"
	install -m 0755 "${here}/90-console-display" "${HOOK}"
	"${HOOK}"
	sleep 3
	if [ -f "${PIDFILE}" ] && kill -0 "$(cat "${PIDFILE}")" 2>/dev/null; then
		echo "console display installed and running on Alt+F9"
		echo "try every source: sudo ${PYTHON} ${SHARE}/console_display.py --check"
	else
		echo "install-on-box.sh: installed, but the display isn't running;" \
		    "see /var/log/system/latest.log" >&2
		exit 1
	fi
	;;
remove)
	if [ "$(id -u)" -ne 0 ]; then
		echo "install-on-box.sh: needs root" >&2
		exit 1
	fi
	stop_display
	rm -f "${HOOK}" "${CONF}" /var/run/console-display.switched
	rm -rf "${SHARE}" "${STATE}"
	echo "console display removed"
	;;
*)
	echo "usage: install-on-box.sh install|remove" >&2
	exit 2
	;;
esac
