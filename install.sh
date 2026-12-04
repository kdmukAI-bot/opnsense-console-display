#!/bin/sh
# Install the console display on an OPNsense box, or take it off again.
#
# usage: ./install.sh DESTINATION SETTINGS_FILE
#        ./install.sh --remove DESTINATION
#
#   DESTINATION    what ssh takes: user@host, or a Host from ~/.ssh/config
#   SETTINGS_FILE  the box's settings (format: console-display.conf.example)
#
# Runs on the machine you manage the box from (Linux or macOS, with python3). It checks
# the settings, builds the font, and installs over a single ssh session, using sudo on
# the box when the login isn't root (sudo must not ask for a password there). It changes
# no OPNsense setting and can be run again any time, for example after a rebuild, which
# restores OPNsense's settings but not these files. The files it puts on the box are
# listed in README.md under "Files on the box".

set -eu

here=$(cd "$(dirname "$0")" && pwd)

usage() {
	sed -n '4,8p' "$0" | sed 's/^# \{0,1\}//' >&2
	exit 2
}

action=install
if [ "${1:-}" = "--remove" ]; then
	action=remove
	shift
fi
[ $# -ge 1 ] || usage
dest=$1
settings=${2:-}
if [ "${action}" = install ] && [ -z "${settings}" ]; then
	usage
fi

stage=$(mktemp -d)
trap 'rm -rf "${stage}"' EXIT

cp "${here}/box/install-on-box.sh" "${stage}/"
if [ "${action}" = install ]; then
	python3 "${here}/console_display.py" --check-settings "${settings}"
	python3 "${here}/tools/make_font.py" "${stage}"
	cp "${here}/console_display.py" "${here}/box/90-console-display" "${stage}/"
	cp "${settings}" "${stage}/console-display.conf"
fi

# On the box: unpack into a fresh folder under /tmp, run the box's half as root, and
# delete the folder whatever happens. tar's -o gives the files to whoever unpacks them:
# run as root, tar would otherwise give them to the box account with this machine's user
# name, which could change them before root runs them. Root's login shell on OPNsense
# hands a command to csh, so the script goes to /bin/sh inside single quotes, as one line
# with no single quote or "!" of its own: csh passes that on untouched, as any other
# shell does.
box_script() {
	cat <<'EOF'
set -e;
d=$(mktemp -d /tmp/console-display.XXXXXX);
trap "rm -rf \"$d\"" EXIT;
tar -xof - -C "$d";
if [ "$(id -u)" -eq 0 ]; then sh "$d/install-on-box.sh" ACTION;
else sudo -n sh "$d/install-on-box.sh" ACTION; fi
EOF
}
remote=$(box_script | sed "s/ACTION/${action}/g" | tr '\n' ' ')

tar -C "${stage}" -cf - . | ssh "${dest}" "/bin/sh -c '${remote}'"
