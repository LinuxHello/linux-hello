# shellcheck shell=bash
# The PAM files of the Plasma lock screen for scripts/prototype/install.sh --lock-screen and
# uninstall.sh, which source this file (#327). KDE's lock screen asks three PAM services at once:
# "kde" (the password), "kde-fingerprint" and, from Plasma 6.8, "kde-face". Linux Hello goes into
# "kde", where the Agent runs the PIN, the fingerprint and the face together; the other two are
# given a stack that answers "unavailable" (crates/pam-linuxhello/pam.d/kde-unavailable), so that
# KDE's own pam_fprintd and face module do not take the reader or the camera from the Agent.
#
# Where the files live can be changed for tests (scripts/ci/test-prototype-lock-screen.sh):
#   LH_PAM_ETC     the administrator's PAM files (/etc/pam.d), which take the place of
#   LH_PAM_VENDOR  the files the distribution ships (/usr/lib/pam.d on Ubuntu 26.04)
#   LH_SUDO        the command that runs a change as root ("sudo"; empty in tests)
# Every function is idempotent. The marker line "# linux-hello prototype" finds Linux Hello's
# files again; a file that was there before is kept as <file>.linuxhello-orig.

LH_PAM_ETC=${LH_PAM_ETC:-/etc/pam.d}
LH_PAM_VENDOR=${LH_PAM_VENDOR:-/usr/lib/pam.d}
LH_SUDO=${LH_SUDO-sudo}
LH_PAM_MARK="# linux-hello prototype"
# The services of KDE's lock screen that would claim the reader or the camera.
LH_KDE_BLOCKED=(kde-fingerprint kde-face)

# Runs a command as root, or as it is when LH_SUDO is empty.
lh_root() { if [[ -n "$LH_SUDO" ]]; then "$LH_SUDO" "$@"; else "$@"; fi; }

# Makes sure the administrator's "kde" file exists. Where Plasma ships it only in LH_PAM_VENDOR, it
# is copied there (a file in /etc/pam.d takes the place of the one in /usr/lib/pam.d), and a mark
# <file>.linuxhello-copied tells lock_screen_uninstall to remove the copy again. Fails when Plasma
# ships no "kde" service at all.
lock_screen_prepare_kde() {
  local etc=$LH_PAM_ETC/kde
  [[ -f "$etc" ]] && return 0
  [[ -f "$LH_PAM_VENDOR/kde" ]] || return 1
  lh_root cp -p "$LH_PAM_VENDOR/kde" "$etc"
  lh_root touch "$etc.linuxhello-copied"
  echo "   copied $LH_PAM_VENDOR/kde to $etc"
}

# Installs the "unavailable" stack (the file $1) as each service of LH_KDE_BLOCKED, keeping a file
# the administrator had there as <file>.linuxhello-orig.
lock_screen_block_kde_services() {
  local source=$1 service file
  for service in "${LH_KDE_BLOCKED[@]}"; do
    file=$LH_PAM_ETC/$service
    if [[ -f "$file" ]] && ! grep -qF "$LH_PAM_MARK" "$file" && [[ ! -f "$file.linuxhello-orig" ]]; then
      lh_root cp -p "$file" "$file.linuxhello-orig"
    fi
    lh_root install -m644 "$source" "$file"
    echo "   $file: answers \"unavailable\", so only the Agent uses the reader and the camera"
  done
}

# Undoes lock_screen_block_kde_services and lock_screen_prepare_kde. Run it after the Linux Hello
# line is gone from the "kde" file: a copy is removed only when it equals Plasma's file again, so
# that a change the administrator made to it is kept.
lock_screen_uninstall() {
  local service file etc=$LH_PAM_ETC/kde
  for service in "${LH_KDE_BLOCKED[@]}"; do
    file=$LH_PAM_ETC/$service
    if [[ ! -f "$file" ]] || ! grep -qF "$LH_PAM_MARK" "$file"; then continue; fi
    if [[ -f "$file.linuxhello-orig" ]]; then
      lh_root mv "$file.linuxhello-orig" "$file"
      echo "gave $file its earlier contents back"
    else
      lh_root rm -f "$file"
      if [[ -f "$LH_PAM_VENDOR/$service" ]]; then
        echo "removed $file (Plasma's $LH_PAM_VENDOR/$service applies again)"
      else
        echo "removed $file"
      fi
    fi
  done
  [[ -f "$etc.linuxhello-copied" ]] || return 0
  if [[ ! -f "$etc" ]] || cmp -s "$etc" "$LH_PAM_VENDOR/kde"; then
    lh_root rm -f "$etc" "$etc.linuxhello-copied"
    echo "removed the copy $etc (Plasma's $LH_PAM_VENDOR/kde applies again)"
  else
    echo "kept $etc: it differs from $LH_PAM_VENDOR/kde, so it was changed after the install" >&2
  fi
}
