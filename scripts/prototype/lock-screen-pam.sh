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
#   LH_KSL_GREETER where KDE's lock screen program is (a pattern), to know that it is installed
#   LH_SUDO        the command that runs a change as root ("sudo"; empty in tests)
#   LH_XDG         the system-wide KDE settings (/etc/xdg), where kscreenlockerrc lives
# Every function is idempotent. The marker line "# linux-hello prototype" finds Linux Hello's
# files again; a file that was there before is kept as <file>.linuxhello-orig.

LH_PAM_ETC=${LH_PAM_ETC:-/etc/pam.d}
LH_PAM_VENDOR=${LH_PAM_VENDOR:-/usr/lib/pam.d}
LH_KSL_GREETER=${LH_KSL_GREETER:-/usr/lib/*/libexec/kscreenlocker_greet}
LH_SUDO=${LH_SUDO-sudo}
LH_XDG=${LH_XDG:-/etc/xdg}
LH_PAM_MARK="# linux-hello prototype"
# The services of KDE's lock screen that would claim the reader or the camera.
LH_KDE_BLOCKED=(kde-fingerprint kde-face)

# Runs a command as root, or as it is when LH_SUDO is empty.
lh_root() { if [[ -n "$LH_SUDO" ]]; then "$LH_SUDO" "$@"; else "$@"; fi; }

# Makes sure the administrator's "kde" file exists. Where Plasma ships it only in LH_PAM_VENDOR, it
# is copied there (a file in /etc/pam.d takes the place of the one in /usr/lib/pam.d), and a mark
# <file>.linuxhello-copied, which names the source, tells lock_screen_uninstall to remove the copy
# again. Ubuntu 24.04 ships no "kde" service at all: PAM then uses the service "other" for the lock
# screen, so that file is what is copied there (#748). Fails when Plasma's lock screen is not installed.
lock_screen_prepare_kde() {
  local etc=$LH_PAM_ETC/kde from=$LH_PAM_VENDOR/kde
  [[ -f "$etc" ]] && return 0
  if [[ ! -f "$from" ]]; then
    from=$LH_PAM_ETC/other
    compgen -G "$LH_KSL_GREETER" >/dev/null && [[ -f "$from" ]] || return 1
  fi
  lh_root cp -p "$from" "$etc"
  echo "$from" | lh_root tee "$etc.linuxhello-copied" >/dev/null
  echo "   copied $from to $etc"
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

# The lock screen's setting that shows the question of the password method's PAM modules (#482).
# From Plasma 6.8 KDE's lock screen hides that question unless it is true, and the person sees a
# field named "Password" instead of pam_linuxhello's "PIN (or use the fingerprint sensor or the
# camera, then press Enter):". kscreenlocker's greeter/pamauthenticatormodel.cpp reads it from
# group [UI] of kscreenlockerrc with a plain KConfig open, so the system-wide file under /etc/xdg
# counts, below a user's own ~/.config/kscreenlockerrc. Before 6.8 nothing reads it.
LH_KSL_KEY=ShowPromptInRegularAuthenticator

# Writes the key as true in group [UI] of $LH_XDG/kscreenlockerrc, with the marker line above it,
# so that lock_screen_uninstall finds it again. A value the administrator set there is left as it
# is: a true one already shows the question, and any other is named on standard error.
lock_screen_show_prompt() {
  local file=$LH_XDG/kscreenlockerrc tmp value
  if [[ -f "$file" ]]; then
    value=$(awk -v key="$LH_KSL_KEY" '
      /^\[/ { ui = ($0 == "[UI]") }
      ui && index($0, key) == 1 && substr($0, length(key) + 1) ~ /^[ \t]*=/ {
        v = substr($0, index($0, "=") + 1); gsub(/^[ \t]+|[ \t]+$/, "", v); print "set:" v; exit
      }' "$file")
    if [[ -n "$value" ]]; then
      if grep -qxF "$LH_PAM_MARK" "$file" || [[ ${value#set:} == true ]]; then
        echo "   $file: the lock screen already shows the module's question"
      else
        echo "   $file sets $LH_KSL_KEY=${value#set:}: left as it is, so the lock screen shows \"Password\" and not Linux Hello's question" >&2
      fi
      return 0
    fi
  fi
  tmp=$(mktemp)
  if [[ -f "$file" ]] && grep -qxF "[UI]" "$file"; then
    awk -v mark="$LH_PAM_MARK" -v key="$LH_KSL_KEY" '
      { print } $0 == "[UI]" && !done { print mark; print key "=true"; done = 1 }' "$file" > "$tmp"
  else
    { [[ -f "$file" ]] && cat "$file"; printf '[UI]\n%s\n%s=true\n' "$LH_PAM_MARK" "$LH_KSL_KEY"; } > "$tmp"
  fi
  lh_root mkdir -p "$LH_XDG"
  lh_root install -m644 "$tmp" "$file"
  rm -f "$tmp"
  echo "   $file: $LH_KSL_KEY=true, so the lock screen shows Linux Hello's question (Plasma 6.8 and later)"
}

# Removes what lock_screen_show_prompt wrote: the marker line and the key under it, then a [UI]
# group left without keys, then the file when nothing is left in it.
lock_screen_hide_prompt() {
  local file=$LH_XDG/kscreenlockerrc tmp
  [[ -f "$file" ]] && grep -qxF "$LH_PAM_MARK" "$file" || return 0
  tmp=$(mktemp)
  awk -v mark="$LH_PAM_MARK" -v key="$LH_KSL_KEY" '
    $0 == mark { skip = 1; next }
    skip && index($0, key) == 1 { skip = 0; next }
    { skip = 0; lines[++n] = $0 }
    END {
      for (i = 1; i <= n; i++) {
        if (lines[i] == "[UI]") {
          j = i + 1; while (j <= n && lines[j] ~ /^[ \t]*$/) j++
          if (j > n || lines[j] ~ /^\[/) { i = j - 1; continue }
        }
        print lines[i]
      }
    }' "$file" > "$tmp"
  if grep -q '[^[:space:]]' "$tmp"; then
    lh_root install -m644 "$tmp" "$file"
    echo "removed $LH_KSL_KEY from $file"
  else
    lh_root rm -f "$file"
    echo "removed $file"
  fi
  rm -f "$tmp"
}

# Undoes lock_screen_show_prompt, lock_screen_block_kde_services and lock_screen_prepare_kde. Run it after the Linux Hello
# line is gone from the "kde" file: a copy is removed only when it equals its source again, so
# that a change the administrator made to it is kept.
lock_screen_uninstall() {
  local service file from etc=$LH_PAM_ETC/kde
  lock_screen_hide_prompt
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
  from=$(head -n 1 "$etc.linuxhello-copied")
  from=${from:-$LH_PAM_VENDOR/kde} # a mark of an earlier version is empty
  if [[ ! -f "$etc" ]] || cmp -s "$etc" "$from"; then
    lh_root rm -f "$etc" "$etc.linuxhello-copied"
    echo "removed the copy $etc ($from applies again)"
  else
    echo "kept $etc: it differs from $from, so it was changed after the install" >&2
  fi
}
