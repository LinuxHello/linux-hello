# Puts one Linux Hello line into a PAM file (used by install.sh, tested by scripts/ci/test-pam-insert.sh).
#
#   awk -v line='auth ... pam_linuxhello.so context=sudo # mark' -v mark='# mark' -f pam-insert.awk FILE
#
# An earlier Linux Hello line (one that holds `mark`) is dropped. The new line goes directly before
# `@include common-auth` when the file has one: Ubuntu's login and kde files check /etc/nologin
# (pam_nologin) and set the delay after a failure (pam_faildelay) before it, and a Linux Hello line
# in front of them would skip both (#359). A file without that include gets the line before its first
# `auth` line. A file with neither is an error (exit status 3).
#
# A file that already loads pam_linuxhello.so from a line without `mark` is refused (exit status 4)
# and left as it is: that line was written by someone else, such as the linuxhello packages, and with
# a second line the module would run twice, asking for the PIN twice and waiting out two deadlines
# when the Agent does not answer (#445).
{ lines[NR] = $0 }
END {
  for (i = 1; i <= NR; i++) {
    if (index(lines[i], mark) || lines[i] ~ /^[ \t]*#/) continue
    if (lines[i] ~ /pam_linuxhello\.so/) exit 4
  }
  anchor = 0
  for (i = 1; i <= NR; i++) {
    if (index(lines[i], mark)) continue
    if (lines[i] ~ /^@include[ \t]+common-auth([ \t]|$)/) { anchor = i; break }
  }
  if (!anchor) {
    for (i = 1; i <= NR; i++) {
      if (index(lines[i], mark)) continue
      split(lines[i], word, /[ \t]+/)
      if (word[1] == "auth") { anchor = i; break }
    }
  }
  if (!anchor) exit 3
  for (i = 1; i <= NR; i++) {
    if (index(lines[i], mark)) continue
    if (i == anchor) print line
    print lines[i]
  }
}
