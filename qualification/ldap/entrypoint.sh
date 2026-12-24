#!/bin/sh
# Load the synthetic entries through the server (memberOf is computed on write),
# then serve ldap:// and ldaps://. Passwords come from the environment only.
set -eu
umask 077
# slapd sizes its connection table from this limit, which is huge by default in a container.
ulimit -n 1024
mkdir -p /tmp/ldap/data
fill() { sed -e "s|@ADMIN@|$QA_LDAP_ADMIN_PASSWORD|" -e "s|@READER@|$QA_LDAP_BIND_PASSWORD|" -e "s|@USER@|$QA_USER_PASSWORD|" "$1"; }
fill /qa-ldap/slapd.conf.tmpl > /tmp/ldap/slapd.conf
SUFFIX=dc=qa,dc=example,dc=com
{
  fill /qa-ldap/seed.ldif.tmpl
  # uid, display name, extra attribute
  person() {
    printf 'dn: cn=%s,ou=people,%s\nobjectClass: inetOrgPerson\ncn: %s\nsn: QA\nuid: %s\ndisplayName: %s\nmail: %s@example.com\nuserPassword: %s\n%s\n' \
      "$1" "$SUFFIX" "$1" "$2" "$3" "$1" "$QA_USER_PASSWORD" "${4:-}"
  }
  person ld-admin ld.admin 'Directory Admin'
  person ld-user1 ld.user1 'Directory User One'
  person ld-user2 ld.user2 'Directory User Two'
  person ld-nogroup ld.nogroup 'No Group'
  person ld-nested ld.nested 'Nested Admin'
  person ld-disabled ld.disabled 'Disabled' 'pwdAccountLockedTime: 000001010000Z
'
  person ld-lockme ld.lockme 'Password Change'
  person ld-quote "ld.dot.o'brien" 'Dot Quote'
  person ld-accent 'ld.unicode.é' 'Accent' | sed "s|^uid: .*|uid:: $(printf 'ld.unicode.é' | base64)|"
  person clash-admin admin 'Clash Local Admin'
  person clash-local qa-local-clash 'Clash Local User'
  person clash-oidc qa.user1 'Clash OIDC User'
  group() {
    printf 'dn: cn=%s,ou=groups,%s\nobjectClass: groupOfNames\ncn: %s\n' "$1" "$SUFFIX" "$1"
    shift
    for m in "$@"; do printf 'member: cn=%s,%s\n' "$m" "$SUFFIX"; done
    echo
  }
  group qa-nested ld-nested,ou=people
  group qa-admins ld-admin,ou=people clash-admin,ou=people clash-local,ou=people clash-oidc,ou=people qa-nested,ou=groups
  group qa-users ld-user1,ou=people ld-user2,ou=people
} > /tmp/ldap/seed.ldif

SOCKET=ldapi://%2Ftmp%2Fldap%2Fldapi
slapd -f /tmp/ldap/slapd.conf -h "$SOCKET"
printf '%s' "$QA_LDAP_ADMIN_PASSWORD" > /tmp/ldap/pw
n=0
until ldapwhoami -x -H "$SOCKET" -D "cn=root,$SUFFIX" -y /tmp/ldap/pw > /dev/null 2>&1; do
  n=$((n + 1)); [ "$n" -lt 50 ] || exit 1; sleep 0.2
done
ldapadd -x -e relax -H "$SOCKET" -D "cn=root,$SUFFIX" -y /tmp/ldap/pw -f /tmp/ldap/seed.ldif > /dev/null
kill "$(cat /tmp/ldap/slapd.pid)"
while [ -e /tmp/ldap/slapd.pid ]; do sleep 0.1; done
rm -f /tmp/ldap/seed.ldif /tmp/ldap/pw
exec slapd -d 0 -f /tmp/ldap/slapd.conf -h 'ldap:/// ldaps:///'
