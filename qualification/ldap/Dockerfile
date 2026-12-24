# Throwaway LDAPS directory of the qualification. The entries are synthetic.
ARG QA_LDAP_BASE
FROM ${QA_LDAP_BASE}
RUN apk add --no-cache openldap openldap-back-mdb openldap-overlay-all openldap-clients
COPY slapd.conf.tmpl seed.ldif.tmpl entrypoint.sh /qa-ldap/
USER 10389:10389
ENTRYPOINT ["sh", "/qa-ldap/entrypoint.sh"]
