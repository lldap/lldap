SSO with LemonLDAP:NG
=====================

[LemonLDAP:NG](https://lemonldap-ng.org/) (LL:NG) is a Single Sign-On (SSO) with
strong security, built around authentication, authorization, and accounting (AAA).
It provides everything except a user database, which can include **LLDAP**.

## Prerequisites

1. **LLDAP** with a user account for LL:NG:

 - This account should be assigned to ``lldap_strict_readonly``
 - Recommend creating an initial ``user-admin`` user and an ``admins`` group for it
 - **Highly** recommend setting restrictive firewall rules: admin-only to https; LL:NG-only to ldaps

Rules for ``/etc/nftables.conf`` (chain input):
```perl
  # Allow web logins from "super admin" jump host and "senior hr" VPN
  ip saddr { 192.168.250.5, 192.168.251.32/28 } tcp dport 443 accept;

  # Allow LDAPS connections from SSO
  ip saddr { 192.168.2.10 } tcp dport 636 accept;
```

Example ``lldap_config.toml``:
```ini
ldap_host = '0.0.0.0'
ldap_port = 389
# HTTP TLS terminated by Nginx
http_host = '127.0.0.1'
http_port = 17170
ldap_base_dn = '{{ lldap_basedn }}'
database_url = 'sqlite://{{ lldap_directory }}/data/users.db?mode=rwc'
jwt_secret = '{{ lldap_jwtsecret }}'
ldap_user_pass = '{{ lldap_userpass }}'

[ldaps_options]
enabled = true
port = 636
cert_file = "/.../tls.cert"
key_file = "/.../tls.key"
```

Helpful addition to ``lldap.service``:
```ini
# Allow binding to port 389
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
SocketBindDeny=1-1023
SocketBindAllow=tcp:389
SocketBindAllow=tcp:636
```

2. **LL:NG** running, ideally behind nginx with TLS

 - LL:NG ships with example configs at ``/usr/share/lemonldap-ng/`` (needs domain and TLS)
 - Login may be public; Manager should be admin-only; Reload should be localhost-only

If using uWSGI (this brute-forces a few steps):
```sh
service uwsgi stop
sed -i 's/http:/https:/' \
    -i 's/example.com/your-domain.tld/' \
    -i 's/localhost/auth.your-domain.tld/' \
        /var/lib/lemonldap-ng/conf/lmConf-1.json
/usr/share/lemonldap-ng/bin/lemonldap-ng-cli update-cache
service uwsgi start
```

## Configure LL:NG

1. Log in to LL:NG using ``dwho / dwho`` and open ``WebSSO Manager``
2. Change from demo to LDAP:

 - Pro-Tip: Approach initial setup from top-down, and avoid fiddling with defaults.

 - **General Parameters** > *Authentication parameters*:

   + Authentication module: ``LDAP``
   + Users module: ``Same``
   + Password module: ``LDAP``
   + Register module: ``None``

 - **General Parameters** > *LDAP parameters* > Connection:

   + Server host: ``ldaps://lldap.your-domain.tld``
   + Verify LDAP server certificate: ``Require``
   + Users search base: ``ou=people,dc=your-domain,dc=tld``
   + Account: ``cn=llng,ou=people,dc=your-domain,dc=tld``
   + Password: ``Secure password--used once, no need for a password vault``

 - **General Parameters** > *LDAP parameters* > Groups:

   + Search base: ``ou=groups,dc=your-domain,dc=tld``

 - **General Parameters** > *LDAP parameters* > Password:

   + Change as user: ``On``

3. (optional) Configure 2FA:

 - **General parameters** > *Second factors* > TOTP:

   + Activation: ``On``
   + Self registration: ``On``
   + Force 2FA registration at login: ``On``

4. (optional) Limit access to administrative interface:

 - **Virtual Hosts** > manager.your-domain.tld:

   * Access rules: ALL => ``inGroup("timelords") or inGroup("admins")``

 - **Virtual Hosts** > auth.your-domain.tld:

   * Access rules: checkUser => ``inGroup("timelords") or inGroup("admins")``

5. Save configuration and allow LL:NG to reload...or force it with ``service uwsgi restart``
6. Log in with ``user-admin`` using a private browser window

 - Should have access to ``WebSSO Manager``

7. Once satisfied, the session manager supports terminating the ``dwho`` session.
