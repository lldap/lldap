use std::collections::{HashMap, HashSet};

use crate::common::{
    env,
    fixture::{LLDAPFixture, User, new_id},
};
use ldap3::controls::{ControlType, PagedResults};
use ldap3::{LdapConn, Mod, Scope, SearchEntry, SearchResult};
use serial_test::file_serial;
mod common;

#[test]
#[file_serial]
fn basic_users_search() {
    let mut fixture = LLDAPFixture::new();
    let prefix = "ldap-basic_users_search-";
    let user1_name = new_id(Some(prefix));
    let user2_name = new_id(Some(prefix));
    let user3_name = new_id(Some(prefix));
    let group1_name = new_id(Some(prefix));
    let group2_name = new_id(Some(prefix));
    let initial_state = vec![
        User::new(&user1_name, vec![&group1_name]),
        User::new(&user2_name, vec![&group1_name, &group2_name]),
        User::new(&user3_name, vec![]),
    ];
    fixture.load_state(&initial_state);

    let mut ldap =
        LdapConn::new(env::ldap_url().as_str()).expect("failed to create ldap connection");
    let base_dn = env::base_dn();
    let bind_dn = format!("uid={},ou=people,{}", env::admin_dn(), base_dn);
    ldap.simple_bind(bind_dn.as_str(), env::admin_password().as_str())
        .expect("failed to bind to ldap");

    let attrs = vec!["uid", "memberof"];
    let found_users = get_users_and_groups(
        ldap.search(
            env::base_dn().as_str(),
            Scope::Subtree,
            "(objectclass=person)",
            attrs,
        )
        .expect("failed to find users"),
    );
    assert!(found_users.contains_key(&user1_name));
    assert!(
        found_users
            .get(&user1_name)
            .unwrap()
            .contains(format!("cn={},ou=groups,{}", &group1_name, base_dn).as_str())
    );
    assert!(found_users.contains_key(&user2_name));
    assert!(
        found_users
            .get(&user2_name)
            .unwrap()
            .contains(format!("cn={},ou=groups,{}", &group1_name, base_dn).as_str())
    );
    assert!(
        found_users
            .get(&user2_name)
            .unwrap()
            .contains(format!("cn={},ou=groups,{}", &group2_name, base_dn).as_str())
    );
    assert!(found_users.contains_key(&user3_name));
    assert!(found_users.get(&user3_name).unwrap().is_empty());
    ldap.unbind().expect("failed to unbind ldap connection");
}

#[test]
#[file_serial]
fn admin_search() {
    let mut _fixture = LLDAPFixture::new();

    let mut ldap =
        LdapConn::new(env::ldap_url().as_str()).expect("failed to create ldap connection");
    let base_dn = env::base_dn();
    let bind_dn = format!("uid={},ou=people,{}", env::admin_dn(), base_dn);
    ldap.simple_bind(bind_dn.as_str(), env::admin_password().as_str())
        .expect("failed to bind to ldap");

    let attrs = vec!["uid", "memberof"];
    let admin_name = env::admin_dn();
    let admin_group_name = "lldap_admin";
    let found_users = get_users_and_groups(
        ldap.search(
            env::base_dn().as_str(),
            Scope::Subtree,
            format!("(&(objectclass=person)(uid={admin_name}))").as_str(),
            attrs,
        )
        .expect("failed to find admin"),
    );

    assert!(found_users.contains_key(&admin_name));
    assert!(
        found_users
            .get(&admin_name)
            .unwrap()
            .contains(format!("cn={admin_group_name},ou=groups,{base_dn}").as_str())
    );
    ldap.unbind().expect("failed to unbind ldap connection");
}

#[test]
#[file_serial]
fn paged_results_control_is_returned_only_when_requested() {
    let _fixture = LLDAPFixture::new();
    let mut ldap = LdapConn::new(&env::ldap_url()).unwrap();
    let admin_name = env::admin_dn();
    let base_dn = env::base_dn();
    ldap.simple_bind(
        &format!("uid={admin_name},ou=people,{base_dn}"),
        &env::admin_password(),
    )
    .unwrap()
    .success()
    .unwrap();

    for request_paging in [false, true] {
        if request_paging {
            ldap.with_controls(PagedResults {
                size: 100,
                cookie: vec![],
            });
        }
        let (entries, result) = ldap
            .search(
                &base_dn,
                Scope::Subtree,
                &format!("(&(objectClass=person)(uid={admin_name}))"),
                vec!["uid"],
            )
            .unwrap()
            .success()
            .unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(
            result
                .ctrls
                .iter()
                .any(|control| matches!(control.0, Some(ControlType::PagedResults))),
            request_paging,
            "unexpected paged-results response control presence",
        );
    }
    ldap.unbind().unwrap();
}

#[test]
#[file_serial]
fn password_change_revokes_existing_ldap_connection() {
    let mut fixture = LLDAPFixture::new();
    let username = new_id(Some("ldap-password-revocation-"));
    fixture.load_state(&vec![User::new(&username, vec![])]);
    let base_dn = env::base_dn();
    let user_dn = format!("uid={username},ou=people,{base_dn}");
    let mixed_case_dn = format!("UID={},OU=People,{}", username.to_uppercase(), base_dn);

    let mut admin = LdapConn::new(&env::ldap_url()).unwrap();
    admin
        .simple_bind(
            &format!("uid={},ou=people,{base_dn}", env::admin_dn()),
            &env::admin_password(),
        )
        .unwrap()
        .success()
        .unwrap();
    admin
        .modify(
            &mixed_case_dn,
            vec![Mod::Replace(
                "userPassword",
                HashSet::from(["old-password"]),
            )],
        )
        .unwrap()
        .success()
        .unwrap();
    let mut user = LdapConn::new(&env::ldap_url()).unwrap();
    user.simple_bind(&user_dn, "old-password")
        .unwrap()
        .success()
        .unwrap();
    admin
        .modify(
            &mixed_case_dn,
            vec![Mod::Replace(
                "userPassword",
                HashSet::from(["new-password"]),
            )],
        )
        .unwrap()
        .success()
        .unwrap();
    assert!(
        user.search(&user_dn, Scope::Base, "(objectClass=*)", vec!["uid"])
            .is_err()
    );
    let mut new_connection = LdapConn::new(&env::ldap_url()).unwrap();
    new_connection
        .simple_bind(&user_dn, "new-password")
        .unwrap()
        .success()
        .unwrap();
    new_connection.unbind().unwrap();
    admin.unbind().unwrap();
}

fn get_users_and_groups(results: SearchResult) -> HashMap<String, HashSet<String>> {
    let results = results
        .success()
        .expect("failed to get successful result")
        .0;
    let mut found_users: HashMap<String, HashSet<String>> = HashMap::new();
    for result in results {
        let attrs = SearchEntry::construct(result).attrs;
        let user = attrs.get("uid").unwrap().first().unwrap();
        let user_groups = attrs.get("memberof").unwrap().clone();
        let mut groups: HashSet<String> = HashSet::new();
        groups.extend(user_groups.clone());
        found_users.insert(user.clone(), groups);
    }
    found_users
}
