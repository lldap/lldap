use crate::infra::cookies::get_cookie;
use anyhow::Result;
use lldap_auth::{
    access_control::{CredentialScope, Permission, ValidationResults},
    types::UserId,
};
use std::collections::HashSet;

/// Same precedence as the server: admin, then password manager, then read-only.
pub fn permission_from_groups(groups: &HashSet<String>) -> Permission {
    if groups.contains("lldap_admin") {
        Permission::Admin
    } else if groups.contains("lldap_password_manager") {
        Permission::PasswordManager
    } else if groups.contains("lldap_strict_readonly") {
        Permission::Readonly
    } else {
        Permission::Regular
    }
}

pub fn permission_to_cookie(permission: Permission) -> &'static str {
    match permission {
        Permission::Admin => "admin",
        Permission::PasswordManager => "password_manager",
        Permission::Readonly => "readonly",
        Permission::Regular => "regular",
    }
}

fn permission_from_cookie(value: &str) -> Permission {
    match value {
        "admin" => Permission::Admin,
        "password_manager" => Permission::PasswordManager,
        "readonly" => Permission::Readonly,
        _ => Permission::Regular,
    }
}

/// The logged-in user, so that the UI can use the same permission checks as the server.
pub fn logged_in_user(user_id: &str, permission: Permission) -> ValidationResults {
    ValidationResults {
        user: UserId::new(user_id),
        permission,
        scope: CredentialScope::Full,
    }
}

pub fn logged_in_user_from_cookies() -> Result<Option<ValidationResults>> {
    let Some(user_id) = get_cookie("user_id")? else {
        return Ok(None);
    };
    let permission = match get_cookie("permission")? {
        Some(value) => permission_from_cookie(&value),
        // Sessions started before the "permission" cookie only have "is_admin".
        None => match get_cookie("is_admin")? {
            Some(is_admin) if is_admin == "true" => Permission::Admin,
            Some(_) => Permission::Regular,
            None => return Ok(None),
        },
    };
    Ok(Some(logged_in_user(&user_id, permission)))
}
