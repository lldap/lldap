use crate::types::UserId;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum Permission {
    Admin,
    PasswordManager,
    Readonly,
    Regular,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum CredentialScope {
    Full,
    PasswordReset,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidationResults {
    pub user: UserId,
    pub permission: Permission,
    pub scope: CredentialScope,
}

impl ValidationResults {
    #[cfg(feature = "test")]
    pub fn admin() -> Self {
        Self {
            user: UserId::new("admin"),
            permission: Permission::Admin,
            scope: CredentialScope::Full,
        }
    }

    #[must_use]
    pub fn is_admin(&self) -> bool {
        match self.scope {
            CredentialScope::Full => self.permission == Permission::Admin,
            CredentialScope::PasswordReset => false,
        }
    }

    #[must_use]
    pub fn can_read_all(&self) -> bool {
        match self.scope {
            CredentialScope::Full => {
                self.permission == Permission::Admin
                    || self.permission == Permission::Readonly
                    || self.permission == Permission::PasswordManager
            }
            CredentialScope::PasswordReset => false,
        }
    }

    #[must_use]
    pub fn can_read(&self, user: &UserId) -> bool {
        match self.scope {
            CredentialScope::Full => {
                self.permission == Permission::Admin
                    || self.permission == Permission::PasswordManager
                    || self.permission == Permission::Readonly
                    || &self.user == user
            }
            CredentialScope::PasswordReset => false,
        }
    }

    #[must_use]
    pub fn can_change_password(&self, user: &UserId, user_is_admin: bool) -> bool {
        match self.scope {
            CredentialScope::Full => {
                self.permission == Permission::Admin
                    || (self.permission == Permission::PasswordManager && !user_is_admin)
                    || &self.user == user
            }
            CredentialScope::PasswordReset => &self.user == user,
        }
    }

    #[must_use]
    pub fn can_write(&self, user: &UserId) -> bool {
        match self.scope {
            CredentialScope::Full => self.permission == Permission::Admin || &self.user == user,
            CredentialScope::PasswordReset => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_scope_preserves_permission_access() {
        let bob = UserId::new("bob");
        let other = UserId::new("other");
        for (
            permission,
            is_admin,
            can_read_all,
            can_write_other,
            can_change_other,
            can_change_admin,
        ) in [
            (Permission::Admin, true, true, true, true, true),
            (Permission::PasswordManager, false, true, false, true, false),
            (Permission::Readonly, false, true, false, false, false),
            (Permission::Regular, false, false, false, false, false),
        ] {
            let credentials = ValidationResults {
                user: bob.clone(),
                permission,
                scope: CredentialScope::Full,
            };
            assert_eq!(credentials.is_admin(), is_admin, "{permission:?}");
            assert_eq!(credentials.can_read_all(), can_read_all, "{permission:?}");
            assert!(credentials.can_read(&bob), "{permission:?}");
            assert_eq!(credentials.can_read(&other), can_read_all, "{permission:?}");
            assert!(credentials.can_write(&bob), "{permission:?}");
            assert_eq!(
                credentials.can_write(&other),
                can_write_other,
                "{permission:?}"
            );
            assert!(
                credentials.can_change_password(&bob, true),
                "{permission:?}"
            );
            assert_eq!(
                credentials.can_change_password(&other, false),
                can_change_other,
                "{permission:?}"
            );
            assert_eq!(
                credentials.can_change_password(&other, true),
                can_change_admin,
                "{permission:?}"
            );
        }
    }

    #[test]
    fn password_reset_scope_restricts_all_permissions() {
        let bob = UserId::new("bob");
        let other = UserId::new("other");
        for permission in [
            Permission::Admin,
            Permission::PasswordManager,
            Permission::Readonly,
            Permission::Regular,
        ] {
            let credentials = ValidationResults {
                user: bob.clone(),
                permission,
                scope: CredentialScope::PasswordReset,
            };
            assert!(!credentials.is_admin(), "{permission:?}");
            assert!(!credentials.can_read_all(), "{permission:?}");
            assert!(!credentials.can_read(&bob), "{permission:?}");
            assert!(!credentials.can_read(&other), "{permission:?}");
            assert!(!credentials.can_write(&bob), "{permission:?}");
            assert!(!credentials.can_write(&other), "{permission:?}");
            assert!(
                credentials.can_change_password(&bob, true),
                "{permission:?}"
            );
            assert!(
                !credentials.can_change_password(&other, false),
                "{permission:?}"
            );
            assert!(
                !credentials.can_change_password(&other, true),
                "{permission:?}"
            );
        }
    }
}
