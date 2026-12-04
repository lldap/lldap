use crate::SqlBackendHandler;
use async_trait::async_trait;
use base64::Engine;
use bincode::Options;
use lldap_access_control::can_change_password;
use lldap_auth::{access_control::CredentialScope, opaque};
use lldap_domain::types::UserId;
use lldap_domain_handlers::handler::{BindRequest, LoginHandler};
use lldap_domain_model::{
    error::{DomainError, Result},
    model::{
        self, JwtRefreshStorageColumn, JwtStorageColumn, PasswordResetTokensColumn, UserColumn,
    },
};
use lldap_opaque_handler::{OpaqueHandler, ValidationResults, login, registration};
use sea_orm::{
    ColumnTrait, ConnectionTrait, DbBackend, EntityTrait, QueryFilter, QuerySelect,
    TransactionTrait,
};
use secstr::SecUtf8;
use tracing::{debug, info, instrument, warn};

type SqlOpaqueHandler = SqlBackendHandler;

#[derive(serde::Serialize, serde::Deserialize)]
enum SealedServerData {
    Login(login::ServerData),
    Registration(registration::ServerData),
}

#[derive(Clone, Copy)]
enum ServerDataPurpose {
    Login,
    Registration,
}

fn open_server_data(
    secret_key: &orion::aead::SecretKey,
    encoded: &str,
) -> Result<SealedServerData> {
    let encrypted = base64::engine::general_purpose::STANDARD.decode(encoded)?;
    let plaintext = orion::aead::open(secret_key, &encrypted)?;
    Ok(bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .reject_trailing_bytes()
        .deserialize(&plaintext)?)
}

#[instrument(skip_all, level = "debug", err, fields(username = %username.as_str()))]
fn passwords_match(
    password_file_bytes: &[u8],
    clear_password: &str,
    opaque_setup: &opaque::server::ServerSetup,
    username: &UserId,
) -> Result<()> {
    use opaque::{client, server};
    let mut rng = rand::rngs::OsRng;
    let client_login_start_result = client::login::start_login(clear_password, &mut rng)?;

    let password_file = server::ServerRegistration::deserialize(password_file_bytes)
        .map_err(opaque::AuthenticationError::ProtocolError)?;
    let server_login_start_result = server::login::start_login(
        &mut rng,
        opaque_setup,
        Some(password_file),
        client_login_start_result.message,
        username,
    )?;
    client::login::finish_login(
        client_login_start_result.state,
        server_login_start_result.message,
    )?;
    Ok(())
}

impl SqlBackendHandler {
    fn get_orion_secret_key(&self, purpose: ServerDataPurpose) -> Result<orion::aead::SecretKey> {
        let label = match purpose {
            ServerDataPurpose::Login => b"lldap-opaque-server-data-v1\0login".as_slice(),
            ServerDataPurpose::Registration => b"lldap-opaque-server-data-v1\0registration",
        };
        let master = orion::auth::SecretKey::from_slice(self.opaque_setup.keypair().private())?;
        let derived = orion::auth::authenticate(&master, label)?;
        Ok(orion::aead::SecretKey::from_slice(
            derived.unprotected_as_bytes(),
        )?)
    }

    #[instrument(skip(self), level = "debug", err)]
    async fn get_password_file_for_user(&self, user_id: UserId) -> Result<Option<Vec<u8>>> {
        // Fetch the previously registered password file from the DB.
        Ok(model::User::find_by_id(user_id)
            .select_only()
            .column(UserColumn::PasswordHash)
            .into_tuple::<(Option<Vec<u8>>,)>()
            .one(&self.sql_pool)
            .await?
            .and_then(|u| u.0))
    }

    #[instrument(skip(self, user_id), level = "debug", err)]
    async fn get_password_modified_date_for_user(
        &self,
        user_id: UserId,
    ) -> Result<Option<chrono::DateTime<chrono::Utc>>> {
        Ok(model::User::find_by_id(user_id)
            .select_only()
            .column(UserColumn::PasswordModifiedDate)
            .into_tuple::<(Option<chrono::NaiveDateTime>,)>()
            .one(&self.sql_pool)
            .await?
            .and_then(|u| u.0.map(|date| date.and_utc())))
    }
}

/// How long a registration transaction (start -> finish) stays usable after it was
/// started. After that, the client has to restart the password change.
const REGISTRATION_TRANSACTION_TTL: chrono::Duration = chrono::Duration::seconds(30);

fn registration_transaction_expiry() -> chrono::DateTime<chrono::Utc> {
    chrono::Utc::now() + REGISTRATION_TRANSACTION_TTL
}

#[async_trait]
impl LoginHandler for SqlBackendHandler {
    #[instrument(skip_all, level = "debug", err)]
    async fn bind(&self, request: BindRequest) -> Result<()> {
        if let Some(password_hash) = self
            .get_password_file_for_user(request.name.clone())
            .await?
        {
            info!(r#"Login attempt for "{}""#, &request.name);
            if passwords_match(
                &password_hash,
                &request.password,
                &self.opaque_setup,
                &request.name,
            )
            .is_ok()
            {
                return Ok(());
            }
        } else {
            debug!(
                r#"User "{}" doesn't exist or has no password"#,
                &request.name
            );
        }
        Err(DomainError::AuthenticationError(format!(
            r#"for user "{}""#,
            request.name
        )))
    }
}

#[async_trait]
impl OpaqueHandler for SqlOpaqueHandler {
    #[instrument(skip_all, level = "debug", err)]
    async fn login_start(
        &self,
        request: login::ClientLoginStartRequest,
    ) -> Result<login::ServerLoginStartResponse> {
        let user_id = request.username;
        info!(r#"OPAQUE login attempt for "{}""#, &user_id);
        let password_record = model::User::find_by_id(user_id.clone())
            .select_only()
            .column(UserColumn::PasswordHash)
            .column(UserColumn::PasswordModifiedDate)
            .into_tuple::<(Option<Vec<u8>>, chrono::NaiveDateTime)>()
            .one(&self.sql_pool)
            .await?;
        let (password_file, password_modified_at_snapshot) = match password_record {
            Some((Some(password_file), modified_at)) => {
                (Some(password_file), Some(modified_at.and_utc()))
            }
            _ => (None, None),
        };
        let maybe_password_file = password_file
            .as_ref()
            .map(|bytes| {
                opaque::server::ServerRegistration::deserialize(bytes).map_err(|_| {
                    DomainError::InternalError(format!("Corrupted password file for {}", &user_id))
                })
            })
            .transpose()?;

        let mut rng = rand::rngs::OsRng;
        // Get the CredentialResponse for the user, or a dummy one if no user/no password.
        let start_response = opaque::server::login::start_login(
            &mut rng,
            &self.opaque_setup,
            maybe_password_file,
            request.login_start_request,
            &user_id,
        )?;
        let secret_key = self.get_orion_secret_key(ServerDataPurpose::Login)?;
        let server_data = SealedServerData::Login(login::ServerData {
            username: user_id,
            server_login: start_response.state,
            password_modified_at_snapshot,
        });
        let encrypted_state = orion::aead::seal(&secret_key, &bincode::serialize(&server_data)?)?;

        Ok(login::ServerLoginStartResponse {
            server_data: base64::engine::general_purpose::STANDARD.encode(encrypted_state),
            credential_response: start_response.message,
        })
    }

    #[instrument(skip_all, level = "debug", err)]
    async fn login_finish(&self, request: login::ClientLoginFinishRequest) -> Result<UserId> {
        let secret_key = self.get_orion_secret_key(ServerDataPurpose::Login)?;
        let SealedServerData::Login(login::ServerData {
            username,
            server_login,
            password_modified_at_snapshot,
        }) = open_server_data(&secret_key, &request.server_data)?
        else {
            return Err(DomainError::AuthenticationError(
                "Invalid server data for login".to_string(),
            ));
        };
        // Finish the login: this makes sure the client data is correct, and gives a session key we
        // don't need.
        match opaque::server::login::finish_login(server_login, request.credential_finalization) {
            Ok(session) => {
                info!(r#"OPAQUE login successful for "{}""#, &username);
                let _ = session.session_key;
            }
            Err(e) => {
                warn!(r#"OPAQUE login attempt failed for "{}""#, &username);
                return Err(e.into());
            }
        };

        if password_modified_at_snapshot.is_none()
            || self
                .get_password_modified_date_for_user(username.clone())
                .await?
                != password_modified_at_snapshot
        {
            return Err(DomainError::AuthenticationError(
                "The password changed during login".to_string(),
            ));
        }
        Ok(username)
    }

    #[instrument(skip_all, level = "debug", err)]
    async fn registration_start(
        &self,
        request: registration::ClientRegistrationStartRequest,
        validation_results: &ValidationResults,
    ) -> Result<registration::ServerRegistrationStartResponse> {
        let password_modified_at_snapshot = self
            .get_password_modified_date_for_user(request.username.clone())
            .await?
            .ok_or_else(|| {
                DomainError::EntityNotFound(format!("User not found: {}", &request.username))
            })?;
        let start_response = opaque::server::registration::start_registration(
            &self.opaque_setup,
            request.registration_start_request,
            &request.username,
        )?;
        let secret_key = self.get_orion_secret_key(ServerDataPurpose::Registration)?;
        let server_data = SealedServerData::Registration(registration::ServerData {
            username: request.username,
            initiator: validation_results.user.clone(),
            initiator_is_password_reset: validation_results.scope == CredentialScope::PasswordReset,
            expires_at: registration_transaction_expiry(),
            password_modified_at_snapshot,
        });
        let encrypted_state = orion::aead::seal(&secret_key, &bincode::serialize(&server_data)?)?;
        Ok(registration::ServerRegistrationStartResponse {
            server_data: base64::engine::general_purpose::STANDARD.encode(encrypted_state),
            registration_response: start_response.message,
        })
    }

    #[instrument(skip_all, level = "debug", err)]
    async fn registration_finish(
        &self,
        request: registration::ClientRegistrationFinishRequest,
        validation_results: &ValidationResults,
    ) -> Result<()> {
        let secret_key = self.get_orion_secret_key(ServerDataPurpose::Registration)?;
        let SealedServerData::Registration(registration::ServerData {
            username,
            initiator,
            initiator_is_password_reset,
            expires_at,
            password_modified_at_snapshot,
        }) = open_server_data(&secret_key, &request.server_data)?
        else {
            return Err(DomainError::AuthenticationError(
                "Invalid server data for registration".to_string(),
            ));
        };
        if chrono::Utc::now() >= expires_at {
            return Err(DomainError::AuthenticationError(
                "Registration request expired; restart the password change".to_string(),
            ));
        }
        if validation_results.user != initiator {
            return Err(DomainError::AuthenticationError(
                "The registration request was started by another user".to_string(),
            ));
        }
        if initiator_is_password_reset
            != (validation_results.scope == CredentialScope::PasswordReset)
        {
            return Err(DomainError::AuthenticationError(
                "The registration request was started with different credentials".to_string(),
            ));
        }
        if !can_change_password(self, validation_results, &username).await? {
            return Err(DomainError::AuthenticationError(
                "Not authorized to change the user's password".to_string(),
            ));
        }
        let password_file =
            opaque::server::registration::get_password_file(request.registration_upload);
        let minimum_advance = match self.sql_pool.get_database_backend() {
            DbBackend::MySql => chrono::Duration::seconds(1),
            _ => chrono::Duration::milliseconds(1),
        };
        let now = chrono::Utc::now()
            .max(password_modified_at_snapshot + minimum_advance)
            .naive_utc();
        let password_snapshot_matches = match self.sql_pool.get_database_backend() {
            // SQLite stores timestamps as text, with potentially different fractional formatting.
            DbBackend::Sqlite => sea_orm::sea_query::Expr::cust_with_values(
                "strftime('%Y-%m-%d %H:%M:%f', password_modified_date) = strftime('%Y-%m-%d %H:%M:%f', ?)",
                [password_modified_at_snapshot.naive_utc()],
            ),
            _ => ColumnTrait::eq(
                &UserColumn::PasswordModifiedDate,
                password_modified_at_snapshot.naive_utc(),
            ),
        };
        let transaction = self.sql_pool.begin().await?;
        let update = model::User::update_many()
            .col_expr(
                UserColumn::PasswordHash,
                sea_orm::sea_query::Expr::value(password_file.serialize()),
            )
            .col_expr(
                UserColumn::PasswordModifiedDate,
                sea_orm::sea_query::Expr::value(now),
            )
            .col_expr(
                UserColumn::ModifiedDate,
                sea_orm::sea_query::Expr::value(now),
            )
            .filter(ColumnTrait::eq(&UserColumn::UserId, username.clone()))
            .filter(password_snapshot_matches);
        let update_result = update.exec(&transaction).await?;
        assert!(
            update_result.rows_affected <= 1,
            "Password update affected more than one user"
        );
        if update_result.rows_affected == 0 {
            if model::User::find_by_id(username.clone())
                .one(&transaction)
                .await?
                .is_none()
            {
                return Err(DomainError::EntityNotFound(format!(
                    "User not found: {}",
                    &username
                )));
            }
            return Err(DomainError::AuthenticationError(
                "The password was changed since the registration was started; restart the password change"
                    .to_string(),
            ));
        }
        model::JwtStorage::delete_many()
            .filter(JwtStorageColumn::UserId.eq(&username))
            .exec(&transaction)
            .await?;
        model::JwtRefreshStorage::delete_many()
            .filter(JwtRefreshStorageColumn::UserId.eq(&username))
            .exec(&transaction)
            .await?;
        model::PasswordResetTokens::delete_many()
            .filter(PasswordResetTokensColumn::UserId.eq(&username))
            .exec(&transaction)
            .await?;
        transaction.commit().await?;
        info!(r#"Successfully (re)set password for "{}""#, &username);
        Ok(())
    }
}

/// Convenience function to set a user's password.
#[instrument(skip_all, level = "debug", err, fields(username = %username.as_str()))]
pub async fn register_password(
    opaque_handler: &SqlOpaqueHandler,
    validation_results: &ValidationResults,
    username: UserId,
    password: &SecUtf8,
) -> Result<()> {
    let mut rng = rand::rngs::OsRng;
    use registration::*;
    let registration_start =
        opaque::client::registration::start_registration(password.unsecure().as_bytes(), &mut rng)?;
    let start_response = opaque_handler
        .registration_start(
            ClientRegistrationStartRequest {
                username,
                registration_start_request: registration_start.message,
            },
            validation_results,
        )
        .await?;
    let registration_finish = opaque::client::registration::finish_registration(
        registration_start.state,
        start_response.registration_response,
        &mut rng,
    )?;
    opaque_handler
        .registration_finish(
            ClientRegistrationFinishRequest {
                server_data: start_response.server_data,
                registration_upload: registration_finish.message,
            },
            validation_results,
        )
        .await
}

#[cfg(test)]
mod tests {
    use self::opaque::server::generate_random_private_key;

    use super::*;
    use crate::sql_backend_handler::tests::{
        get_initialized_db, insert_user, insert_user_no_password,
    };
    use chrono::TimeZone;
    use lldap_auth::access_control::Permission;

    fn self_credentials(username: &str) -> ValidationResults {
        ValidationResults {
            user: UserId::new(username),
            permission: Permission::Regular,
            scope: CredentialScope::Full,
        }
    }

    fn admin_credentials() -> ValidationResults {
        ValidationResults {
            user: UserId::new("admin"),
            permission: Permission::Admin,
            scope: CredentialScope::Full,
        }
    }

    async fn start_registration_transaction(
        handler: &SqlBackendHandler,
        username: &str,
        password: &str,
        validation_results: &ValidationResults,
    ) -> Result<registration::ClientRegistrationFinishRequest> {
        let mut rng = rand::rngs::OsRng;
        let registration_start =
            opaque::client::registration::start_registration(password.as_bytes(), &mut rng)?;
        let start_response = handler
            .registration_start(
                registration::ClientRegistrationStartRequest {
                    username: UserId::new(username),
                    registration_start_request: registration_start.message,
                },
                validation_results,
            )
            .await?;
        let registration_finish = opaque::client::registration::finish_registration(
            registration_start.state,
            start_response.registration_response,
            &mut rng,
        )?;
        Ok(registration::ClientRegistrationFinishRequest {
            server_data: start_response.server_data,
            registration_upload: registration_finish.message,
        })
    }

    async fn attempt_login(
        opaque_handler: &SqlOpaqueHandler,
        username: &str,
        password: &str,
    ) -> Result<()> {
        let mut rng = rand::rngs::OsRng;
        use login::*;
        let login_start = opaque::client::login::start_login(password, &mut rng)?;
        let start_response = opaque_handler
            .login_start(ClientLoginStartRequest {
                username: UserId::new(username),
                login_start_request: login_start.message,
            })
            .await?;
        let login_finish = opaque::client::login::finish_login(
            login_start.state,
            start_response.credential_response,
        )?;
        opaque_handler
            .login_finish(ClientLoginFinishRequest {
                server_data: start_response.server_data,
                credential_finalization: login_finish.message,
            })
            .await?;
        Ok(())
    }

    #[tokio::test]
    async fn test_opaque_flow() -> Result<()> {
        let sql_pool = get_initialized_db().await;
        crate::logging::init_for_tests();
        let backend_handler = SqlBackendHandler::new(generate_random_private_key(), sql_pool);
        insert_user_no_password(&backend_handler, "bob").await;
        insert_user_no_password(&backend_handler, "john").await;
        attempt_login(&backend_handler, "bob", "bob00")
            .await
            .unwrap_err();
        register_password(
            &backend_handler,
            &admin_credentials(),
            UserId::new("bob"),
            &secstr::SecUtf8::from("bob00"),
        )
        .await?;
        attempt_login(&backend_handler, "bob", "wrong_password")
            .await
            .unwrap_err();
        attempt_login(&backend_handler, "bob", "bob00").await?;
        Ok(())
    }

    #[tokio::test]
    async fn test_finish_rejects_wrong_server_data_and_trailing_bytes() -> Result<()> {
        let sql_pool = get_initialized_db().await;
        let handler = SqlBackendHandler::new(generate_random_private_key(), sql_pool);
        insert_user(&handler, "bob", "old_password").await;

        let mut rng = rand::rngs::OsRng;
        let client_start = opaque::client::login::start_login("old_password", &mut rng)?;
        let response = handler
            .login_start(login::ClientLoginStartRequest {
                username: UserId::new("bob"),
                login_start_request: client_start.message,
            })
            .await?;
        let SealedServerData::Login(server_data) = open_server_data(
            &handler.get_orion_secret_key(ServerDataPurpose::Login)?,
            &response.server_data,
        )?
        else {
            panic!("Expected login server data");
        };
        assert_eq!(
            server_data.password_modified_at_snapshot,
            handler
                .get_password_modified_date_for_user(UserId::new("bob"))
                .await?
        );
        let client_finish =
            opaque::client::login::finish_login(client_start.state, response.credential_response)?;
        let login_request = login::ClientLoginFinishRequest {
            server_data: response.server_data,
            credential_finalization: client_finish.message,
        };
        let registration_request = start_registration_transaction(
            &handler,
            "bob",
            "new_password",
            &self_credentials("bob"),
        )
        .await?;

        let mut wrong_login = login_request.clone();
        wrong_login.server_data = registration_request.server_data.clone();
        assert!(matches!(
            handler.login_finish(wrong_login).await,
            Err(DomainError::UnknownCryptoError(_))
        ));
        let mut wrong_registration = registration_request.clone();
        wrong_registration.server_data = login_request.server_data.clone();
        assert!(matches!(
            handler
                .registration_finish(wrong_registration, &self_credentials("bob"))
                .await,
            Err(DomainError::UnknownCryptoError(_))
        ));

        let login_key = handler.get_orion_secret_key(ServerDataPurpose::Login)?;
        let registration_key = handler.get_orion_secret_key(ServerDataPurpose::Registration)?;
        let reseal = |encoded: &str,
                      source_key: &orion::aead::SecretKey,
                      target_key: &orion::aead::SecretKey,
                      append_byte: bool|
         -> Result<String> {
            let encrypted = base64::engine::general_purpose::STANDARD.decode(encoded)?;
            let mut plaintext = orion::aead::open(source_key, &encrypted)?;
            if append_byte {
                plaintext.push(0);
            }
            Ok(base64::engine::general_purpose::STANDARD
                .encode(orion::aead::seal(target_key, &plaintext)?))
        };
        let mut wrong_login = login_request.clone();
        wrong_login.server_data = reseal(
            &registration_request.server_data,
            &registration_key,
            &login_key,
            false,
        )?;
        assert!(matches!(
            handler.login_finish(wrong_login).await,
            Err(DomainError::AuthenticationError(_))
        ));
        let mut wrong_registration = registration_request.clone();
        wrong_registration.server_data = reseal(
            &login_request.server_data,
            &login_key,
            &registration_key,
            false,
        )?;
        assert!(matches!(
            handler
                .registration_finish(wrong_registration, &self_credentials("bob"))
                .await,
            Err(DomainError::AuthenticationError(_))
        ));
        let mut trailing_login = login_request.clone();
        trailing_login.server_data =
            reseal(&login_request.server_data, &login_key, &login_key, true)?;
        assert!(matches!(
            handler.login_finish(trailing_login).await,
            Err(DomainError::BinarySerializationError(_))
        ));
        let mut trailing_registration = registration_request.clone();
        trailing_registration.server_data = reseal(
            &registration_request.server_data,
            &registration_key,
            &registration_key,
            true,
        )?;
        assert!(matches!(
            handler
                .registration_finish(trailing_registration, &self_credentials("bob"))
                .await,
            Err(DomainError::BinarySerializationError(_))
        ));

        handler.login_finish(login_request).await?;
        handler
            .registration_finish(registration_request, &self_credentials("bob"))
            .await?;
        attempt_login(&handler, "bob", "new_password").await?;
        Ok(())
    }

    #[tokio::test]
    async fn test_login_started_before_password_change_is_rejected() -> Result<()> {
        let sql_pool = get_initialized_db().await;
        let handler = SqlBackendHandler::new(generate_random_private_key(), sql_pool);
        insert_user(&handler, "bob", "old_password").await;
        let mut rng = rand::rngs::OsRng;
        let client_start = opaque::client::login::start_login("old_password", &mut rng)?;
        let response = handler
            .login_start(login::ClientLoginStartRequest {
                username: UserId::new("bob"),
                login_start_request: client_start.message,
            })
            .await?;
        let client_finish =
            opaque::client::login::finish_login(client_start.state, response.credential_response)?;
        register_password(
            &handler,
            &admin_credentials(),
            UserId::new("bob"),
            &secstr::SecUtf8::from("new_password"),
        )
        .await?;
        let result = handler
            .login_finish(login::ClientLoginFinishRequest {
                server_data: response.server_data,
                credential_finalization: client_finish.message,
            })
            .await;
        assert!(matches!(result, Err(DomainError::AuthenticationError(_))));
        attempt_login(&handler, "bob", "new_password").await?;
        Ok(())
    }

    #[tokio::test]
    async fn test_password_reset_rolls_back_if_token_revocation_fails() -> Result<()> {
        use sea_orm::Statement;

        let sql_pool = get_initialized_db().await;
        let handler = SqlBackendHandler::new(generate_random_private_key(), sql_pool.clone());
        insert_user(&handler, "bob", "old_password").await;
        sql_pool
            .execute(Statement::from_string(
                DbBackend::Sqlite,
                "INSERT INTO jwt_storage (jwt_hash, user_id, expiry_date, blacklisted) VALUES (1, 'bob', '2030-01-01 00:00:00', 0)",
            ))
            .await?;
        sql_pool
            .execute(Statement::from_string(
                DbBackend::Sqlite,
                "CREATE TRIGGER fail_jwt_delete BEFORE DELETE ON jwt_storage BEGIN SELECT RAISE(FAIL, 'test failure'); END",
            ))
            .await?;
        assert!(
            register_password(
                &handler,
                &ValidationResults {
                    user: UserId::new("bob"),
                    permission: Permission::Regular,
                    scope: CredentialScope::PasswordReset,
                },
                UserId::new("bob"),
                &secstr::SecUtf8::from("new_password"),
            )
            .await
            .is_err()
        );
        attempt_login(&handler, "bob", "old_password").await?;
        attempt_login(&handler, "bob", "new_password")
            .await
            .unwrap_err();
        assert!(
            model::JwtStorage::find_by_id(1)
                .one(&sql_pool)
                .await?
                .is_some()
        );
        Ok(())
    }

    #[tokio::test]
    async fn test_bind_user() {
        let sql_pool = get_initialized_db().await;
        let handler = SqlOpaqueHandler::new(generate_random_private_key(), sql_pool.clone());
        insert_user(&handler, "bob", "bob00").await;

        handler
            .bind(BindRequest {
                name: UserId::new("bob"),
                password: "bob00".to_string(),
            })
            .await
            .unwrap();
        handler
            .bind(BindRequest {
                name: UserId::new("andrew"),
                password: "bob00".to_string(),
            })
            .await
            .unwrap_err();
        handler
            .bind(BindRequest {
                name: UserId::new("bob"),
                password: "wrong_password".to_string(),
            })
            .await
            .unwrap_err();
    }

    #[tokio::test]
    async fn test_registration_finish_requires_matching_credentials() -> Result<()> {
        let sql_pool = get_initialized_db().await;
        let handler = SqlBackendHandler::new(generate_random_private_key(), sql_pool);
        insert_user_no_password(&handler, "bob").await;

        let finish_request =
            start_registration_transaction(&handler, "bob", "bob00", &self_credentials("bob"))
                .await?;
        let err = handler
            .registration_finish(finish_request.clone(), &self_credentials("john"))
            .await
            .unwrap_err();
        assert!(matches!(err, DomainError::AuthenticationError(_)));
        handler
            .registration_finish(finish_request, &self_credentials("bob"))
            .await
            .unwrap();
        attempt_login(&handler, "bob", "bob00").await.unwrap();
        Ok(())
    }

    #[tokio::test]
    async fn test_registration_finish_admin_cannot_finish_user_transaction() -> Result<()> {
        let sql_pool = get_initialized_db().await;
        let handler = SqlBackendHandler::new(generate_random_private_key(), sql_pool);
        insert_user_no_password(&handler, "bob").await;

        let finish_request =
            start_registration_transaction(&handler, "bob", "bob00", &self_credentials("bob"))
                .await?;
        let err = handler
            .registration_finish(finish_request.clone(), &admin_credentials())
            .await
            .unwrap_err();
        assert!(matches!(err, DomainError::AuthenticationError(_)));
        handler
            .registration_finish(finish_request, &self_credentials("bob"))
            .await
            .unwrap();
        attempt_login(&handler, "bob", "bob00").await.unwrap();
        Ok(())
    }

    #[tokio::test]
    async fn test_registration_finish_admin_can_change_other_users() -> Result<()> {
        let sql_pool = get_initialized_db().await;
        let handler = SqlBackendHandler::new(generate_random_private_key(), sql_pool);
        insert_user_no_password(&handler, "bob").await;

        let finish_request =
            start_registration_transaction(&handler, "bob", "bob00", &admin_credentials()).await?;
        handler
            .registration_finish(finish_request, &admin_credentials())
            .await
            .unwrap();
        attempt_login(&handler, "bob", "bob00").await.unwrap();
        Ok(())
    }

    #[tokio::test]
    async fn test_registration_finish_accepts_migrated_sqlite_timestamps() -> Result<()> {
        use sea_orm::{ConnectionTrait, DbBackend, Statement};

        let sql_pool = get_initialized_db().await;
        let handler = SqlBackendHandler::new(generate_random_private_key(), sql_pool.clone());
        for (username, timestamp) in [
            ("bob", "2020-01-01 00:00:00.120000"),
            ("john", "2020-01-01 00:00:00.000000"),
        ] {
            insert_user_no_password(&handler, username).await;
            sql_pool
                .execute(Statement::from_sql_and_values(
                    DbBackend::Sqlite,
                    "UPDATE users SET password_modified_date = ? WHERE user_id = ?",
                    [timestamp.into(), username.into()],
                ))
                .await?;
            let finish_request = start_registration_transaction(
                &handler,
                username,
                "new_password",
                &self_credentials(username),
            )
            .await?;
            handler
                .registration_finish(finish_request, &self_credentials(username))
                .await?;
            attempt_login(&handler, username, "new_password").await?;
        }
        Ok(())
    }

    #[tokio::test]
    async fn test_registration_finish_rejects_sqlite_timestamp_changed_by_millisecond() -> Result<()>
    {
        use sea_orm::{ConnectionTrait, DbBackend, Statement};

        let sql_pool = get_initialized_db().await;
        let handler = SqlBackendHandler::new(generate_random_private_key(), sql_pool.clone());
        insert_user_no_password(&handler, "bob").await;
        sql_pool
            .execute(Statement::from_string(
                DbBackend::Sqlite,
                "UPDATE users SET password_modified_date = '2020-01-01 00:00:00.120000' WHERE user_id = 'bob'",
            ))
            .await?;
        let finish_request = start_registration_transaction(
            &handler,
            "bob",
            "new_password",
            &self_credentials("bob"),
        )
        .await?;
        sql_pool
            .execute(Statement::from_string(
                DbBackend::Sqlite,
                "UPDATE users SET password_modified_date = '2020-01-01 00:00:00.121000' WHERE user_id = 'bob'",
            ))
            .await?;
        let err = handler
            .registration_finish(finish_request, &self_credentials("bob"))
            .await
            .unwrap_err();
        assert!(matches!(err, DomainError::AuthenticationError(_)));
        Ok(())
    }

    #[tokio::test]
    async fn test_registration_finish_replay_rejected() -> Result<()> {
        let sql_pool = get_initialized_db().await;
        let handler = SqlBackendHandler::new(generate_random_private_key(), sql_pool);
        insert_user_no_password(&handler, "bob").await;

        let finish_request =
            start_registration_transaction(&handler, "bob", "bob00", &self_credentials("bob"))
                .await?;
        handler
            .registration_finish(finish_request.clone(), &self_credentials("bob"))
            .await
            .unwrap();
        let err = handler
            .registration_finish(finish_request, &self_credentials("bob"))
            .await
            .unwrap_err();
        assert!(matches!(err, DomainError::AuthenticationError(_)));
        attempt_login(&handler, "bob", "bob00").await.unwrap();
        Ok(())
    }

    #[tokio::test]
    async fn test_password_change_advances_timestamp_even_if_clock_is_behind() -> Result<()> {
        use sea_orm::{ConnectionTrait, DbBackend, Statement};

        let sql_pool = get_initialized_db().await;
        let handler = SqlBackendHandler::new(generate_random_private_key(), sql_pool.clone());
        insert_user_no_password(&handler, "bob").await;
        sql_pool
            .execute(Statement::from_string(
                DbBackend::Sqlite,
                "UPDATE users SET password_modified_date = '2099-01-01 00:00:00.120' WHERE user_id = 'bob'",
            ))
            .await?;
        let before = handler
            .get_password_modified_date_for_user(UserId::new("bob"))
            .await?
            .unwrap();
        let finish_request =
            start_registration_transaction(&handler, "bob", "bob00", &self_credentials("bob"))
                .await?;
        handler
            .registration_finish(finish_request.clone(), &self_credentials("bob"))
            .await?;
        let after = handler
            .get_password_modified_date_for_user(UserId::new("bob"))
            .await?
            .unwrap();
        assert!(after >= before + chrono::Duration::milliseconds(1));
        assert!(
            handler
                .registration_finish(finish_request, &self_credentials("bob"))
                .await
                .is_err()
        );
        Ok(())
    }

    #[tokio::test]
    async fn test_registration_finish_rejected_after_password_change() -> Result<()> {
        let sql_pool = get_initialized_db().await;
        let handler = SqlBackendHandler::new(generate_random_private_key(), sql_pool);
        insert_user_no_password(&handler, "bob").await;

        let finish_request = start_registration_transaction(
            &handler,
            "bob",
            "staged_password",
            &self_credentials("bob"),
        )
        .await?;
        register_password(
            &handler,
            &admin_credentials(),
            UserId::new("bob"),
            &secstr::SecUtf8::from("recovery_password"),
        )
        .await
        .unwrap();
        let err = handler
            .registration_finish(finish_request, &self_credentials("bob"))
            .await
            .unwrap_err();
        assert!(matches!(err, DomainError::AuthenticationError(_)));
        attempt_login(&handler, "bob", "recovery_password")
            .await
            .unwrap();
        attempt_login(&handler, "bob", "staged_password")
            .await
            .unwrap_err();
        Ok(())
    }

    #[tokio::test]
    async fn test_registration_finish_expired_rejected() -> Result<()> {
        let sql_pool = get_initialized_db().await;
        let handler = SqlBackendHandler::new(generate_random_private_key(), sql_pool);
        insert_user_no_password(&handler, "bob").await;

        let finish_request =
            start_registration_transaction(&handler, "bob", "bob00", &self_credentials("bob"))
                .await?;
        let secret_key = handler.get_orion_secret_key(ServerDataPurpose::Registration)?;
        let server_data = SealedServerData::Registration(registration::ServerData {
            username: UserId::new("bob"),
            initiator: UserId::new("bob"),
            initiator_is_password_reset: false,
            expires_at: chrono::Utc.timestamp_opt(0, 0).unwrap(),
            password_modified_at_snapshot: chrono::Utc.timestamp_opt(0, 0).unwrap(),
        });
        let encrypted_state = orion::aead::seal(&secret_key, &bincode::serialize(&server_data)?)?;
        let expired_request = registration::ClientRegistrationFinishRequest {
            server_data: base64::engine::general_purpose::STANDARD.encode(encrypted_state),
            registration_upload: finish_request.registration_upload,
        };
        let err = handler
            .registration_finish(expired_request, &self_credentials("bob"))
            .await
            .unwrap_err();
        assert!(matches!(err, DomainError::AuthenticationError(_)));
        attempt_login(&handler, "bob", "bob00").await.unwrap_err();
        Ok(())
    }

    #[tokio::test]
    async fn test_registration_start_requires_existing_user() -> Result<()> {
        let sql_pool = get_initialized_db().await;
        let handler = SqlBackendHandler::new(generate_random_private_key(), sql_pool);
        let mut rng = rand::rngs::OsRng;
        let registration_start =
            opaque::client::registration::start_registration("bob00".as_bytes(), &mut rng)?;
        let err = handler
            .registration_start(
                registration::ClientRegistrationStartRequest {
                    username: UserId::new("ghost"),
                    registration_start_request: registration_start.message,
                },
                &self_credentials("ghost"),
            )
            .await
            .err()
            .expect("registration should fail for a nonexistent user");
        assert!(matches!(err, DomainError::EntityNotFound(_)));
        Ok(())
    }

    #[tokio::test]
    async fn test_user_no_password() {
        let sql_pool = get_initialized_db().await;
        let handler = SqlBackendHandler::new(generate_random_private_key(), sql_pool.clone());
        insert_user_no_password(&handler, "bob").await;

        handler
            .bind(BindRequest {
                name: UserId::new("bob"),
                password: "bob00".to_string(),
            })
            .await
            .unwrap_err();
    }
}
