use crate::{
    tcp_backend_handler::*,
    tcp_server::{AppState, TcpError, TcpResult, error_to_http_response},
};
use actix_web::{
    FromRequest, HttpRequest, HttpResponse,
    cookie::{Cookie, SameSite},
    dev::{Service, ServiceRequest, ServiceResponse, Transform},
    error::{ErrorBadRequest, ErrorInternalServerError, ErrorUnauthorized},
    http::header::HeaderValue,
    web,
};
use actix_web_httpauth::extractors::bearer::BearerAuth;
use anyhow::Result;
use chrono::prelude::*;
use futures::future::{Ready, ok};
use futures_util::FutureExt;
use hmac::{Hmac, Mac};
use jwt::{SignWithKey, VerifyWithKey};
use lldap_access_control::{
    ReadonlyBackendHandler, UserReadableBackendHandler, can_change_password,
};
use lldap_auth::{
    JWTClaims,
    access_control::{CredentialScope, Permission, ValidationResults},
    login, password_reset, registration,
};
use lldap_domain::types::{GroupDetails, GroupName, UserId};
use lldap_domain_handlers::handler::{
    BackendHandler, BindRequest, LoginHandler, UserRequestFilter,
};
use lldap_domain_model::{error::DomainError, model::UserColumn};
use lldap_opaque_handler::OpaqueHandler;
use sha2::Sha512;
use std::{
    collections::HashSet,
    hash::Hash,
    net::IpAddr,
    pin::Pin,
    task::{Context, Poll},
};
use time::ext::NumericalDuration;
use tracing::{debug, info, instrument, warn};
use uuid::Uuid;

type Token<S> = jwt::Token<jwt::Header, JWTClaims, S>;
type SignedToken = Token<jwt::token::Signed>;
const PASSWORD_RESET_SESSION_DURATION: chrono::Duration = chrono::Duration::minutes(10);

fn auth_cookie_path(server_url: &url::Url) -> String {
    format!("{}/auth", server_url.path().trim_end_matches('/'))
}

fn expired_reset_cookie(server_url: &url::Url) -> Cookie<'static> {
    Cookie::build("token", "")
        .max_age(0.days())
        .path(auth_cookie_path(server_url))
        .http_only(true)
        .same_site(SameSite::Strict)
        .finish()
}

fn default_hash<T: Hash + ?Sized>(token: &T) -> u64 {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::Hasher;
    let mut s = DefaultHasher::new();
    token.hash(&mut s);
    s.finish()
}

async fn password_version<Handler: TcpBackendHandler>(
    handler: &Handler,
    key: &Hmac<Sha512>,
    user: &UserId,
) -> lldap_domain_model::error::Result<String> {
    let password_file = handler.get_password_file(user).await?;
    // Bind sessions to the password file without exposing the file in tokens.
    let mut mac = key.clone();
    mac.update(b"lldap-password-version\0");
    match password_file {
        Some(password_file) => {
            mac.update(&[1]);
            mac.update(&password_file);
        }
        None => mac.update(&[0]),
    }
    Ok(mac.finalize().into_bytes()[..32]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect())
}

async fn create_jwt<Handler: TcpBackendHandler>(
    handler: &Handler,
    key: &Hmac<Sha512>,
    user: &UserId,
    groups: HashSet<GroupDetails>,
    password_version: Option<String>,
    refresh_token_hash: Option<u64>,
    password_reset: bool,
) -> SignedToken {
    let now = Utc::now();
    let claims = JWTClaims {
        exp: now
            + if password_reset {
                PASSWORD_RESET_SESSION_DURATION
            } else {
                chrono::Duration::days(1)
            },
        iat: now,
        jti: Uuid::new_v4(),
        user: user.to_string(),
        groups: groups
            .into_iter()
            .map(|g| g.display_name.into_string())
            .collect(),
        password_version,
        refresh_token_hash,
        password_reset,
    };
    let expiry = claims.exp.naive_utc();
    let header = jwt::Header {
        algorithm: jwt::AlgorithmType::Hs512,
        ..Default::default()
    };
    let token = jwt::Token::new(header, claims).sign_with_key(key).unwrap();
    handler
        .register_jwt(user, default_hash(token.as_str()), expiry)
        .await
        .unwrap();
    token
}

fn parse_refresh_token(token: &str) -> TcpResult<(u64, UserId)> {
    match token.split_once('+') {
        None => Err(DomainError::AuthenticationError("Invalid refresh token".to_string()).into()),
        Some((token, u)) => Ok((default_hash(token), UserId::new(u))),
    }
}

fn get_refresh_token(request: HttpRequest) -> TcpResult<(u64, UserId)> {
    match (
        request.cookie("refresh_token"),
        request.headers().get("refresh-token"),
    ) {
        (Some(c), _) => parse_refresh_token(c.value()),
        (_, Some(t)) => parse_refresh_token(t.to_str().unwrap()),
        (None, None) => {
            Err(DomainError::AuthenticationError("Missing refresh token".to_string()).into())
        }
    }
}

#[instrument(skip_all, level = "debug")]
async fn get_refresh<Backend>(
    data: web::Data<AppState<Backend>>,
    request: HttpRequest,
) -> TcpResult<HttpResponse>
where
    Backend: TcpBackendHandler + BackendHandler + 'static,
{
    match get_trusted_header_value(&data, &request) {
        Ok(Some(header_value)) => {
            return get_trusted_header_refresh_response(&data, &request, header_value).await;
        }
        Ok(None) => {}
        Err(e) => return Err(e),
    }
    try_refresh_token(&data, &request).await
}

async fn try_refresh_token<Backend>(
    data: &web::Data<AppState<Backend>>,
    request: &HttpRequest,
) -> TcpResult<HttpResponse>
where
    Backend: TcpBackendHandler + BackendHandler + 'static,
{
    let jwt_key = &data.jwt_key;
    let (refresh_token_hash, user) = get_refresh_token(request.clone())?;
    let found = data
        .get_tcp_handler()
        .check_token(refresh_token_hash, &user)
        .await?;
    if !found {
        return Err(TcpError::DomainError(DomainError::AuthenticationError(
            "Invalid refresh token".to_string(),
        )));
    }
    let mut path = data.server_url.path().to_string();
    if !path.ends_with('/') {
        path.push('/');
    };
    let groups = data.get_readonly_handler().get_user_groups(&user).await?;
    let token = create_jwt(
        data.get_tcp_handler(),
        jwt_key,
        &user,
        groups,
        None,
        Some(refresh_token_hash),
        false,
    )
    .await;
    Ok(HttpResponse::Ok()
        .cookie(
            Cookie::build("token", token.as_str())
                .max_age(1.days())
                .path(&path)
                .http_only(true)
                .same_site(SameSite::Strict)
                .finish(),
        )
        .json(login::ServerAuthResponse::Token(
            login::ServerLoginResponse {
                token: token.as_str().to_owned(),
                refresh_token: None,
            },
        )))
}

async fn validate_trusted_header<Backend>(
    data: &web::Data<AppState<Backend>>,
    request: &HttpRequest,
    header_value: &HeaderValue,
) -> TcpResult<(UserId, HashSet<GroupDetails>)>
where
    Backend: BackendHandler,
{
    // Validate client IP is in trusted CIDRs
    let client_ip = request
        .peer_addr()
        .map(|peer_addr| peer_addr.ip())
        .ok_or_else(|| TcpError::UnauthorizedError("Could not determine client IP".to_string()))?;

    validate_trusted_proxy(client_ip, &data.trusted_header_options.trusted_proxies)?;

    // Get the username from the trusted header value selected by the caller.
    let header_name = &data.trusted_header_options.header_name;
    let username = header_value.to_str().map_err(|_| {
        TcpError::UnauthorizedError(format!(
            "Trusted header `{}` is not valid UTF-8",
            header_name
        ))
    })?;

    // Validate the username is not empty
    if username.trim().is_empty() {
        return Err(TcpError::UnauthorizedError(
            "Empty username in trusted header".to_string(),
        ));
    }

    let user_id = UserId::new(username);
    let groups = match data.get_readonly_handler().get_user_groups(&user_id).await {
        Ok(groups) => groups,
        // Do not reveal through the status code whether an asserted identity
        // exists in the directory.
        Err(DomainError::EntityNotFound(_)) => {
            return Err(TcpError::UnauthorizedError(
                "Unknown user in trusted header".to_string(),
            ));
        }
        Err(e) => return Err(e.into()),
    };

    Ok((user_id, groups))
}

/// Returns the trusted-header value for this request, if trusted header
/// authentication is enabled and the header is present.
///
/// Rejects requests that carry more than one header value. Proxies must send
/// exactly one, otherwise a client-supplied value could shadow the value set by
/// the proxy depending on header ordering.
fn get_trusted_header_value<'a, Backend>(
    data: &web::Data<AppState<Backend>>,
    request: &'a HttpRequest,
) -> Result<Option<&'a HeaderValue>, TcpError> {
    if !data.trusted_header_options.enabled {
        return Ok(None);
    }
    let header_name = &data.trusted_header_options.header_name;
    let mut values = request.headers().get_all(header_name);
    let first = values.next();
    if values.next().is_some() {
        return Err(TcpError::UnauthorizedError(format!(
            "Multiple `{header_name}` headers received; the trusted proxy must send exactly one"
        )));
    }
    Ok(first)
}

fn validate_trusted_proxy(client_ip: IpAddr, trusted_proxies: &[ipnet::IpNet]) -> TcpResult<()> {
    if trusted_proxies.iter().any(|cidr| cidr.contains(&client_ip)) {
        return Ok(());
    }

    Err(TcpError::UnauthorizedError(format!(
        "Request arrived from untrusted client IP {client_ip}. When trusted header authentication is enabled, LLDAP must only be reachable through a trusted proxy. Configure the proxy's address or network in `trusted_proxies` and prevent direct client access to LLDAP"
    )))
}

async fn get_trusted_header_refresh_response<Backend>(
    data: &web::Data<AppState<Backend>>,
    request: &HttpRequest,
    header_value: &HeaderValue,
) -> TcpResult<HttpResponse>
where
    Backend: BackendHandler,
{
    let (user_id, groups) = validate_trusted_header(data, request, header_value).await?;
    let is_admin = groups
        .iter()
        .any(|g| g.display_name == "lldap_admin".into());

    Ok(gen_clear_session_cookies_response(&data.server_url).json(
        login::ServerAuthResponse::TrustedHeader(login::ServerTrustedHeaderResponse {
            user_id: user_id.to_string(),
            is_admin,
            logout_url: data.trusted_header_options.logout_url.clone(),
        }),
    ))
}

async fn get_refresh_handler<Backend>(
    data: web::Data<AppState<Backend>>,
    request: HttpRequest,
) -> HttpResponse
where
    Backend: TcpBackendHandler + BackendHandler + 'static,
{
    get_refresh(data, request)
        .await
        .unwrap_or_else(error_to_http_response)
}

#[instrument(skip_all, level = "debug")]
async fn get_password_reset_step1<Backend>(
    data: web::Data<AppState<Backend>>,
    request: HttpRequest,
) -> TcpResult<()>
where
    Backend: TcpBackendHandler + BackendHandler + 'static,
{
    let user_string = request
        .match_info()
        .get("user_id")
        .ok_or_else(|| TcpError::BadRequest("Missing user ID".to_string()))?;
    let user_results = data
        .get_readonly_handler()
        .list_users(
            Some(UserRequestFilter::Or(vec![
                UserRequestFilter::UserId(UserId::new(user_string)),
                UserRequestFilter::Equality(UserColumn::Email, user_string.to_owned()),
            ])),
            false,
        )
        .await?;
    if user_results.is_empty() {
        return Ok(());
    } else if user_results.len() > 1 {
        return Err(TcpError::InternalServerError(
            "Ambiguous user id or email".to_owned(),
        ));
    }
    let user = &user_results[0].user;
    let token = match data
        .get_tcp_handler()
        .start_password_reset(&user.user_id)
        .await?
    {
        None => return Ok(()),
        Some(token) => token,
    };
    if let Err(e) = super::mail::send_password_reset_email(
        user.display_name
            .as_deref()
            .unwrap_or_else(|| user.user_id.as_str()),
        user.user_id.as_str(),
        user.email.as_str(),
        &token,
        &data.server_url,
        &data.mail_options,
    )
    .await
    {
        warn!("Error sending email: {:#?}", e);
        info!("Reset token: {}", token);
        return Err(TcpError::InternalServerError(format!(
            "Could not send email: {e}"
        )));
    }
    Ok(())
}

async fn get_password_reset_step1_handler<Backend>(
    data: web::Data<AppState<Backend>>,
    request: HttpRequest,
) -> HttpResponse
where
    Backend: TcpBackendHandler + BackendHandler + 'static,
{
    get_password_reset_step1(data, request)
        .await
        .map(|()| HttpResponse::Ok().finish())
        .unwrap_or_else(error_to_http_response)
}

#[instrument(skip_all, level = "debug")]
async fn get_password_reset_step2<Backend>(
    data: web::Data<AppState<Backend>>,
    request: HttpRequest,
) -> TcpResult<HttpResponse>
where
    Backend: TcpBackendHandler + BackendHandler + 'static,
{
    let reset_token = request
        .match_info()
        .get("token")
        .ok_or_else(|| TcpError::BadRequest("Missing reset token".to_owned()))?;
    let user_id = data
        .get_tcp_handler()
        .get_user_id_for_password_reset_token(reset_token)
        .await
        .map_err(|e| {
            debug!("Reset token error: {e:#}");
            TcpError::NotFoundError("Wrong or expired reset token".to_owned())
        })?;
    let groups = HashSet::new();
    let version = password_version(data.get_tcp_handler(), &data.jwt_key, &user_id).await?;
    let token = create_jwt(
        data.get_tcp_handler(),
        &data.jwt_key,
        &user_id,
        groups,
        Some(version),
        None,
        true,
    )
    .await;
    data.get_tcp_handler()
        .delete_password_reset_token(reset_token)
        .await?;
    Ok(HttpResponse::Ok()
        .cookie(
            Cookie::build("token", token.as_str())
                .max_age(time::Duration::minutes(
                    PASSWORD_RESET_SESSION_DURATION.num_minutes(),
                ))
                // Cookie is only valid to reset the password.
                .path(auth_cookie_path(&data.server_url))
                .http_only(true)
                .same_site(SameSite::Strict)
                .finish(),
        )
        .json(&password_reset::ServerPasswordResetResponse {
            user_id: user_id.to_string(),
            token: token.as_str().to_owned(),
        }))
}

async fn get_password_reset_step2_handler<Backend>(
    data: web::Data<AppState<Backend>>,
    request: HttpRequest,
) -> HttpResponse
where
    Backend: TcpBackendHandler + BackendHandler + 'static,
{
    get_password_reset_step2(data, request)
        .await
        .unwrap_or_else(error_to_http_response)
}

#[instrument(skip_all, level = "debug")]
async fn get_logout<Backend>(
    data: web::Data<AppState<Backend>>,
    request: HttpRequest,
) -> TcpResult<HttpResponse>
where
    Backend: TcpBackendHandler + BackendHandler + 'static,
{
    let (refresh_token_hash, user) = get_refresh_token(request)?;
    data.get_tcp_handler()
        .delete_refresh_token(refresh_token_hash)
        .await?;
    let new_blacklisted_jwt_hashes = data.get_tcp_handler().blacklist_jwts(&user).await?;
    let mut jwt_blacklist = data.jwt_blacklist.write().unwrap();
    for jwt_hash in new_blacklisted_jwt_hashes {
        jwt_blacklist.insert(jwt_hash);
    }
    Ok(gen_clear_session_cookies_response(&data.server_url).finish())
}

async fn get_logout_handler<Backend>(
    data: web::Data<AppState<Backend>>,
    request: HttpRequest,
) -> HttpResponse
where
    Backend: TcpBackendHandler + BackendHandler + 'static,
{
    get_logout(data, request)
        .await
        .unwrap_or_else(error_to_http_response)
}

pub(crate) fn error_to_api_response<T, E: Into<TcpError>>(error: E) -> ApiResult<T> {
    ApiResult::Right(error_to_http_response(error.into()))
}

pub type ApiResult<M> = actix_web::Either<web::Json<M>, HttpResponse>;

#[instrument(skip_all, level = "debug")]
async fn opaque_login_start<Backend>(
    data: web::Data<AppState<Backend>>,
    request: web::Json<login::ClientLoginStartRequest>,
) -> ApiResult<login::ServerLoginStartResponse>
where
    Backend: OpaqueHandler + 'static,
{
    data.get_opaque_handler()
        .login_start(request.into_inner())
        .await
        .map(|res| ApiResult::Left(web::Json(res)))
        .unwrap_or_else(error_to_api_response)
}

#[instrument(skip_all, level = "debug")]
async fn get_login_successful_response<Backend>(
    data: &web::Data<AppState<Backend>>,
    name: &UserId,
) -> TcpResult<HttpResponse>
where
    Backend: TcpBackendHandler + BackendHandler,
{
    // The authentication was successful, we need to fetch the groups to create the JWT
    // token.
    let groups = data.get_readonly_handler().get_user_groups(name).await?;
    let (refresh_token, max_age) = data.get_tcp_handler().create_refresh_token(name).await?;
    let token = create_jwt(
        data.get_tcp_handler(),
        &data.jwt_key,
        name,
        groups,
        None,
        Some(default_hash(&refresh_token)),
        false,
    )
    .await;
    let refresh_token_plus_name = refresh_token + "+" + name.as_str();
    let mut path = data.server_url.path().to_string();
    if !path.ends_with('/') {
        path.push('/');
    };
    Ok(HttpResponse::Ok()
        .cookie(
            Cookie::build("token", token.as_str())
                .max_age(1.days())
                .path(&path)
                .http_only(true)
                .same_site(SameSite::Strict)
                .finish(),
        )
        .cookie(expired_reset_cookie(&data.server_url))
        .cookie(
            Cookie::build("refresh_token", refresh_token_plus_name.clone())
                .max_age(max_age.num_days().days())
                .path(format!("{path}auth"))
                .http_only(true)
                .same_site(SameSite::Strict)
                .finish(),
        )
        .json(&login::ServerLoginResponse {
            token: token.as_str().to_owned(),
            refresh_token: Some(refresh_token_plus_name),
        }))
}

#[instrument(skip_all, level = "debug")]
async fn opaque_login_finish<Backend>(
    data: web::Data<AppState<Backend>>,
    request: web::Json<login::ClientLoginFinishRequest>,
) -> TcpResult<HttpResponse>
where
    Backend: TcpBackendHandler + BackendHandler + OpaqueHandler + 'static,
{
    let request = request.into_inner();
    match data.get_opaque_handler().login_finish(request).await {
        Ok(name) => get_login_successful_response(&data, &name).await,
        Err(e) => Err(e.into()),
    }
}

async fn opaque_login_finish_handler<Backend>(
    data: web::Data<AppState<Backend>>,
    request: web::Json<login::ClientLoginFinishRequest>,
) -> HttpResponse
where
    Backend: TcpBackendHandler + BackendHandler + OpaqueHandler + 'static,
{
    opaque_login_finish(data, request)
        .await
        .unwrap_or_else(error_to_http_response)
}

#[instrument(skip_all, level = "debug")]
async fn simple_login<Backend>(
    data: web::Data<AppState<Backend>>,
    request: web::Json<login::ClientSimpleLoginRequest>,
) -> TcpResult<HttpResponse>
where
    Backend: TcpBackendHandler + BackendHandler + OpaqueHandler + LoginHandler + 'static,
{
    let login::ClientSimpleLoginRequest { username, password } = request.into_inner();
    let bind_request = BindRequest {
        name: username.clone(),
        password,
    };
    data.get_login_handler().bind(bind_request).await?;
    get_login_successful_response(&data, &username).await
}

async fn simple_login_handler<Backend>(
    data: web::Data<AppState<Backend>>,
    request: web::Json<login::ClientSimpleLoginRequest>,
) -> HttpResponse
where
    Backend: TcpBackendHandler + BackendHandler + OpaqueHandler + LoginHandler + 'static,
{
    simple_login(data, request)
        .await
        .unwrap_or_else(error_to_http_response)
}

#[instrument(skip_all, level = "debug")]
async fn opaque_register_start<Backend>(
    request: actix_web::HttpRequest,
    payload: actix_web::web::Payload,
    data: web::Data<AppState<Backend>>,
) -> TcpResult<registration::ServerRegistrationStartResponse>
where
    Backend: TcpBackendHandler + BackendHandler + OpaqueHandler + 'static,
{
    use actix_web::FromRequest;
    let inner_payload = &mut payload.into_inner();
    let validation_result = get_validation_results(&data, &request, inner_payload)
        .await
        .map_err(|_| {
            TcpError::UnauthorizedError("Not authorized to change the user's password".to_string())
        })?;
    let registration_start_request =
        web::Json::<registration::ClientRegistrationStartRequest>::from_request(
            &request,
            inner_payload,
        )
        .await
        .map_err(|e| TcpError::BadRequest(format!("{e:#?}")))?
        .into_inner();
    let user_id = &registration_start_request.username;
    if !can_change_password(data.get_readonly_handler(), &validation_result, user_id).await? {
        return Err(TcpError::UnauthorizedError(
            "Not authorized to change the user's password".to_string(),
        ));
    }
    Ok(data
        .get_opaque_handler()
        .registration_start(registration_start_request, &validation_result)
        .await?)
}

async fn opaque_register_start_handler<Backend>(
    request: actix_web::HttpRequest,
    payload: actix_web::web::Payload,
    data: web::Data<AppState<Backend>>,
) -> ApiResult<registration::ServerRegistrationStartResponse>
where
    Backend: TcpBackendHandler + BackendHandler + OpaqueHandler + 'static,
{
    opaque_register_start(request, payload, data)
        .await
        .map(|res| ApiResult::Left(web::Json(res)))
        .unwrap_or_else(error_to_api_response)
}

#[instrument(skip_all, level = "debug")]
async fn opaque_register_finish<Backend>(
    request: actix_web::HttpRequest,
    payload: actix_web::web::Payload,
    data: web::Data<AppState<Backend>>,
) -> TcpResult<HttpResponse>
where
    Backend: TcpBackendHandler + BackendHandler + OpaqueHandler + 'static,
{
    use actix_web::FromRequest;
    let inner_payload = &mut payload.into_inner();
    let bearer = BearerAuth::from_request(&request, inner_payload)
        .await
        .map_err(|_| {
            TcpError::UnauthorizedError("Not authorized to change the user's password".to_string())
        })?;
    let validation_result = check_if_token_is_valid(&data, bearer.token())
        .await
        .map_err(|_| {
            TcpError::UnauthorizedError("Not authorized to change the user's password".to_string())
        })?;
    let finish_request = web::Json::<registration::ClientRegistrationFinishRequest>::from_request(
        &request,
        inner_payload,
    )
    .await
    .map_err(|e| TcpError::BadRequest(format!("{e:#?}")))?
    .into_inner();
    data.get_opaque_handler()
        .registration_finish(finish_request, &validation_result)
        .await?;
    let mut response = HttpResponse::Ok();
    if validation_result.scope == CredentialScope::PasswordReset {
        response.cookie(expired_reset_cookie(&data.server_url));
    }
    Ok(response.finish())
}

async fn opaque_register_finish_handler<Backend>(
    request: actix_web::HttpRequest,
    payload: actix_web::web::Payload,
    data: web::Data<AppState<Backend>>,
) -> HttpResponse
where
    Backend: TcpBackendHandler + BackendHandler + OpaqueHandler + 'static,
{
    opaque_register_finish(request, payload, data)
        .await
        .unwrap_or_else(error_to_http_response)
}

pub struct CookieToHeaderTranslatorFactory;

impl<S> Transform<S, ServiceRequest> for CookieToHeaderTranslatorFactory
where
    S: Service<ServiceRequest, Response = ServiceResponse, Error = actix_web::Error>,
    S::Future: 'static,
{
    type Response = ServiceResponse;
    type Error = actix_web::Error;
    type InitError = ();
    type Transform = CookieToHeaderTranslator<S>;
    type Future = Ready<Result<Self::Transform, Self::InitError>>;

    fn new_transform(&self, service: S) -> Self::Future {
        ok(CookieToHeaderTranslator { service })
    }
}

pub struct CookieToHeaderTranslator<S> {
    service: S,
}

impl<S> Service<ServiceRequest> for CookieToHeaderTranslator<S>
where
    S: Service<ServiceRequest, Response = ServiceResponse, Error = actix_web::Error>,
    S::Future: 'static,
{
    type Response = ServiceResponse;
    type Error = actix_web::Error;
    #[allow(clippy::type_complexity)]
    type Future = Pin<Box<dyn core::future::Future<Output = Result<Self::Response, Self::Error>>>>;

    fn poll_ready(&self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.service.poll_ready(cx)
    }

    fn call(&self, mut req: ServiceRequest) -> Self::Future {
        if let Some(token_cookie) = req.cookie("token") {
            if let Ok(header_value) = actix_http::header::HeaderValue::from_str(&format!(
                "Bearer {}",
                token_cookie.value()
            )) {
                req.headers_mut()
                    .insert(actix_http::header::AUTHORIZATION, header_value);
            } else {
                return async move {
                    Ok(req.error_response(ErrorBadRequest("Invalid token cookie")))
                }
                .boxed_local();
            }
        };

        Box::pin(self.service.call(req))
    }
}

#[instrument(skip_all, level = "debug", err, ret)]
pub(crate) async fn get_validation_results<Backend: TcpBackendHandler + BackendHandler>(
    data: &web::Data<AppState<Backend>>,
    request: &HttpRequest,
    payload: &mut actix_http::Payload,
) -> Result<ValidationResults, actix_web::Error> {
    match get_trusted_header_value(data, request) {
        Ok(Some(header_value)) => {
            return check_if_trusted_header_is_valid(data, request, header_value).await;
        }
        Ok(None) => {}
        Err(e) => return Err(ErrorUnauthorized(e.to_string())),
    }
    let bearer = BearerAuth::from_request(request, payload).await?;
    check_if_token_is_valid(data.get_ref(), bearer.token()).await
}

#[instrument(skip_all, level = "debug", err, ret)]
pub(crate) async fn check_if_token_is_valid<Backend: TcpBackendHandler + BackendHandler>(
    state: &AppState<Backend>,
    token_str: &str,
) -> Result<ValidationResults, actix_web::Error> {
    let token: Token<_> = VerifyWithKey::verify_with_key(token_str, &state.jwt_key)
        .map_err(|_| ErrorUnauthorized("Invalid JWT"))?;
    let is_password_reset = token.claims().password_reset;
    if token.claims().exp.lt(&Utc::now()) {
        return Err(ErrorUnauthorized("Expired JWT"));
    }
    if is_password_reset && token.claims().iat + PASSWORD_RESET_SESSION_DURATION < Utc::now() {
        return Err(ErrorUnauthorized("Expired password reset token"));
    }
    if token.header().algorithm != jwt::AlgorithmType::Hs512 {
        return Err(ErrorUnauthorized(format!(
            "Unsupported JWT algorithm: '{:?}'. Supported ones are: ['HS512']",
            token.header().algorithm
        )));
    }
    let jwt_hash = default_hash(token_str);
    if state.jwt_blacklist.read().unwrap().contains(&jwt_hash) {
        return Err(ErrorUnauthorized("JWT was logged out"));
    }
    let user = UserId::new(&token.claims().user);
    if !state
        .get_tcp_handler()
        .check_jwt(jwt_hash, &user)
        .await
        .map_err(ErrorInternalServerError)?
    {
        return Err(ErrorUnauthorized("JWT was logged out"));
    }
    if let Some(refresh_token_hash) = token.claims().refresh_token_hash
        && !state
            .get_tcp_handler()
            .check_token(refresh_token_hash, &user)
            .await
            .map_err(ErrorInternalServerError)?
    {
        return Err(ErrorUnauthorized("JWT was logged out"));
    }
    if is_password_reset {
        if let Some(version) = &token.claims().password_version
            && password_version(state.get_tcp_handler(), &state.jwt_key, &user)
                .await
                .map_err(ErrorInternalServerError)?
                != *version
        {
            return Err(ErrorUnauthorized("JWT was invalidated by a password reset"));
        }
        return Ok(ValidationResults {
            user,
            permission: Permission::Regular,
            scope: CredentialScope::PasswordReset,
        });
    }
    let current_groups = state
        .get_readonly_handler()
        .get_user_groups(&user)
        .await
        .map_err(ErrorInternalServerError)?;
    Ok(state.backend_handler.get_permissions_from_groups(
        user,
        current_groups
            .iter()
            .filter(|group| token.claims().groups.contains(group.display_name.as_str()))
            .map(|group| &group.display_name),
    ))
}

#[instrument(skip_all, level = "debug", err, ret)]
pub(crate) async fn check_if_trusted_header_is_valid<Backend: BackendHandler>(
    data: &web::Data<AppState<Backend>>,
    request: &HttpRequest,
    header_value: &HeaderValue,
) -> Result<ValidationResults, actix_web::Error> {
    let (user_id, groups) = validate_trusted_header(data, request, header_value)
        .await
        .map_err(actix_web::Error::from)?;

    Ok(data.backend_handler.get_permissions_from_groups(
        user_id,
        groups
            .iter()
            .map(|g| GroupName::from(g.display_name.as_str())),
    ))
}

fn gen_clear_session_cookies_response(server_url: &url::Url) -> actix_web::HttpResponseBuilder {
    let mut path = server_url.path().to_string();
    if !path.ends_with('/') {
        path.push('/');
    };
    let mut builder = HttpResponse::Ok();
    builder
        .cookie(
            Cookie::build("token", "")
                .max_age(0.days())
                .path(&path)
                .http_only(true)
                .same_site(SameSite::Strict)
                .finish(),
        )
        .cookie(
            Cookie::build("refresh_token", "")
                .max_age(0.days())
                .path(format!("{path}auth"))
                .http_only(true)
                .same_site(SameSite::Strict)
                .finish(),
        );
    builder
}

pub fn configure_server<Backend>(cfg: &mut web::ServiceConfig, enable_password_reset: bool)
where
    Backend: TcpBackendHandler + LoginHandler + OpaqueHandler + BackendHandler + 'static,
{
    cfg.service(
        web::resource("/opaque/login/start").route(web::post().to(opaque_login_start::<Backend>)),
    )
    .service(
        web::resource("/opaque/login/finish")
            .route(web::post().to(opaque_login_finish_handler::<Backend>)),
    )
    .service(web::resource("/simple/login").route(web::post().to(simple_login_handler::<Backend>)))
    .service(web::resource("/refresh").route(web::get().to(get_refresh_handler::<Backend>)))
    .service(web::resource("/logout").route(web::get().to(get_logout_handler::<Backend>)))
    .service(
        web::scope("/opaque/register")
            .wrap(CookieToHeaderTranslatorFactory)
            .service(
                web::resource("/start")
                    .route(web::post().to(opaque_register_start_handler::<Backend>)),
            )
            .service(
                web::resource("/finish")
                    .route(web::post().to(opaque_register_finish_handler::<Backend>)),
            ),
    );
    if enable_password_reset {
        cfg.service(
            web::resource("/reset/step1/{user_id}")
                .route(web::post().to(get_password_reset_step1_handler::<Backend>)),
        )
        .service(
            web::resource("/reset/step2/{token}")
                .route(web::get().to(get_password_reset_step2_handler::<Backend>)),
        );
    } else {
        cfg.service(
            web::resource("/reset/step1/{user_id}").route(web::post().to(HttpResponse::NotFound)),
        );
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use actix_web::{App, http::StatusCode, test as actix_test, web};
    use hmac::Mac;
    use lldap_access_control::AccessControlledBackendHandler;
    use lldap_domain::requests::{CreateGroupRequest, CreateUserRequest};
    use lldap_domain_handlers::handler::{GroupBackendHandler, UserBackendHandler};
    use lldap_opaque_handler::OpaqueHandler;
    use lldap_sql_backend_handler::{SqlBackendHandler, test_utils::get_initialized_db};
    use std::path::PathBuf;
    use std::sync::{Arc, RwLock};

    async fn setup_backend() -> (
        SqlBackendHandler,
        Hmac<Sha512>,
        web::Data<AppState<SqlBackendHandler>>,
    ) {
        setup_backend_with_url("http://localhost/").await
    }

    async fn setup_backend_with_url(
        server_url: &str,
    ) -> (
        SqlBackendHandler,
        Hmac<Sha512>,
        web::Data<AppState<SqlBackendHandler>>,
    ) {
        let sql_pool = get_initialized_db().await;
        crate::jwt_sql_tables::init_table(&sql_pool).await.unwrap();
        let handler = SqlBackendHandler::new(
            lldap_auth::opaque::server::generate_random_private_key(),
            sql_pool,
        );
        let jwt_key: Hmac<Sha512> = Hmac::new_from_slice(b"test_jwt_secret_key").unwrap();
        let state = web::Data::new(AppState::<SqlBackendHandler> {
            backend_handler: AccessControlledBackendHandler::new(handler.clone()),
            jwt_key: jwt_key.clone(),
            jwt_blacklist: Arc::new(RwLock::new(HashSet::new())),
            server_url: url::Url::parse(server_url).unwrap(),
            assets_path: PathBuf::from("."),
            mail_options: crate::configuration::MailOptions::default(),
            trusted_header_options: crate::configuration::TrustedHeaderOptions::default(),
        });
        (handler, jwt_key, state)
    }

    async fn insert_user(handler: &SqlBackendHandler, name: &str) {
        handler
            .create_user(CreateUserRequest {
                user_id: UserId::new(name),
                email: format!("{name}@lldap.dev").into(),
                display_name: Some(name.to_string()),
                ..Default::default()
            })
            .await
            .unwrap();
    }

    async fn mint_jwt(
        handler: &SqlBackendHandler,
        jwt_key: &Hmac<Sha512>,
        username: &str,
    ) -> String {
        let user = UserId::new(username);
        create_jwt(handler, jwt_key, &user, HashSet::new(), None, None, false)
            .await
            .as_str()
            .to_owned()
    }

    #[actix_web::test]
    async fn test_password_reset_session_lasts_ten_minutes() {
        let (handler, jwt_key, state) = setup_backend().await;
        insert_user(&handler, "bob").await;
        let user = UserId::new("bob");
        let reset = handler.start_password_reset(&user).await.unwrap().unwrap();
        let app = actix_test::init_service(App::new().app_data(state.clone()).service(
            web::scope("auth").configure(|cfg| configure_server::<SqlBackendHandler>(cfg, true)),
        ))
        .await;
        let response = actix_test::TestRequest::get()
            .uri(&format!("/auth/reset/step2/{reset}"))
            .send_request(&app)
            .await;
        assert_eq!(response.status(), StatusCode::OK);
        let cookie = response
            .response()
            .cookies()
            .find(|cookie| cookie.name() == "token")
            .unwrap();
        assert_eq!(cookie.max_age().unwrap().whole_seconds(), 600);
        assert_eq!(cookie.path(), Some("/auth"));
        let session: password_reset::ServerPasswordResetResponse =
            actix_test::read_body_json(response).await;
        let token: Token<_> =
            VerifyWithKey::verify_with_key(session.token.as_str(), &jwt_key).unwrap();
        assert_eq!((token.claims().exp - token.claims().iat).num_seconds(), 600);

        for (minutes, valid) in [(6, true), (11, false)] {
            let mut claims = token.claims().clone();
            claims.iat = Utc::now() - chrono::Duration::minutes(minutes);
            claims.exp = Utc::now() + chrono::Duration::minutes(10);
            let token = jwt::Token::new(
                jwt::Header {
                    algorithm: jwt::AlgorithmType::Hs512,
                    ..Default::default()
                },
                claims,
            )
            .sign_with_key(&jwt_key)
            .unwrap();
            handler
                .register_jwt(
                    &user,
                    default_hash(token.as_str()),
                    token.claims().exp.naive_utc(),
                )
                .await
                .unwrap();
            assert_eq!(
                check_if_token_is_valid(&state, token.as_str())
                    .await
                    .is_ok(),
                valid
            );
        }
    }

    async fn stage_password_change(
        handler: &SqlBackendHandler,
        username: &str,
        password: &str,
    ) -> registration::ClientRegistrationFinishRequest {
        stage_password_change_with_permission(handler, username, password, Permission::Regular)
            .await
    }

    async fn stage_password_change_with_permission(
        handler: &SqlBackendHandler,
        username: &str,
        password: &str,
        permission: Permission,
    ) -> registration::ClientRegistrationFinishRequest {
        let mut rng = rand::rngs::OsRng;
        let client_start = lldap_auth::opaque::client::registration::start_registration(
            password.as_bytes(),
            &mut rng,
        )
        .unwrap();
        let response = handler
            .registration_start(
                registration::ClientRegistrationStartRequest {
                    username: username.into(),
                    registration_start_request: client_start.message,
                },
                &ValidationResults {
                    user: username.into(),
                    permission,
                    scope: CredentialScope::Full,
                },
            )
            .await
            .unwrap();
        let client_finish = lldap_auth::opaque::client::registration::finish_registration(
            client_start.state,
            response.registration_response,
            &mut rng,
        )
        .unwrap();
        registration::ClientRegistrationFinishRequest {
            server_data: response.server_data,
            registration_upload: client_finish.message,
        }
    }

    fn post_finish(
        finish_request: &registration::ClientRegistrationFinishRequest,
        jwt: Option<String>,
    ) -> actix_test::TestRequest {
        let request = actix_test::TestRequest::post().uri("/auth/opaque/register/finish");
        match jwt {
            Some(jwt) => request
                .insert_header(("Authorization", format!("Bearer {jwt}")))
                .set_json(finish_request),
            None => request.set_json(finish_request),
        }
    }

    #[actix_web::test]
    async fn test_token_permissions_follow_current_groups_without_granting_new_privileges() {
        let (handler, jwt_key, state) = setup_backend().await;
        insert_user(&handler, "bob").await;
        let user = UserId::new("bob");
        let group = handler
            .create_group(CreateGroupRequest {
                display_name: "lldap_admin".into(),
                attributes: vec![],
            })
            .await
            .unwrap();
        let restricted_token = mint_jwt(&handler, &jwt_key, "bob").await;
        handler.add_user_to_group(&user, group).await.unwrap();
        assert!(
            !check_if_token_is_valid(&state, &restricted_token)
                .await
                .unwrap()
                .is_admin()
        );
        let groups = UserBackendHandler::get_user_groups(&handler, &user)
            .await
            .unwrap();
        let admin_token = create_jwt(&handler, &jwt_key, &user, groups, None, None, false).await;
        assert!(
            check_if_token_is_valid(&state, admin_token.as_str())
                .await
                .unwrap()
                .is_admin()
        );
        handler.remove_user_from_group(&user, group).await.unwrap();
        assert!(
            !check_if_token_is_valid(&state, admin_token.as_str())
                .await
                .unwrap()
                .is_admin()
        );
    }

    #[actix_web::test]
    async fn test_register_finish_requires_authorization() {
        let (handler, jwt_key, state) = setup_backend().await;
        insert_user(&handler, "bob").await;
        insert_user(&handler, "john").await;
        let finish_request = stage_password_change(&handler, "bob", "bob00").await;

        let app = actix_test::init_service(App::new().app_data(state.clone()).service(
            web::scope("auth").configure(|cfg| configure_server::<SqlBackendHandler>(cfg, true)),
        ))
        .await;

        let response = post_finish(&finish_request, None).send_request(&app).await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        let john_jwt = mint_jwt(&handler, &jwt_key, "john").await;
        let response = post_finish(&finish_request, Some(john_jwt))
            .send_request(&app)
            .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        let bob_jwt = mint_jwt(&handler, &jwt_key, "bob").await;
        let response = post_finish(&finish_request, Some(bob_jwt))
            .send_request(&app)
            .await;
        assert_eq!(response.status(), StatusCode::OK);
        handler
            .bind(BindRequest {
                name: UserId::new("bob"),
                password: "bob00".to_string(),
            })
            .await
            .unwrap();
    }

    #[actix_web::test]
    async fn test_password_change_revokes_target_users_sessions() {
        let (handler, jwt_key, state) = setup_backend().await;
        insert_user(&handler, "bob").await;
        insert_user(&handler, "john").await;
        let bob = UserId::new("bob");
        let bob_jwt = mint_jwt(&handler, &jwt_key, "bob").await;
        let other_jwt = mint_jwt(&handler, &jwt_key, "bob").await;
        let john_jwt = mint_jwt(&handler, &jwt_key, "john").await;
        let (refresh, _) = handler.create_refresh_token(&bob).await.unwrap();
        let reset = handler.start_password_reset(&bob).await.unwrap().unwrap();
        let finish_request = stage_password_change(&handler, "bob", "new_password").await;
        let app = actix_test::init_service(App::new().app_data(state.clone()).service(
            web::scope("auth").configure(|cfg| configure_server::<SqlBackendHandler>(cfg, true)),
        ))
        .await;

        let response = post_finish(&finish_request, Some(bob_jwt.clone()))
            .send_request(&app)
            .await;
        assert_eq!(response.status(), StatusCode::OK);
        assert!(response.response().cookies().all(|c| c.name() != "token"));
        assert!(check_if_token_is_valid(&state, &bob_jwt).await.is_err());
        assert!(check_if_token_is_valid(&state, &other_jwt).await.is_err());
        assert!(check_if_token_is_valid(&state, &john_jwt).await.is_ok());
        let response = actix_test::TestRequest::get()
            .uri("/auth/refresh")
            .insert_header(("refresh-token", format!("{refresh}+bob")))
            .send_request(&app)
            .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert!(
            handler
                .get_user_id_for_password_reset_token(&reset)
                .await
                .is_err()
        );
        let new_bob_jwt = mint_jwt(&handler, &jwt_key, "bob").await;
        lldap_sql_backend_handler::register_password(
            &handler,
            &ValidationResults {
                user: UserId::new("admin"),
                permission: Permission::Admin,
                scope: CredentialScope::Full,
            },
            bob,
            &secstr::SecUtf8::from("admin_changed_password"),
        )
        .await
        .unwrap();
        assert!(check_if_token_is_valid(&state, &new_bob_jwt).await.is_err());
        assert!(check_if_token_is_valid(&state, &john_jwt).await.is_ok());
    }

    #[actix_web::test]
    async fn test_password_reset_revokes_only_target_users_tokens() {
        let (handler, jwt_key, state) = setup_backend_with_url("http://localhost/lldap/").await;
        insert_user(&handler, "bob").await;
        insert_user(&handler, "john").await;
        let bob = UserId::new("bob");
        let john = UserId::new("john");
        let bob_jwt = mint_jwt(&handler, &jwt_key, "bob").await;
        let other_bob_jwt = mint_jwt(&handler, &jwt_key, "bob").await;
        let john_jwt = mint_jwt(&handler, &jwt_key, "john").await;
        let (bob_refresh, _) = handler.create_refresh_token(&bob).await.unwrap();
        let (john_refresh, _) = handler.create_refresh_token(&john).await.unwrap();
        let bob_reset = handler.start_password_reset(&bob).await.unwrap().unwrap();
        let john_reset = handler.start_password_reset(&john).await.unwrap().unwrap();
        let app = actix_test::init_service(
            App::new()
                .app_data(state.clone())
                .service(
                    web::scope("auth")
                        .configure(|cfg| configure_server::<SqlBackendHandler>(cfg, true)),
                )
                .service(
                    web::scope("api")
                        .configure(crate::graphql_server::configure_endpoint::<SqlBackendHandler>),
                ),
        )
        .await;

        let response = actix_test::TestRequest::get()
            .uri(&format!("/auth/reset/step2/{bob_reset}"))
            .send_request(&app)
            .await;
        assert_eq!(response.status(), StatusCode::OK);
        let reset_cookie = response
            .response()
            .cookies()
            .find(|cookie| cookie.name() == "token")
            .unwrap();
        assert_eq!(reset_cookie.path(), Some("/lldap/auth"));
        assert_eq!(reset_cookie.max_age().unwrap().whole_seconds(), 600);
        let reset_session: password_reset::ServerPasswordResetResponse =
            actix_test::read_body_json(response).await;
        let response = actix_test::TestRequest::post()
            .uri("/api/graphql")
            .insert_header(("Authorization", format!("Bearer {}", reset_session.token)))
            .set_json(serde_json::json!({"query": "{ __typename }"}))
            .send_request(&app)
            .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        let mut rng = rand::rngs::OsRng;
        let client_start =
            lldap_auth::opaque::client::registration::start_registration(b"new_password", &mut rng)
                .unwrap();
        let response = actix_test::TestRequest::post()
            .uri("/auth/opaque/register/start")
            .insert_header(("Authorization", format!("Bearer {}", reset_session.token)))
            .set_json(registration::ClientRegistrationStartRequest {
                username: bob.clone(),
                registration_start_request: client_start.message,
            })
            .send_request(&app)
            .await;
        assert_eq!(response.status(), StatusCode::OK);
        let start: registration::ServerRegistrationStartResponse =
            actix_test::read_body_json(response).await;
        let finish = lldap_auth::opaque::client::registration::finish_registration(
            client_start.state,
            start.registration_response,
            &mut rng,
        )
        .unwrap();
        let finish_request = registration::ClientRegistrationFinishRequest {
            server_data: start.server_data,
            registration_upload: finish.message,
        };
        let response = post_finish(&finish_request, Some(bob_jwt.clone()))
            .send_request(&app)
            .await;
        assert_ne!(response.status(), StatusCode::OK);
        assert!(response.response().cookies().all(|c| c.name() != "token"));
        let response = post_finish(&finish_request, Some(reset_session.token))
            .send_request(&app)
            .await;
        assert_eq!(response.status(), StatusCode::OK);
        let expired_cookie = response
            .response()
            .cookies()
            .find(|cookie| cookie.name() == "token")
            .unwrap();
        assert_eq!(expired_cookie.path(), Some("/lldap/auth"));
        assert_eq!(expired_cookie.max_age().unwrap().whole_seconds(), 0);
        assert!(check_if_token_is_valid(&state, &bob_jwt).await.is_err());
        assert!(
            check_if_token_is_valid(&state, &other_bob_jwt)
                .await
                .is_err()
        );
        assert!(check_if_token_is_valid(&state, &john_jwt).await.is_ok());
        assert!(
            !handler
                .check_token(default_hash(&bob_refresh), &bob)
                .await
                .unwrap()
        );
        assert!(
            handler
                .check_token(default_hash(&john_refresh), &john)
                .await
                .unwrap()
        );
        assert!(
            handler
                .get_user_id_for_password_reset_token(&bob_reset)
                .await
                .is_err()
        );
        assert!(
            handler
                .get_user_id_for_password_reset_token(&john_reset)
                .await
                .is_ok()
        );

        let response = actix_test::TestRequest::get()
            .uri("/auth/refresh")
            .insert_header(("refresh-token", format!("{bob_refresh}+bob")))
            .send_request(&app)
            .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        let response = actix_test::TestRequest::post()
            .uri("/auth/simple/login")
            .set_json(&login::ClientSimpleLoginRequest {
                username: bob,
                password: "new_password".to_string(),
            })
            .send_request(&app)
            .await;
        assert_eq!(response.status(), StatusCode::OK);
        let token_cookies: Vec<_> = response
            .response()
            .cookies()
            .filter(|cookie| cookie.name() == "token")
            .collect();
        assert_eq!(token_cookies.len(), 2);
        assert!(token_cookies.iter().any(|cookie| {
            cookie.path() == Some("/lldap/") && cookie.max_age().unwrap().whole_seconds() > 0
        }));
        assert!(token_cookies.iter().any(|cookie| {
            cookie.path() == Some("/lldap/auth") && cookie.max_age().unwrap().whole_seconds() == 0
        }));
        let session: login::ServerLoginResponse = actix_test::read_body_json(response).await;
        assert!(
            check_if_token_is_valid(&state, &session.token)
                .await
                .is_ok()
        );
        let response = actix_test::TestRequest::get()
            .uri("/auth/refresh")
            .insert_header(("refresh-token", session.refresh_token.unwrap()))
            .send_request(&app)
            .await;
        assert_eq!(response.status(), StatusCode::OK);
        for username in ["bob", "missing"] {
            let response = actix_test::TestRequest::post()
                .uri("/auth/simple/login")
                .set_json(&login::ClientSimpleLoginRequest {
                    username: username.into(),
                    password: "wrong_password".to_string(),
                })
                .send_request(&app)
                .await;
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        }
    }

    #[actix_web::test]
    async fn test_register_start_requires_authorization() {
        let (handler, _jwt_key, state) = setup_backend().await;
        insert_user(&handler, "bob").await;
        let mut rng = rand::rngs::OsRng;
        let client_start = lldap_auth::opaque::client::registration::start_registration(
            "bob00".as_bytes(),
            &mut rng,
        )
        .unwrap();

        let app = actix_test::init_service(App::new().app_data(state.clone()).service(
            web::scope("auth").configure(|cfg| configure_server::<SqlBackendHandler>(cfg, true)),
        ))
        .await;

        let response = actix_test::TestRequest::post()
            .uri("/auth/opaque/register/start")
            .set_json(&registration::ClientRegistrationStartRequest {
                username: "bob".into(),
                registration_start_request: client_start.message,
            })
            .send_request(&app)
            .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }
}

#[cfg(test)]
mod trusted_header_tests {
    use super::*;
    use crate::configuration::{MailOptions, TrustedHeaderOptions};
    use actix_web::{http::StatusCode, test as actix_test};
    use lldap_access_control::AccessControlledBackendHandler;
    use lldap_auth::opaque::server::generate_random_private_key;
    use lldap_domain::requests::CreateUserRequest;
    use lldap_domain_handlers::handler::UserBackendHandler;
    use lldap_sql_backend_handler::{SqlBackendHandler, sql_tables::init_table};
    use sea_orm::{ConnectOptions, Database};
    use std::{
        path::PathBuf,
        sync::{Arc, RwLock},
    };

    const HEADER_USER: &str = "header-user";

    struct AuthTestFixture {
        data: web::Data<AppState<SqlBackendHandler>>,
    }

    impl AuthTestFixture {
        async fn new() -> Self {
            let mut connect_options = ConnectOptions::new("sqlite::memory:");
            connect_options.max_connections(1);
            let pool = Database::connect(connect_options).await.unwrap();
            init_table(&pool).await.unwrap();

            let backend = SqlBackendHandler::new(generate_random_private_key(), pool);
            backend
                .create_user(CreateUserRequest {
                    user_id: UserId::new(HEADER_USER),
                    email: format!("{HEADER_USER}@example.com").into(),
                    display_name: None,
                    attributes: Vec::new(),
                })
                .await
                .unwrap();

            let trusted_header_options = TrustedHeaderOptions {
                enabled: true,
                header_name: "Remote-User".to_owned(),
                logout_url: None,
                trusted_proxies: vec!["127.0.0.0/8".parse().unwrap()],
            };
            let data = web::Data::new(AppState {
                backend_handler: AccessControlledBackendHandler::new(backend),
                jwt_key: hmac::Mac::new_from_slice(b"test-jwt-secret").unwrap(),
                jwt_blacklist: Arc::new(RwLock::new(HashSet::new())),
                server_url: "http://localhost/".parse().unwrap(),
                assets_path: PathBuf::new(),
                mail_options: MailOptions::default(),
                trusted_header_options,
            });
            Self { data }
        }
    }

    fn trusted_header_request() -> (HttpRequest, actix_http::Payload) {
        actix_test::TestRequest::default()
            .peer_addr("127.0.0.1:12345".parse().unwrap())
            .insert_header(("Remote-User", HEADER_USER))
            .to_http_parts()
    }

    #[test]
    fn untrusted_proxy_error_explains_how_to_fix_the_configuration() {
        let client_ip = "192.0.2.10".parse().unwrap();
        let trusted_proxies = ["127.0.0.0/8".parse().unwrap()];

        let error = validate_trusted_proxy(client_ip, &trusted_proxies).unwrap_err();
        let message = error.to_string();

        assert!(matches!(error, TcpError::UnauthorizedError(_)));
        assert!(message.contains("untrusted client IP 192.0.2.10"));
        assert!(message.contains("trusted_proxies"));
        assert!(message.contains("prevent direct client access"));
    }

    #[test]
    fn trusted_proxy_is_accepted() {
        let client_ip = "192.0.2.10".parse().unwrap();
        let trusted_proxies = ["192.0.2.0/24".parse().unwrap()];

        assert!(validate_trusted_proxy(client_ip, &trusted_proxies).is_ok());
    }

    #[actix_web::test]
    async fn unknown_trusted_header_user_returns_unauthorized() {
        let fixture = AuthTestFixture::new().await;
        let (request, mut payload) = actix_test::TestRequest::default()
            .peer_addr("127.0.0.1:12345".parse().unwrap())
            .insert_header(("Remote-User", "does-not-exist"))
            .to_http_parts();

        let error = get_validation_results(&fixture.data, &request, &mut payload)
            .await
            .unwrap_err();

        assert_eq!(
            error.as_response_error().status_code(),
            StatusCode::UNAUTHORIZED
        );
    }

    #[actix_web::test]
    async fn duplicate_trusted_header_is_rejected() {
        let fixture = AuthTestFixture::new().await;
        let (request, mut payload) = actix_test::TestRequest::default()
            .peer_addr("127.0.0.1:12345".parse().unwrap())
            .insert_header(("Remote-User", HEADER_USER))
            .append_header(("Remote-User", "someone-else"))
            .to_http_parts();

        let error = get_validation_results(&fixture.data, &request, &mut payload)
            .await
            .unwrap_err();

        assert_eq!(
            error.as_response_error().status_code(),
            StatusCode::UNAUTHORIZED
        );
    }

    #[actix_web::test]
    async fn trusted_header_backend_failure_remains_500() {
        let fixture = AuthTestFixture::new().await;
        fixture
            .data
            .backend_handler
            .unsafe_get_handler()
            .pool()
            .clone()
            .close()
            .await
            .unwrap();
        let (request, mut payload) = trusted_header_request();

        let error = get_validation_results(&fixture.data, &request, &mut payload)
            .await
            .unwrap_err();

        assert_eq!(
            error.as_response_error().status_code(),
            StatusCode::INTERNAL_SERVER_ERROR
        );
    }
}
