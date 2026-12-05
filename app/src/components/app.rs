use crate::{
    components::{
        banner::Banner,
        change_password::ChangePasswordForm,
        create_group::CreateGroupForm,
        create_group_attribute::CreateGroupAttributeForm,
        create_user::CreateUserForm,
        create_user_attribute::CreateUserAttributeForm,
        group_details::GroupDetails,
        group_schema_table::ListGroupSchema,
        group_table::GroupTable,
        login::LoginForm,
        reset_password_step1::ResetPasswordStep1Form,
        reset_password_step2::ResetPasswordStep2Form,
        router::{AppRoute, Link, Redirect},
        user_details::UserDetails,
        user_schema_table::ListUserSchema,
        user_table::UserTable,
    },
    infra::{api::HostService, permission::logged_in_user_from_cookies},
};

use gloo_console::error;
use lldap_auth::{access_control::ValidationResults, types::UserId};
use lldap_frontend_options::Options;
use yew::{
    Context, function_component,
    html::Scope,
    prelude::{Component, Html, html},
};
use yew_router::{
    BrowserRouter, Switch,
    prelude::{History, Location},
    scope_ext::RouterScopeExt,
};

#[function_component(AppContainer)]
pub fn app_container() -> Html {
    html! {
        <BrowserRouter>
            <App />
        </BrowserRouter>
    }
}

pub struct App {
    user_info: Option<ValidationResults>,
    redirect_to: Option<AppRoute>,
    password_reset_enabled: Option<bool>,
}

pub enum Msg {
    Login(ValidationResults),
    Logout,
    SettingsReceived(anyhow::Result<Options>),
}

impl Component for App {
    type Message = Msg;
    type Properties = ();

    fn create(ctx: &Context<Self>) -> Self {
        let app = Self {
            user_info: logged_in_user_from_cookies().unwrap_or_else(|e| {
                error!(&e.to_string());
                None
            }),
            redirect_to: Self::get_redirect_route(ctx),
            password_reset_enabled: None,
        };
        ctx.link()
            .send_future(async move { Msg::SettingsReceived(HostService::get_settings().await) });
        app.apply_initial_redirections(ctx);
        app
    }

    fn update(&mut self, ctx: &Context<Self>, msg: Self::Message) -> bool {
        let history = ctx.link().history().unwrap();
        match msg {
            Msg::Login(user_info) => {
                let landing_page = Self::landing_page(&user_info);
                self.user_info = Some(user_info);
                history.push(self.redirect_to.take().unwrap_or(landing_page));
            }
            Msg::Logout => {
                self.user_info = None;
                self.redirect_to = None;
                history.push(AppRoute::Login);
            }
            Msg::SettingsReceived(Ok(settings)) => {
                self.password_reset_enabled = Some(settings.password_reset_enabled);
            }
            Msg::SettingsReceived(Err(err)) => {
                error!(err.to_string());
            }
        }
        true
    }

    fn view(&self, ctx: &Context<Self>) -> Html {
        let link = ctx.link().clone();
        let is_admin = self.is_admin();
        let can_read_all = self.user_info.as_ref().is_some_and(|u| u.can_read_all());
        let username = self.user_info.as_ref().map(|u| u.user.to_string());
        let user_info = self.user_info.clone();
        let password_reset_enabled = self.password_reset_enabled;
        html! {
          <div>
            <Banner is_admin={is_admin} can_read_all={can_read_all} username={username} on_logged_out={link.callback(|_| Msg::Logout)} />
            <div class="container py-3 bg-kug">
              <div class="row justify-content-center" style="padding-bottom: 80px;">
                <main class="py-3">
                  <Switch<AppRoute>
                    render={Switch::render(move |routes| Self::dispatch_route(routes, &link, user_info.as_ref(), password_reset_enabled))}
                  />
                </main>
              </div>
              {self.view_footer()}
            </div>
          </div>
        }
    }
}

impl App {
    // Get the page to land on after logging in, defaulting to the index.
    fn get_redirect_route(ctx: &Context<Self>) -> Option<AppRoute> {
        let route = ctx.link().history().unwrap().location().route::<AppRoute>();
        route.filter(|route| {
            !matches!(
                route,
                AppRoute::Index
                    | AppRoute::Login
                    | AppRoute::StartResetPassword
                    | AppRoute::FinishResetPassword { token: _ }
            )
        })
    }

    fn apply_initial_redirections(&self, ctx: &Context<Self>) {
        let history = ctx.link().history().unwrap();
        let route = history.location().route::<AppRoute>();
        let redirection = match (route, &self.user_info, &self.redirect_to) {
            (
                Some(AppRoute::StartResetPassword | AppRoute::FinishResetPassword { token: _ }),
                _,
                _,
            ) => {
                if self.password_reset_enabled == Some(false) {
                    Some(AppRoute::Login)
                } else {
                    None
                }
            }
            (None, _, _) | (_, None, _) => Some(AppRoute::Login),
            // User is logged in, a URL was given, don't redirect.
            (_, Some(_), Some(_)) => None,
            (_, Some(user_info), None) => Some(Self::landing_page(user_info)),
        };
        if let Some(redirect_to) = redirection {
            history.push(redirect_to);
        }
    }

    /// Users who can see everyone land on the user list, the others on their own page.
    fn landing_page(user_info: &ValidationResults) -> AppRoute {
        if user_info.can_read_all() {
            AppRoute::ListUsers
        } else {
            AppRoute::UserDetails {
                user_id: user_info.user.to_string(),
            }
        }
    }

    /// Percent-decode a URL path segment into a user ID string.
    /// Returns `None` if the decoded bytes are not valid UTF-8, so the caller
    /// can redirect to a safe page rather than silently mangling the ID.
    fn decode_user_id(raw: &str) -> Option<String> {
        percent_encoding::percent_decode_str(raw)
            .decode_utf8()
            .ok()
            .map(|s| s.into_owned())
    }

    fn dispatch_route(
        switch: &AppRoute,
        link: &Scope<Self>,
        user_info: Option<&ValidationResults>,
        password_reset_enabled: Option<bool>,
    ) -> Html {
        let is_admin = user_info.is_some_and(|u| u.is_admin());
        match switch {
            AppRoute::Login => html! {
                <LoginForm on_logged_in={link.callback(Msg::Login)} password_reset_enabled={password_reset_enabled.unwrap_or(false)}/>
            },
            AppRoute::CreateUser => html! {
                <CreateUserForm/>
            },
            AppRoute::Index | AppRoute::ListUsers => {
                let user_button = |key| {
                    html! {
                      <Link classes="btn btn-primary" key={key} to={AppRoute::CreateUser}>
                        <i class="bi-person-plus me-2"></i>
                        {"Create a user"}
                      </Link>
                    }
                };
                if is_admin {
                    html! {
                      <div>
                        { user_button("top-create-user") }
                        <UserTable is_admin=true />
                        { user_button("bottom-create-user") }
                      </div>
                    }
                } else {
                    html! { <UserTable is_admin=false /> }
                }
            }
            AppRoute::CreateGroup => html! {
                <CreateGroupForm/>
            },
            AppRoute::CreateUserAttribute => html! {
                <CreateUserAttributeForm/>
            },
            AppRoute::CreateGroupAttribute => html! {
                <CreateGroupAttributeForm/>
            },
            AppRoute::ListGroups => {
                let group_button = |key| {
                    html! {
                      <Link classes="btn btn-primary" key={key} to={AppRoute::CreateGroup}>
                        <i class="bi-plus-circle me-2"></i>
                        {"Create a group"}
                      </Link>
                    }
                };
                html! {
                  <div>
                    { group_button("top-create-group") }
                    <GroupTable />
                    { group_button("bottom-create-group") }
                  </div>
                }
            }
            AppRoute::ListUserSchema => html! {
                <ListUserSchema />
            },
            AppRoute::ListGroupSchema => html! {
                <ListGroupSchema />
            },
            AppRoute::GroupDetails { group_id } => html! {
                <GroupDetails group_id={*group_id} is_admin={is_admin} />
            },
            AppRoute::UserDetails { user_id } => match (Self::decode_user_id(user_id), user_info) {
                (Some(decoded_id), Some(viewer)) => html! {
                    <UserDetails username={decoded_id} viewer={viewer.clone()} />
                },
                _ => html! { <Redirect to={AppRoute::Login} /> },
            },
            AppRoute::ChangePassword { user_id } => {
                match (Self::decode_user_id(user_id), user_info) {
                    (Some(decoded_id), Some(viewer)) => {
                        // Only users changing their own password confirm the current one (admins never
                        // had to). Password managers set other users' passwords like admins do.
                        let require_current_password =
                            !viewer.is_admin() && viewer.user == UserId::new(&decoded_id);
                        html! {
                            <ChangePasswordForm username={decoded_id} require_current_password={require_current_password} on_logged_out={link.callback(|_| Msg::Logout)} />
                        }
                    }
                    _ => html! { <Redirect to={AppRoute::Login} /> },
                }
            }
            AppRoute::StartResetPassword => match password_reset_enabled {
                Some(true) => html! { <ResetPasswordStep1Form /> },
                Some(false) => {
                    html! { <Redirect to={AppRoute::Login}/> }
                }

                None => html! {},
            },
            AppRoute::FinishResetPassword { token } => match password_reset_enabled {
                Some(true) => html! { <ResetPasswordStep2Form token={token.clone()} /> },
                Some(false) => {
                    html! { <Redirect to={AppRoute::Login}/> }
                }
                None => html! {},
            },
        }
    }

    fn view_footer(&self) -> Html {
        html! {
          <footer class="text-center fixed-bottom text-muted bg-light py-2">
            <div>
              <span>{format!("LLDAP version {}", env!("CARGO_PKG_VERSION"))}</span>
            </div>
            <div>
              <a href="https://github.com/lldap/lldap" class="me-4 text-reset">
                <i class="bi-github"></i>
              </a>
              <a href="https://discord.gg/h5PEdRMNyP" class="me-4 text-reset">
                <i class="bi-discord"></i>
              </a>
              <a href="https://twitter.com/nitnelave1?ref_src=twsrc%5Etfw" class="me-4 text-reset">
                <i class="bi-twitter"></i>
              </a>
            </div>
            <div>
              <span>{"License "}<a href="https://github.com/lldap/lldap/blob/main/LICENSE" class="link-secondary">{"GNU GPL"}</a></span>
            </div>
          </footer>
        }
    }

    fn is_admin(&self) -> bool {
        self.user_info.as_ref().is_some_and(|u| u.is_admin())
    }
}
