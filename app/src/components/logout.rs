use crate::infra::{
    api::HostService,
    common_component::{CommonComponent, CommonComponentParts},
    cookies::{delete_cookie, get_cookie},
};
use anyhow::{Result, anyhow};
use gloo_console::error;
use yew::prelude::*;

pub struct LogoutButton {
    common: CommonComponentParts<Self>,
}

#[derive(Clone, PartialEq, Properties)]
pub struct Props {
    pub on_logged_out: Callback<()>,
}

pub enum Msg {
    LogoutRequested,
    LogoutCompleted(Result<()>),
    TrustedHeaderLogoutCompleted(String, Result<()>),
}

fn redirect_to(redirect_url: &str) -> Result<()> {
    web_sys::window()
        .ok_or_else(|| anyhow!("Could not access browser window"))?
        .location()
        .set_href(redirect_url)
        .map_err(|_| anyhow!("Could not redirect to logout URL"))
}

impl CommonComponent<LogoutButton> for LogoutButton {
    fn handle_msg(
        &mut self,
        ctx: &Context<Self>,
        msg: <Self as Component>::Message,
    ) -> Result<bool> {
        match msg {
            Msg::LogoutRequested => {
                if let Some(redirect_url) = get_cookie("trusted_header_logout_url")? {
                    delete_cookie("user_id")?;
                    delete_cookie("is_admin")?;
                    let _ = delete_cookie("trusted_header_logout_url");

                    // The proxy owns the session, but this browser may still
                    // hold password-based cookies. Revoke those server-side
                    // before handing control to the proxy.
                    self.common
                        .call_backend(ctx, HostService::logout(), move |res| {
                            Msg::TrustedHeaderLogoutCompleted(redirect_url, res)
                        });
                } else {
                    self.common
                        .call_backend(ctx, HostService::logout(), Msg::LogoutCompleted);
                }
            }
            Msg::LogoutCompleted(res) => {
                res?;
                delete_cookie("user_id")?;
                delete_cookie("is_admin")?;
                let _ = delete_cookie("trusted_header_logout_url");
                ctx.props().on_logged_out.emit(());
            }
            Msg::TrustedHeaderLogoutCompleted(redirect_url, res) => {
                if let Err(e) = res {
                    // There may be no password-based session to revoke. The
                    // proxy is still the authority for this logout.
                    error!(&e.to_string());
                }
                redirect_to(&redirect_url)?;
            }
        }
        Ok(false)
    }

    fn mut_common(&mut self) -> &mut CommonComponentParts<Self> {
        &mut self.common
    }
}

impl Component for LogoutButton {
    type Message = Msg;
    type Properties = Props;

    fn create(_: &Context<Self>) -> Self {
        LogoutButton {
            common: CommonComponentParts::<Self>::create(),
        }
    }

    fn update(&mut self, ctx: &Context<Self>, msg: Self::Message) -> bool {
        CommonComponentParts::<Self>::update(self, ctx, msg)
    }

    fn view(&self, ctx: &Context<Self>) -> Html {
        let link = &ctx.link();
        html! {
            <button
              class="dropdown-item"
              onclick={link.callback(|_| Msg::LogoutRequested)}>
              {"Logout"}
            </button>
        }
    }
}
