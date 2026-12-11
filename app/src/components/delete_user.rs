use crate::{
    components::confirmation_modal::ConfirmationModal,
    infra::common_component::{CommonComponent, CommonComponentParts},
};
use anyhow::{Error, Result};
use graphql_client::GraphQLQuery;
use yew::prelude::*;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "../schema.graphql",
    query_path = "queries/delete_user.graphql",
    response_derives = "Debug",
    custom_scalars_module = "crate::infra::graphql"
)]
pub struct DeleteUserQuery;

pub struct DeleteUser {
    common: CommonComponentParts<Self>,
}

#[derive(yew::Properties, Clone, PartialEq, Debug)]
pub struct DeleteUserProps {
    pub username: String,
    pub on_user_deleted: Callback<String>,
    pub on_error: Callback<Error>,
}

pub enum Msg {
    ConfirmDeleteUser,
    DeleteUserResponse(Result<delete_user_query::ResponseData>),
}

impl CommonComponent<DeleteUser> for DeleteUser {
    fn handle_msg(
        &mut self,
        ctx: &Context<Self>,
        msg: <Self as Component>::Message,
    ) -> Result<bool> {
        match msg {
            Msg::ConfirmDeleteUser => {
                self.common.call_graphql::<DeleteUserQuery, _>(
                    ctx,
                    delete_user_query::Variables {
                        user: ctx.props().username.clone(),
                    },
                    Msg::DeleteUserResponse,
                    "Error trying to delete user",
                );
            }
            Msg::DeleteUserResponse(response) => {
                response?;
                ctx.props()
                    .on_user_deleted
                    .emit(ctx.props().username.clone());
            }
        }
        Ok(true)
    }

    fn mut_common(&mut self) -> &mut CommonComponentParts<Self> {
        &mut self.common
    }
}

impl Component for DeleteUser {
    type Message = Msg;
    type Properties = DeleteUserProps;

    fn create(_: &Context<Self>) -> Self {
        Self {
            common: CommonComponentParts::<Self>::create(),
        }
    }

    fn update(&mut self, ctx: &Context<Self>, msg: Self::Message) -> bool {
        CommonComponentParts::<Self>::update_and_report_error(
            self,
            ctx,
            msg,
            ctx.props().on_error.clone(),
        )
    }

    fn view(&self, ctx: &Context<Self>) -> Html {
        let link = &ctx.link();
        html! {
          <ConfirmationModal
            id={"deleteUserModal".to_string() + &ctx.props().username}
            label_id="deleteUserModalLabel"
            title="Delete user?"
            button_label="Delete user"
            disabled={self.common.is_task_running()}
            on_confirm={link.callback(|_| Msg::ConfirmDeleteUser)}>
            <span>
              {"Are you sure you want to delete user "}
              <b>{&ctx.props().username}</b>{"?"}
            </span>
          </ConfirmationModal>
        }
    }
}
