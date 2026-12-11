use crate::{
    components::{confirmation_modal::ConfirmationModal, group_table::Group},
    infra::common_component::{CommonComponent, CommonComponentParts},
};
use anyhow::{Error, Result};
use graphql_client::GraphQLQuery;
use yew::prelude::*;

#[derive(GraphQLQuery)]
#[graphql(
    schema_path = "../schema.graphql",
    query_path = "queries/delete_group.graphql",
    response_derives = "Debug",
    custom_scalars_module = "crate::infra::graphql"
)]
pub struct DeleteGroupQuery;

pub struct DeleteGroup {
    common: CommonComponentParts<Self>,
}

#[derive(yew::Properties, Clone, PartialEq, Debug)]
pub struct DeleteGroupProps {
    pub group: Group,
    pub on_group_deleted: Callback<i64>,
    pub on_error: Callback<Error>,
}

pub enum Msg {
    ConfirmDeleteGroup,
    DeleteGroupResponse(Result<delete_group_query::ResponseData>),
}

impl CommonComponent<DeleteGroup> for DeleteGroup {
    fn handle_msg(
        &mut self,
        ctx: &Context<Self>,
        msg: <Self as Component>::Message,
    ) -> Result<bool> {
        match msg {
            Msg::ConfirmDeleteGroup => {
                self.common.call_graphql::<DeleteGroupQuery, _>(
                    ctx,
                    delete_group_query::Variables {
                        group_id: ctx.props().group.id,
                    },
                    Msg::DeleteGroupResponse,
                    "Error trying to delete group",
                );
            }
            Msg::DeleteGroupResponse(response) => {
                response?;
                ctx.props().on_group_deleted.emit(ctx.props().group.id);
            }
        }
        Ok(true)
    }

    fn mut_common(&mut self) -> &mut CommonComponentParts<Self> {
        &mut self.common
    }
}

impl Component for DeleteGroup {
    type Message = Msg;
    type Properties = DeleteGroupProps;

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
            id={"deleteGroupModal".to_string() + &ctx.props().group.id.to_string()}
            label_id="deleteGroupModalLabel"
            title="Delete group?"
            button_label="Delete group"
            disabled={self.common.is_task_running()}
            on_confirm={link.callback(|_| Msg::ConfirmDeleteGroup)}>
            <span>
              {"Are you sure you want to delete group "}
              <b>{&ctx.props().group.display_name}</b>{"?"}
            </span>
          </ConfirmationModal>
        }
    }
}
