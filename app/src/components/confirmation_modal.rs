use crate::infra::modal::Modal;
use yew::{prelude::*, virtual_dom::AttrValue};

/// A danger button that opens a confirmation modal when clicked, and emits
/// `on_confirm` once the user confirms.
pub struct ConfirmationModal {
    node_ref: NodeRef,
    modal: Option<Modal>,
}

#[derive(yew::Properties, Clone, PartialEq)]
pub struct ConfirmationModalProps {
    /// HTML id of the modal element.
    pub id: AttrValue,
    /// HTML id of the modal title, referenced by `aria-labelledby`.
    pub label_id: AttrValue,
    /// Title of the modal.
    pub title: AttrValue,
    /// Accessible label of the button opening the modal.
    pub button_label: AttrValue,
    /// Whether the button opening the modal is disabled.
    pub disabled: bool,
    /// Called when the user confirms the action.
    pub on_confirm: Callback<()>,
    /// Body of the modal.
    pub children: Children,
}

pub enum Msg {
    Show,
    Confirm,
    Dismiss,
}

impl Component for ConfirmationModal {
    type Message = Msg;
    type Properties = ConfirmationModalProps;

    fn create(_: &Context<Self>) -> Self {
        Self {
            node_ref: NodeRef::default(),
            modal: None,
        }
    }

    fn rendered(&mut self, _: &Context<Self>, first_render: bool) {
        if first_render {
            self.modal = Some(Modal::new(
                self.node_ref
                    .cast::<web_sys::Element>()
                    .expect("Modal node is not an element"),
            ));
        }
    }

    fn update(&mut self, ctx: &Context<Self>, msg: Self::Message) -> bool {
        let modal = self.modal.as_ref().expect("modal not initialized");
        match msg {
            Msg::Show => modal.show(),
            Msg::Confirm => {
                modal.hide();
                ctx.props().on_confirm.emit(());
            }
            Msg::Dismiss => modal.hide(),
        }
        false
    }

    fn view(&self, ctx: &Context<Self>) -> Html {
        let link = &ctx.link();
        let props = ctx.props();
        html! {
          <>
          <button
            class="btn btn-danger"
            disabled={props.disabled}
            onclick={link.callback(|_| Msg::Show)}>
            <i class="bi-x-circle-fill" aria-label={props.button_label.clone()} />
          </button>
          <div
            class="modal fade"
            id={props.id.clone()}
            tabindex="-1"
            aria-labelledby={props.label_id.clone()}
            aria-hidden="true"
            ref={self.node_ref.clone()}>
            <div class="modal-dialog">
              <div class="modal-content">
                <div class="modal-header">
                  <h5 class="modal-title" id={props.label_id.clone()}>{props.title.clone()}</h5>
                  <button
                    type="button"
                    class="btn-close"
                    aria-label="Close"
                    onclick={link.callback(|_| Msg::Dismiss)} />
                </div>
                <div class="modal-body">
                  {for props.children.iter()}
                </div>
                <div class="modal-footer">
                  <button
                    type="button"
                    class="btn btn-secondary"
                    onclick={link.callback(|_| Msg::Dismiss)}>
                    <i class="bi-x-circle me-2"></i>
                    {"Cancel"}
                  </button>
                  <button
                    type="button"
                    onclick={link.callback(|_| Msg::Confirm)}
                    class="btn btn-danger">
                    <i class="bi-check-circle me-2"></i>
                    {"Yes, I'm sure"}
                  </button>
                </div>
              </div>
            </div>
          </div>
          </>
        }
    }
}
