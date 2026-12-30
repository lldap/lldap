use super::avatar_image::to_jpeg;
use anyhow::{Context as _, Result};
use base64::{Engine, engine::general_purpose::STANDARD};
use gloo_file::{
    File,
    callbacks::{FileReader, read_as_bytes},
};
use web_sys::{HtmlInputElement, InputEvent};
use yew::{prelude::*, virtual_dom::AttrValue};

pub struct JpegFileInput {
    // Keep the submitted value and preview intact until a replacement is ready.
    avatar: String,
    reader: Option<FileReader>,
    error: Option<String>,
    input: NodeRef,
}

pub enum Msg {
    FileSelected(File),
    ClearClicked,
    FileLoaded(Result<Vec<u8>>),
}

#[derive(Properties, Clone, PartialEq, Eq)]
pub struct Props {
    pub name: AttrValue,
    pub value: Option<String>,
}

impl JpegFileInput {
    fn reset_input(&self) {
        if let Some(input) = self.input.cast::<HtmlInputElement>() {
            input.set_value("");
        }
    }
}

impl Component for JpegFileInput {
    type Message = Msg;
    type Properties = Props;

    fn create(ctx: &Context<Self>) -> Self {
        Self {
            avatar: ctx.props().value.clone().unwrap_or_default(),
            reader: None,
            error: None,
            input: NodeRef::default(),
        }
    }

    fn changed(&mut self, ctx: &Context<Self>) -> bool {
        self.avatar = ctx.props().value.clone().unwrap_or_default();
        self.reader = None;
        self.error = None;
        self.reset_input();
        true
    }

    fn update(&mut self, ctx: &Context<Self>, msg: Self::Message) -> bool {
        match msg {
            Msg::FileSelected(file) => {
                self.error = None;
                let link = ctx.link().clone();
                // Dropping the previous FileReader cancels its read and callback.
                self.reader = Some(read_as_bytes(&file, move |result| {
                    link.send_message(Msg::FileLoaded(
                        result.context("Could not read the image. Try selecting it again."),
                    ));
                }));
            }
            Msg::ClearClicked => {
                self.reader = None;
                self.error = None;
                self.avatar.clear();
                self.reset_input();
            }
            Msg::FileLoaded(result) => {
                self.reader = None;
                match result.and_then(to_jpeg) {
                    Ok(jpeg) => self.avatar = STANDARD.encode(jpeg),
                    Err(error) => {
                        self.error = Some(error.to_string());
                        self.reset_input();
                    }
                }
            }
        }
        true
    }

    fn view(&self, ctx: &Context<Self>) -> Html {
        let link = ctx.link();
        html! {
            <div class="row align-items-center">
                <div class="col-5">
                    <input type="hidden" name={ctx.props().name.clone()} value={self.avatar.clone()} />
                    <input
                        ref={self.input.clone()}
                        class="form-control"
                        id="avatarInput"
                        type="file"
                        accept="image/jpeg,image/png,image/gif,image/webp"
                        oninput={link.batch_callback(|e: InputEvent| {
                            let input: HtmlInputElement = e.target_unchecked_into();
                            input.files()?.item(0).map(|file| Msg::FileSelected(file.into()))
                        })} />
                    if self.reader.is_some() {
                        <div role="status">{"Loading image…"}</div>
                    }
                    if let Some(error) = &self.error {
                        <div class="text-danger" role="alert">{error}</div>
                    }
                </div>
                <div class="col-3">
                    <button
                        class="btn btn-secondary col-auto"
                        id="avatarClear"
                        type="button"
                        onclick={link.callback(|_| Msg::ClearClicked)}>
                        {"Clear"}
                    </button>
                </div>
                <div class="col-4">
                    if !self.avatar.is_empty() {
                        <img
                            id="avatarDisplay"
                            src={format!("data:image/jpeg;base64, {}", self.avatar)}
                            style="max-height:128px;max-width:128px;height:auto;width:auto;"
                            alt="Avatar" />
                    }
                </div>
            </div>
        }
    }
}
