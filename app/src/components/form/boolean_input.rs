use wasm_bindgen::JsCast;
use web_sys::HtmlInputElement;
use yew::{Event, Properties, function_component, html, use_state, virtual_dom::AttrValue};

#[derive(Properties, PartialEq)]
pub struct BooleanInputProps {
    pub name: AttrValue,
    #[prop_or_default]
    pub value: Option<String>,
}

#[function_component(BooleanInput)]
pub fn boolean_input(props: &BooleanInputProps) -> Html {
    let checked = use_state(|| props.value.as_deref() == Some("true"));

    html! {
        <>
            <input
                type="hidden"
                name={props.name.clone()}
                value={AttrValue::from(if *checked { "true" } else { "false" })} />
            <div class="form-check">
                <input
                    type="checkbox"
                    class="form-check-input"
                    checked={*checked}
                    onchange={move |e: Event| {
                        let is_checked = e
                            .target()
                            .expect("Event should have target")
                            .unchecked_into::<HtmlInputElement>()
                            .checked();
                        checked.set(is_checked);
                    }} />
            </div>
        </>
    }
}
