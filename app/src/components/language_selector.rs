use crate::i18n::{Language, change_language, language, t};
use wasm_bindgen::JsCast;
use web_sys::HtmlSelectElement;
use yew::{Callback, Event, function_component, html};

/// Dropdown listing the available languages; the choice is stored in a cookie
/// and the page is reloaded so every component is rendered again.
#[function_component(LanguageSelector)]
pub fn language_selector() -> Html {
    let onchange = Callback::from(|e: Event| {
        let selected = e
            .target()
            .and_then(|t| t.dyn_into::<HtmlSelectElement>().ok())
            .and_then(|select| Language::from_tag(&select.value()));
        if let Some(lang) = selected {
            change_language(lang);
        }
    });
    let current = language();
    html! {
      <select
        class="form-select form-select-sm w-auto ms-2"
        aria-label={t().language}
        title={t().language}
        {onchange}>
        {for Language::ALL.iter().map(|lang| html! {
          <option value={lang.tag()} selected={*lang == current}>{lang.name()}</option>
        })}
      </select>
    }
}
