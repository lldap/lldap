use crate::i18n::t;
use crate::infra::attributes::AttributeDescription;
use lldap_validation::attributes::{ALLOWED_CHARACTERS_DESCRIPTION, validate_attribute_name};
use yew::{Html, html};

fn render_attribute_aliases(attribute_description: &AttributeDescription) -> Html {
    if attribute_description.aliases.is_empty() {
        html! {}
    } else {
        html! {
          <>
            <br/>
            <small class="text-muted">
              {t().aliases}
              {attribute_description.aliases.join(", ")}
            </small>
          </>
        }
    }
}

fn render_attribute_validation_warnings(attribute_name: &str) -> Html {
    match validate_attribute_name(attribute_name) {
        Ok(()) => {
            html! {}
        }
        Err(_invalid_chars) => {
            html! {
              <>
                <br/>
                <small class="text-warning">
                  {t().invalid_characters_warning}
                  {"("}{ALLOWED_CHARACTERS_DESCRIPTION}{"). "}
                  {t().some_clients_unsupported}
                </small>
              </>
            }
        }
    }
}

pub fn render_attribute_name(
    hardcoded: bool,
    attribute_description: &AttributeDescription,
) -> Html {
    html! {
      <>
        {&attribute_description.attribute_name}
        {if hardcoded {render_attribute_aliases(attribute_description)} else {html!{}}}
        {render_attribute_validation_warnings(attribute_description.attribute_name)}
      </>
    }
}
