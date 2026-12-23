//! Translation layer for the LLDAP frontend.
//!
//! The UI is a client-side Yew application compiled to wasm, so translations
//! are compiled in rather than loaded at runtime: every language is a
//! [`Strings`] value and the compiler rejects a language that misses a
//! translation. Adding a language means adding one module and one variant.
//!
//! Usage:
//! ```ignore
//! use crate::i18n::{fill, t};
//!
//! html! {
//!   <th>{t().user_id}</th>
//!   <span>{fill(t().created_user, &[&user, &date])}</span>
//! }
//! ```

pub mod en;
pub mod vi;

use std::sync::atomic::{AtomicU8, Ordering};

use crate::infra::cookies::{get_cookie, set_cookie};

/// Cookie used to remember the chosen language between visits.
pub const LANGUAGE_COOKIE: &str = "lang";

/// A language the UI can be displayed in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Language {
    En = 0,
    Vi = 1,
}

impl Language {
    /// Every language offered by the language selector, in display order.
    pub const ALL: &'static [Language] = &[Language::En, Language::Vi];

    /// The BCP 47 tag, also used as the cookie value and the `<html lang>`.
    pub fn tag(self) -> &'static str {
        match self {
            Language::En => "en",
            Language::Vi => "vi",
        }
    }

    /// The language's own name, as users look for it in the selector.
    pub fn name(self) -> &'static str {
        match self {
            Language::En => "English",
            Language::Vi => "Tiếng Việt",
        }
    }

    /// The translation catalogue for this language.
    pub fn strings(self) -> &'static Strings {
        match self {
            Language::En => &en::EN,
            Language::Vi => &vi::VI,
        }
    }

    /// Parse a BCP 47 tag, ignoring any region suffix (`vi-VN` -> `vi`).
    pub fn from_tag(tag: &str) -> Option<Self> {
        let primary = tag.split(['-', '_']).next().unwrap_or(tag);
        Self::ALL
            .iter()
            .copied()
            .find(|l| l.tag().eq_ignore_ascii_case(primary))
    }
}

/// The currently selected language, kept in a process-wide cell: the frontend
/// runs single-threaded in wasm and a language change reloads the page.
static CURRENT: AtomicU8 = AtomicU8::new(Language::En as u8);

/// The active language.
pub fn language() -> Language {
    match CURRENT.load(Ordering::Relaxed) {
        1 => Language::Vi,
        _ => Language::En,
    }
}

/// The translation catalogue of the active language.
pub fn t() -> &'static Strings {
    language().strings()
}

/// Mirror `lang` onto `<html lang>` so screen readers and font shaping agree
/// with the rendered language.
fn set_document_language(lang: Language) {
    let Some(root) = web_sys::window()
        .and_then(|w| w.document())
        .and_then(|d| d.document_element())
    else {
        return;
    };
    let _ = root.set_attribute("lang", lang.tag());
}

/// Read the language from the cookie, falling back to the browser's preferred
/// language and finally to English. Called once at startup.
pub fn init() {
    let from_cookie = get_cookie(LANGUAGE_COOKIE)
        .ok()
        .flatten()
        .and_then(|value| Language::from_tag(&value));
    let lang = from_cookie.unwrap_or_else(|| {
        web_sys::window()
            .and_then(|w| w.navigator().language())
            .and_then(|tag| Language::from_tag(&tag))
            .unwrap_or(Language::En)
    });
    CURRENT.store(lang as u8, Ordering::Relaxed);
    set_document_language(lang);
}

/// Switch language, remember the choice in a cookie, and reload so the whole
/// UI (including server-rendered fragments) is rebuilt in the new language.
pub fn change_language(lang: Language) {
    if lang == language() {
        return;
    }
    let expiration = chrono::Utc::now() + chrono::Duration::days(365);
    let _ = set_cookie(LANGUAGE_COOKIE, lang.tag(), &expiration);
    CURRENT.store(lang as u8, Ordering::Relaxed);
    if let Some(window) = web_sys::window() {
        let _ = window.location().reload();
    }
}

/// Substitute `{0}`, `{1}` … or bare `{}` placeholders (in order) with `args`.
/// Unlike `format!` this accepts a runtime template, which is what a translated
/// string is, and it lets a translation reorder the arguments.
pub fn fill(template: &str, args: &[&str]) -> String {
    let mut out = String::with_capacity(template.len() + 16);
    let mut next_implicit = 0usize;
    let mut chars = template.char_indices().peekable();
    while let Some((index, c)) = chars.next() {
        if c != '{' {
            out.push(c);
            continue;
        }
        let Some(end_offset) = template[index..].find('}') else {
            out.push(c);
            continue;
        };
        let placeholder = &template[index + 1..index + end_offset];
        let arg_index = if placeholder.is_empty() {
            let i = next_implicit;
            next_implicit += 1;
            Some(i)
        } else {
            placeholder.parse::<usize>().ok()
        };
        let Some(arg_index) = arg_index else {
            out.push(c);
            continue;
        };
        out.push_str(args.get(arg_index).copied().unwrap_or_default());
        // Skip the characters of the placeholder we just consumed.
        let closing = index + end_offset;
        while let Some((next_index, _)) = chars.peek() {
            if *next_index <= closing {
                chars.next();
            } else {
                break;
            }
        }
    }
    out
}

/// All user-visible text of the frontend.
///
/// One field per string, grouped by area. Placeholders are `{0}`, `{1}` … and
/// are substituted with [`fill`], which allows a translation to reorder them.
pub struct Strings {
    // Shell / navigation
    pub users: &'static str,
    pub groups: &'static str,
    pub user_schema: &'static str,
    pub group_schema: &'static str,
    pub user_details: &'static str,
    pub view_details: &'static str,
    pub dark_mode: &'static str,
    pub language: &'static str,
    pub logout: &'static str,
    pub lldap_version: &'static str,
    pub license: &'static str,
    pub loading: &'static str,
    pub loading_alt: &'static str,
    pub error_prefix: &'static str,

    // Generic actions
    pub submit: &'static str,
    pub cancel: &'static str,
    pub close: &'static str,
    pub delete: &'static str,
    pub back: &'static str,
    pub save_changes: &'static str,
    pub yes_im_sure: &'static str,
    pub clear: &'static str,
    pub add_value: &'static str,
    pub remove_value: &'static str,
    pub create_an_attribute: &'static str,

    // Login and password
    pub login: &'static str,
    pub username: &'static str,
    pub password: &'static str,
    pub username_or_email: &'static str,
    pub forgot_password: &'static str,
    pub reset_password: &'static str,
    pub reset_your_password: &'static str,
    pub validating_token: &'static str,
    pub change_password: &'static str,
    pub modify_password: &'static str,
    pub current_password: &'static str,
    pub new_password: &'static str,
    pub confirm_password: &'static str,

    // Tables and columns
    pub user_id: &'static str,
    pub group_id: &'static str,
    pub email: &'static str,
    pub display_name: &'static str,
    pub first_name: &'static str,
    pub last_name: &'static str,
    pub creation_date: &'static str,
    pub modified_date: &'static str,
    pub password_modified_date: &'static str,
    pub avatar: &'static str,
    pub uuid: &'static str,
    pub group_name: &'static str,
    pub group: &'static str,
    pub members: &'static str,

    // Details pages
    pub group_memberships: &'static str,
    pub no_users_in_group: &'static str,
    pub no_groups_for_user: &'static str,
    pub add_to_group: &'static str,
    pub remove_user_from_group: &'static str,
    pub loading_groups: &'static str,
    pub user_updated: &'static str,
    pub group_updated: &'static str,

    // Creation forms
    pub create_a_user: &'static str,
    pub create_a_group: &'static str,
    pub create_a_user_attribute: &'static str,
    pub create_a_group_attribute: &'static str,
    pub user_name: &'static str,
    pub attribute_name: &'static str,
    pub name: &'static str,
    pub kind: &'static str,
    pub multiple_values: &'static str,
    pub visible_to_users: &'static str,
    pub editable_by_users: &'static str,
    pub visible: &'static str,
    pub editable: &'static str,
    pub hardcoded_attributes: &'static str,
    pub user_defined_attributes: &'static str,

    // Confirmation dialogs
    pub delete_user_question: &'static str,
    pub delete_group_question: &'static str,
    pub delete_user_attribute_question: &'static str,
    pub delete_group_attribute_question: &'static str,
    pub confirm_delete_user: &'static str,
    pub confirm_delete_group: &'static str,
    pub confirm_delete_user_attribute: &'static str,
    pub confirm_delete_group_attribute: &'static str,

    // Accessibility labels
    pub delete_user: &'static str,
    pub delete_group: &'static str,
    pub delete_attribute: &'static str,
    pub info: &'static str,

    // Attribute schema hints
    pub aliases: &'static str,
    pub invalid_characters_warning: &'static str,
    pub some_clients_unsupported: &'static str,

    // Errors: generic
    pub check_form_errors: &'static str,
    pub could_not_parse_response: &'static str,
    pub could_not_parse_jwt: &'static str,
    pub error_setting_cookie: &'static str,
    pub could_not_get_document: &'static str,
    pub document_not_html: &'static str,
    pub could_not_set_cookie: &'static str,
    pub could_not_access_cookies: &'static str,
    pub failed_graphql_query: &'static str,

    // Errors: authentication
    pub could_not_initialize_login: &'static str,
    pub could_not_initiate_login: &'static str,
    pub could_not_log_in_bad_response: &'static str,
    pub could_not_log_in: &'static str,
    pub invalid_credentials: &'static str,
    pub could_not_start_authentication: &'static str,
    pub could_not_finish_authentication: &'static str,
    pub could_not_fetch_settings: &'static str,
    pub could_not_start_registration: &'static str,
    pub could_not_finish_registration: &'static str,
    pub could_not_logout: &'static str,
    pub could_not_initiate_password_reset: &'static str,
    pub could_not_validate_token: &'static str,
    pub could_not_initiate_password_change: &'static str,
    pub error_during_password_change: &'static str,
    pub current_password_empty: &'static str,

    // Errors: users and groups
    pub err_fetch_users: &'static str,
    pub err_fetch_user_list: &'static str,
    pub err_fetch_user_details: &'static str,
    pub err_fetch_user_schema: &'static str,
    pub err_fetch_groups: &'static str,
    pub err_fetch_group_list: &'static str,
    pub err_fetch_group_details: &'static str,
    pub err_fetch_group_schema: &'static str,
    pub err_create_user: &'static str,
    pub err_create_user_attribute: &'static str,
    pub err_create_group: &'static str,
    pub err_create_group_attribute: &'static str,
    pub err_delete_user: &'static str,
    pub err_delete_user_attribute: &'static str,
    pub err_delete_group: &'static str,
    pub err_delete_group_attribute: &'static str,
    pub err_update_user: &'static str,
    pub err_update_group: &'static str,
    pub err_add_user_to_group: &'static str,
    pub err_remove_user_from_group: &'static str,
    pub err_getting_user_details: &'static str,

    // Errors: form values
    pub email_required: &'static str,
    pub multiple_emails_unsupported: &'static str,
    pub invalid_email: &'static str,
    pub multiple_values_non_list: &'static str,
    pub attribute_invalid_characters: &'static str,
    pub editable_must_be_visible: &'static str,
    pub invalid_date: &'static str,
    pub jpeg_display_unimplemented: &'static str,
    pub image_not_loaded: &'static str,
    pub image_not_jpeg: &'static str,

    // Field validation messages. These live in `#[validate]` attributes, whose
    // message must be a literal, so they are looked up by their English text.
    pub missing_username: &'static str,
    pub missing_password: &'static str,
    pub username_required: &'static str,
    pub groupname_required: &'static str,
    pub attribute_name_required: &'static str,
    pub passwords_must_match: &'static str,
    pub invalid_password_min_length: &'static str,
    pub password_too_short: &'static str,
    pub password_too_short_or_empty: &'static str,
    pub invalid_attribute_type: &'static str,
}

impl Strings {
    /// The display name of a schema attribute.
    ///
    /// LLDAP's built-in attributes are called `uid`, `mail`, `display_name`…
    /// and the UI used to capitalise them, which left them untranslated. The
    /// attributes an administrator defined are returned as `None` so their own
    /// name is shown unchanged.
    pub fn attribute_label(&self, name: &str) -> Option<&'static str> {
        let normalized = name.to_lowercase().replace('_', "");
        let label = match normalized.as_str() {
            "uid" | "userid" | "id" => self.user_id,
            "mail" | "email" => self.email,
            "displayname" | "cn" => self.display_name,
            "firstname" | "givenname" => self.first_name,
            "lastname" | "sn" => self.last_name,
            "avatar" | "jpegphoto" => self.avatar,
            "creationdate" | "createtimestamp" => self.creation_date,
            "modifydate" | "modifieddate" | "modifytimestamp" => self.modified_date,
            "passwordmodifydate" | "passwordmodifieddate" | "pwdchangedtime" => {
                self.password_modified_date
            }
            "uuid" | "entryuuid" => self.uuid,
            "groupid" => self.group_id,
            _ => return None,
        };
        Some(label)
    }

    /// Translate a `validator` message. The derive macro only accepts literal
    /// messages, so the English text is the lookup key; unknown messages are
    /// returned as `None` and the caller keeps the original.
    pub fn validation(&self, message: &str) -> Option<&'static str> {
        let translated = match message {
            "Missing username" => self.missing_username,
            "Missing password" => self.missing_password,
            "Username is required" => self.username_required,
            "Groupname is required" => self.groupname_required,
            "attribute_name is required" => self.attribute_name_required,
            "Passwords must match" => self.passwords_must_match,
            "Invalid password. Min length: 8" => self.invalid_password_min_length,
            "Password should be longer than 8 characters" => self.password_too_short,
            "Password should be longer than 8 characters (or left empty)" => {
                self.password_too_short_or_empty
            }
            "Invalid attribute type" => self.invalid_attribute_type,
            _ => return None,
        };
        Some(translated)
    }
}

/// Translate a field validation message for display, keeping it unchanged when
/// it does not come from one of our `#[validate]` attributes.
pub fn validation_message(message: &str) -> String {
    t().validation(message)
        .map(str::to_string)
        .unwrap_or_else(|| message.to_string())
}

/// The label to show for a schema attribute: the translation of a built-in
/// attribute, or the attribute's own name with its first letter capitalised.
pub fn attribute_label(name: &str) -> String {
    if let Some(label) = t().attribute_label(name) {
        return label.to_string();
    }
    let pretty = name.replace('_', " ");
    let mut chars = pretty.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().collect::<String>() + chars.as_str(),
        None => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fill_substitutes_positional_arguments() {
        assert_eq!(
            fill("Created group '{0}'", &["admins"]),
            "Created group 'admins'"
        );
    }

    #[test]
    fn fill_substitutes_implicit_arguments_in_order() {
        assert_eq!(
            fill("Created user '{}' at '{}'", &["long", "2026-01-01"]),
            "Created user 'long' at '2026-01-01'"
        );
    }

    #[test]
    fn fill_lets_a_translation_reorder_arguments() {
        assert_eq!(fill("{1} at {0}", &["long", "noon"]), "noon at long");
    }

    #[test]
    fn fill_leaves_a_template_without_placeholders_untouched() {
        assert_eq!(fill("Li\u{1ec7}t k\u{00ea}", &[]), "Li\u{1ec7}t k\u{00ea}");
    }

    #[test]
    fn fill_ignores_missing_arguments_and_unknown_braces() {
        assert_eq!(fill("{0} {1}", &["only"]), "only ");
        assert_eq!(fill("a {b} c", &[]), "a {b} c");
    }

    #[test]
    fn language_from_tag_accepts_regions_and_ignores_case() {
        assert_eq!(Language::from_tag("vi"), Some(Language::Vi));
        assert_eq!(Language::from_tag("vi-VN"), Some(Language::Vi));
        assert_eq!(Language::from_tag("EN_us"), Some(Language::En));
        assert_eq!(Language::from_tag("fr"), None);
    }

    #[test]
    fn validation_messages_are_translated() {
        assert_eq!(validation_message("Missing username"), "Missing username");
        // An unknown message is passed through untouched.
        assert_eq!(validation_message("Something else"), "Something else");
    }
}
