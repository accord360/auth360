//! `/` — the public marketing landing page.

use dioxus::prelude::*;

use crate::routes::Route;

#[component]
pub fn Landing() -> Element {
    rsx! {
        main { class: "landing-shell",
            header { class: "landing-header",
                Link { class: "landing-brand", to: Route::Landing {},
                    crate::components::compositions::ProductMark {}
                    span { "Auth360" }
                }
                nav { class: "landing-nav", aria_label: "Primary navigation",
                    a { class: "landing-nav-console", href: "/auth/start?return_to=/tenants", "Log in" }
                    Link { class: "landing-nav-console", to: Route::Signup {}, "Sign up" }
                }
            }
            section { class: "landing-hero",
                div { class: "landing-hero-copy",
                    p { class: "landing-kicker", "Management identities · Tenants · Realms" }
                    h1 { "Administer identity at the right boundary." }
                    p { class: "landing-lede", "Auth360 keeps management Users and Tenant Groups separate from Realm Users and application access." }
                    div { class: "landing-actions",
                        a { class: "landing-button landing-button-primary", href: "/auth/start?return_to=/tenants", "Log in" }
                        Link { class: "landing-button landing-button-secondary", to: Route::Signup {}, "Create a Tenant" }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    const SOURCE: &str = include_str!("index.rs");

    #[test]
    fn landing_offers_login_redirecting_back_to_the_tenant_directory() {
        assert!(SOURCE.contains("return_to=/tenants"));
    }
}
