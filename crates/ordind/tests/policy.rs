// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2026 The Ordin Authors

//! The policy file says something about every action the daemon asks for,
//! and nothing else. polkit refuses an action that isn't in one, so a
//! method whose action is missing would work for root only.

#[cfg(test)]
mod policy {
    use std::collections::BTreeSet;

    use ordin_api::Call;

    const POLICY: &str = include_str!("../polkit/com.ordinpm.policy");

    /// What is between each `open` and the `close` after it.
    fn between<'a>(text: &'a str, open: &str, close: &str) -> Vec<&'a str> {
        text.split(open)
            .skip(1)
            .map(|rest| rest.split_once(close).unwrap().0)
            .collect()
    }

    #[test]
    fn every_action_is_there_and_needs_an_administrator_each_time() {
        let actions = between(POLICY, "<action id=\"", "</action>");
        let names: Vec<&str> = actions
            .iter()
            .map(|a| a.split_once('"').unwrap().0)
            .collect();
        let distinct: BTreeSet<&str> = names.iter().copied().collect();
        assert_eq!(names.len(), distinct.len(), "{names:?}");
        assert_eq!(distinct, Call::ACTIONS.into());
        for action in actions {
            for who in ["any", "inactive", "active"] {
                let allowed = between(
                    action,
                    &format!("<allow_{who}>"),
                    &format!("</allow_{who}>"),
                );
                assert_eq!(allowed, ["auth_admin"], "{who}: {action}");
            }
            for text in ["description", "message"] {
                let found = between(action, &format!("<{text}>"), &format!("</{text}>"));
                assert!(found.len() == 1 && !found[0].is_empty(), "{action}");
            }
        }
    }
}
