//! What `kv tray` shows, free of any UI: the daemon's status and overview go
//! in, the icon, its tooltip and the menu come out.

use kv::tray::model::{Action, Edit, IconState, Item, Model, View, edits, one_line, same_shape};
use kv::tray::window::Tab;
use kv_core::proto::{Approval, Overview, RequestedHandle, Status, Verdict};
use kv_core::vault::DeviceKind;

fn status(locked: bool, waiting: usize) -> Status {
    Status {
        vault_exists: true,
        locked,
        handle_count: (!locked).then_some(1),
        locks_in_secs: None,
        pending_approvals: waiting,
        devices: Vec::new(),
    }
}

fn approval(id: u64, can_grant: bool) -> Approval {
    Approval {
        id,
        client: Some("claude-code".into()),
        tool: "http_request".into(),
        handles: vec!["openrouter".into()],
        detail: format!("GET https://openrouter.ai/api/v1/models?page={id}"),
        cwd: None,
        env_vars: Vec::new(),
        headers: None,
        body: None,
        can_grant,
        session_scope: can_grant.then(|| "GET requests to https://openrouter.ai".into()),
        expires_in_secs: 42,
    }
}

fn overview(approvals: Vec<Approval>) -> Overview {
    Overview {
        status: status(false, approvals.len()),
        handles: Vec::new(),
        approvals,
        handle_requests: Vec::new(),
        role_warnings: Default::default(),
        shares: Default::default(),
    }
}

fn labels(items: &[Item]) -> Vec<String> {
    items
        .iter()
        .map(|item| match item {
            Item::Action { label, .. } | Item::Check { label, .. } => label.clone(),
            Item::Submenu { label, .. } => format!("> {label}"),
            Item::Text(text) => format!("({text})"),
            Item::Separator => "--".into(),
        })
        .collect()
}

fn view<'a>(status: Option<&'a Status>, overview: Option<&'a Overview>) -> View<'a> {
    View {
        status,
        overview,
        device: Some(DeviceKind::TouchId),
        login: false,
        update: None,
    }
}

#[test]
fn the_icon_follows_the_daemon_without_a_session() {
    let model = Model::new(view(None, None));
    assert_eq!(model.icon, IconState::Off);
    assert_eq!(model.tooltip, "kv: not running");

    let mut fresh = status(true, 0);
    fresh.vault_exists = false;
    assert_eq!(
        Model::new(view(Some(&fresh), None)).tooltip,
        "kv: no vault yet"
    );

    let locked = status(true, 0);
    let model = Model::new(view(Some(&locked), None));
    assert_eq!(
        (model.icon, model.tooltip.as_str()),
        (IconState::Locked, "kv: locked")
    );

    let idle = status(false, 0);
    let model = Model::new(view(Some(&idle), None));
    assert_eq!((model.icon, model.title), (IconState::Unlocked, None));
    assert_eq!(model.tooltip, "kv: unlocked");

    // The count needs no session: a tray that has not unlocked still shows it.
    let one = status(false, 1);
    let model = Model::new(view(Some(&one), None));
    assert_eq!(model.icon, IconState::Waiting(1));
    assert_eq!(model.tooltip, "kv: 1 request waiting");
    assert_eq!(model.title.as_deref(), Some("1"));
    let two = status(false, 2);
    assert_eq!(
        Model::new(view(Some(&two), None)).tooltip,
        "kv: 2 requests waiting"
    );
}

#[test]
fn without_a_session_the_menu_offers_to_unlock() {
    let locked = status(true, 0);
    let model = Model::new(view(Some(&locked), None));
    assert_eq!(
        labels(&model.menu),
        [
            "Unlock with Touch ID",
            "Open kv…",
            "--",
            "Start at login",
            "Quit kv tray"
        ]
    );
    let hello = Model::new(View {
        device: Some(DeviceKind::WindowsHello),
        ..view(Some(&locked), None)
    });
    assert_eq!(labels(&hello.menu)[0], "Unlock with Windows Hello");

    // No device slot: kv's window asks for the passphrase.
    let model = Model::new(View {
        device: None,
        ..view(Some(&locked), None)
    });
    assert_eq!(
        labels(&model.menu),
        ["Unlock…", "--", "Start at login", "Quit kv tray"]
    );
    assert!(matches!(
        &model.menu[0],
        Item::Action {
            action: Action::Open(Tab::Approvals),
            ..
        }
    ));

    // Unlocking starts the daemon, as every client does.
    let model = Model::new(view(None, None));
    assert_eq!(labels(&model.menu)[0], "Unlock with Touch ID");

    let mut fresh = status(true, 0);
    fresh.vault_exists = false;
    let model = Model::new(view(Some(&fresh), None));
    assert_eq!(
        labels(&model.menu)[..2],
        ["(No vault yet: run `kv init`)", "Open kv…"]
    );
}

#[test]
fn update_line_in_both_menus() {
    let newer = semver::Version::new(1, 9, 0);
    let locked = status(true, 0);
    let overview = overview(vec![approval(7, true)]);
    for unlocked in [false, true] {
        let plain = || match unlocked {
            false => view(Some(&locked), None),
            true => view(Some(&overview.status), Some(&overview)),
        };
        let without = Model::new(plain());
        assert!(
            !labels(&without.menu)
                .iter()
                .any(|l| l.starts_with("Update")),
            "{:?}",
            without.menu
        );
        let model = Model::new(View {
            update: Some(&newer),
            ..plain()
        });
        let labels = labels(&model.menu);
        let at = labels
            .iter()
            .position(|l| l == "Update to kv 1.9.0…")
            .unwrap_or_else(|| panic!("{labels:?}"));
        assert_eq!(labels[at + 1], "Quit kv tray", "{labels:?}");
        assert!(matches!(
            &model.menu[at],
            Item::Action {
                action: Action::OfferUpdate,
                ..
            }
        ));
        assert_eq!(
            Action::from_id(&Action::OfferUpdate.id()),
            Some(Action::OfferUpdate)
        );
    }
}

#[test]
fn each_waiting_request_has_its_answers() {
    let mut waiting = vec![approval(7, true), approval(9, false)];
    waiting[1].client = None;
    waiting[1].cwd = Some("/Users/me/project".into());
    let overview = overview(waiting);
    let model = Model::new(view(Some(&overview.status), Some(&overview)));
    assert_eq!(
        labels(&model.menu),
        [
            "> claude-code · http_request · openrouter",
            "> agent · http_request · openrouter",
            "--",
            "Lock vault",
            "Open kv…",
            "--",
            "Start at login",
            "Quit kv tray"
        ]
    );
    let Item::Submenu { id, items, .. } = &model.menu[0] else {
        panic!("{:?}", model.menu[0]);
    };
    assert_eq!(id, "request:7");
    assert_eq!(
        labels(items),
        [
            "(GET https://openrouter.ai/api/v1/models?page=7)",
            "(Allow for this session covers GET requests to https://openrouter.ai)",
            "(Expires in 42s)",
            "--",
            "Allow once",
            "Allow for this session",
            "Deny",
            "Deny and block openrouter"
        ]
    );
    let Item::Submenu { items, .. } = &model.menu[1] else {
        panic!("{:?}", model.menu[1]);
    };
    // No agent session to grant to, and the working directory shown.
    assert_eq!(
        labels(items),
        [
            "(GET https://openrouter.ai/api/v1/models?page=9)",
            "(in /Users/me/project)",
            "(Expires in 42s)",
            "--",
            "Allow once",
            "Deny",
            "Deny and block openrouter"
        ]
    );
    let answers: Vec<&Action> = items
        .iter()
        .filter_map(|item| match item {
            Item::Action { action, .. } => Some(action),
            _ => None,
        })
        .collect();
    assert_eq!(
        answers,
        [
            &Action::Decide {
                id: 9,
                verdict: Verdict::AllowOnce
            },
            &Action::Decide {
                id: 9,
                verdict: Verdict::Deny
            },
            &Action::Decide {
                id: 9,
                verdict: Verdict::DenyAlways
            },
        ]
    );
}

#[test]
fn with_a_session_and_nothing_waiting_the_menu_says_so() {
    let mut overview = overview(Vec::new());
    overview.handle_requests = [1, 2]
        .map(|id| RequestedHandle {
            id,
            client: None,
            request: serde_json::from_str(r#"{"name":"github","kind":"http"}"#).unwrap(),
        })
        .to_vec();
    let model = Model::new(view(Some(&overview.status), Some(&overview)));
    assert_eq!(
        labels(&model.menu)[..2],
        ["(No requests waiting)", "2 handle requests: open kv…"]
    );
    assert!(matches!(
        &model.menu[1],
        Item::Action {
            action: Action::Open(Tab::Handles),
            ..
        }
    ));
    assert!(matches!(
        model
            .menu
            .iter()
            .find(|item| matches!(item, Item::Action { label, .. } if label == "Open kv…")),
        Some(Item::Action {
            action: Action::Open(Tab::Approvals),
            ..
        })
    ));
}

#[test]
fn ids_are_unique_and_lead_back_to_the_same_action() {
    let overview = overview(vec![approval(7, true), approval(9, true)]);
    let model = Model::new(View {
        login: true,
        ..view(Some(&overview.status), Some(&overview))
    });
    let mut ids = Vec::new();
    fn walk(items: &[Item], ids: &mut Vec<String>) {
        for item in items {
            match item {
                Item::Action { action, .. } | Item::Check { action, .. } => {
                    assert_eq!(Action::from_id(&action.id()).as_ref(), Some(action));
                    ids.push(action.id());
                }
                Item::Submenu { id, items, .. } => {
                    ids.push(id.clone());
                    walk(items, ids);
                }
                _ => {}
            }
        }
    }
    walk(&model.menu, &mut ids);
    let mut unique = ids.clone();
    unique.sort();
    unique.dedup();
    assert_eq!(unique.len(), ids.len(), "{ids:?}");
    assert_eq!(
        Action::Decide {
            id: 9,
            verdict: Verdict::AllowSession
        }
        .id(),
        "decide:9:allow_session"
    );
    assert_eq!(Action::from_id("decide:9:sideways"), None);
    assert_eq!(Action::from_id("request:7"), None);
    assert_eq!(Action::Open(Tab::Handles).id(), "open:handles");
    assert_eq!(Action::Open(Tab::Home).id(), "open:home");
    assert_eq!(Action::from_id("open:home"), Some(Action::Open(Tab::Home)));
    // The icon's own menu is never a system menu item.
    assert_eq!(Action::from_id(&Action::Menu.id()), None);
    assert_eq!(
        Action::from_id("open:audit"),
        Some(Action::Open(Tab::Audit))
    );
    assert_eq!(Action::from_id("open:settings"), None);

    // The checkbox turns the login item off when it is on.
    let check = model
        .menu
        .iter()
        .find_map(|item| match item {
            Item::Check {
                checked, action, ..
            } => Some((*checked, action)),
            _ => None,
        })
        .unwrap();
    assert_eq!(check, (true, &Action::Login(false)));
}

#[test]
fn agent_text_is_cut_to_one_short_line() {
    assert_eq!(one_line("GET\n /a\t\x07b  ", 60), "GET /a b");
    assert_eq!(one_line("abcdefgh", 5), "abcd…");
    assert_eq!(one_line("abcde", 5), "abcde");
    let mut long = approval(1, true);
    long.detail = format!("POST {}\nsecond line", "x".repeat(200));
    long.client = Some(format!("bot\n{}", "y".repeat(80)));
    let overview = overview(vec![long]);
    let model = Model::new(view(Some(&overview.status), Some(&overview)));
    let Item::Submenu { label, items, .. } = &model.menu[0] else {
        panic!();
    };
    assert_eq!(label.chars().count(), 60);
    assert!(!label.contains('\n'));
    let Item::Text(detail) = &items[0] else {
        panic!()
    };
    assert_eq!(detail.chars().count(), 100);
    assert!(detail.ends_with('…'));
}

/// The countdown changes every second; the menu around it does not, so the
/// tray updates the text in place instead of replacing a menu the user may
/// have open.
#[test]
fn a_countdown_does_not_change_the_menus_shape() {
    let shown = overview(vec![approval(1, true)]);
    let mut later = shown.clone();
    later.approvals[0].expires_in_secs = 41;
    let a = Model::new(view(Some(&shown.status), Some(&shown)));
    let b = Model::new(view(Some(&later.status), Some(&later)));
    assert_ne!(a.menu, b.menu);
    assert!(same_shape(&a.menu, &b.menu));

    let mut narrower = shown.clone();
    narrower.approvals[0].can_grant = false;
    let c = Model::new(view(Some(&narrower.status), Some(&narrower)));
    assert!(!same_shape(&a.menu, &c.menu), "an answer went away");

    let mut other = shown.clone();
    other.approvals[0].id = 2;
    let d = Model::new(view(Some(&other.status), Some(&other)));
    assert!(!same_shape(&a.menu, &d.menu), "another request");

    let more = overview(vec![approval(1, true), approval(2, true)]);
    let e = Model::new(view(Some(&more.status), Some(&more)));
    assert!(!same_shape(&a.menu, &e.menu), "one more request");
}

/// Menus read a single `&` as a keyboard shortcut marker and drop it, so
/// agent text has each `&` doubled to show as typed.
#[test]
fn an_ampersand_in_agent_text_survives_the_menu() {
    assert_eq!(one_line("GET /a?x=1&y=2", 60), "GET /a?x=1&&y=2");
    assert_eq!(one_line("abcd&fgh", 5), "abcd…", "cut before doubling");
    let mut asking = approval(1, true);
    asking.client = Some("me & co".into());
    asking.detail = "make && deploy".into();
    let overview = overview(vec![asking]);
    let model = Model::new(view(Some(&overview.status), Some(&overview)));
    let Item::Submenu { label, items, .. } = &model.menu[0] else {
        panic!();
    };
    assert!(label.starts_with("me && co · "), "{label}");
    assert_eq!(items[0], Item::Text("make &&&& deploy".into()));
}

/// Carries out `edits` on a copy of `shown`, checking that every kept item
/// is the same item as the one it stands for.
fn apply(shown: &[Item], new: &[Item], edits: &[Edit]) -> Vec<Item> {
    let mut menu = shown.to_vec();
    for edit in edits {
        match *edit {
            Edit::Keep { at, index } => {
                match (&menu[at], &new[index]) {
                    (Item::Submenu { id: a, .. }, Item::Submenu { id: b, .. }) => assert_eq!(a, b),
                    (Item::Action { action: a, .. }, Item::Action { action: b, .. })
                    | (Item::Check { action: a, .. }, Item::Check { action: b, .. }) => {
                        assert_eq!(a, b)
                    }
                    (Item::Text(a), Item::Text(b)) => assert_eq!(a, b),
                    (Item::Separator, Item::Separator) => {}
                    (a, b) => panic!("kept {a:?} as {b:?}"),
                }
                menu[at] = new[index].clone();
            }
            Edit::Insert { at, index } => menu.insert(at, new[index].clone()),
            Edit::Remove { at } => {
                menu.remove(at);
            }
        }
    }
    menu
}

fn removed_ids(shown: &[Item], edits: &[Edit]) -> Vec<String> {
    let mut menu = shown.to_vec();
    let mut gone = Vec::new();
    for edit in edits {
        match *edit {
            Edit::Remove { at } => {
                if let Item::Submenu { id, .. } = menu.remove(at) {
                    gone.push(id);
                }
            }
            Edit::Insert { at, .. } => menu.insert(at, Item::Separator),
            Edit::Keep { .. } => {}
        }
    }
    gone
}

/// The tray changes the menu in place, so a request the user may have open
/// is never taken out and put back when others come or go: on Windows a
/// click on an item that was taken out is lost.
#[test]
fn requests_that_stay_are_kept_when_the_menu_changes() {
    let menu = |approvals: Vec<Approval>| {
        let overview = overview(approvals);
        Model::new(view(Some(&overview.status), Some(&overview))).menu
    };
    let one = menu(vec![approval(1, true)]);
    let two = menu(vec![approval(1, true), approval(2, true)]);
    let later = menu(vec![approval(2, true)]);

    let arrived = edits(&one, &two);
    assert_eq!(apply(&one, &two, &arrived), two);
    assert!(
        arrived.contains(&Edit::Keep { at: 0, index: 0 }),
        "{arrived:?}"
    );
    assert_eq!(removed_ids(&one, &arrived), Vec::<String>::new());

    let answered = edits(&two, &later);
    assert_eq!(apply(&two, &later, &answered), later);
    assert_eq!(removed_ids(&two, &answered), ["request:1"]);

    let mut ticked = two.clone();
    if let Item::Submenu { items, .. } = &mut ticked[0] {
        items[1] = Item::Text("Expires in 41s".into());
    }
    let tick = edits(&two, &ticked);
    assert!(
        tick.iter().all(|e| matches!(e, Edit::Keep { .. })),
        "{tick:?}"
    );
    assert_eq!(apply(&two, &ticked, &tick), ticked);
}

#[test]
fn any_menu_becomes_any_other() {
    let locked = status(true, 0);
    let mut fresh = status(true, 0);
    fresh.vault_exists = false;
    let busy = overview(vec![approval(1, true), approval(2, false)]);
    let mut asked = overview(Vec::new());
    asked.handle_requests = vec![RequestedHandle {
        id: 1,
        client: None,
        request: serde_json::from_str(r#"{"name":"github","kind":"http"}"#).unwrap(),
    }];
    let mut logged = view(Some(&locked), None);
    logged.login = true;
    let menus = [
        Model::new(view(None, None)).menu,
        Model::new(view(Some(&fresh), None)).menu,
        Model::new(view(Some(&locked), None)).menu,
        Model::new(logged).menu,
        Model::new(view(Some(&busy.status), Some(&busy))).menu,
        Model::new(view(Some(&asked.status), Some(&asked))).menu,
        Vec::new(),
    ];
    for a in &menus {
        for b in &menus {
            assert_eq!(&apply(a, b, &edits(a, b)), b, "{a:?} -> {b:?}");
        }
    }
}

#[test]
fn a_request_menu_shows_header_names_and_the_body() {
    let mut post = approval(7, true);
    post.headers = Some("Content-Type, X-Title".into());
    post.body = Some("15 bytes: {\"model\": \"x\"}".into());
    let overview = overview(vec![post]);
    let model = Model::new(view(Some(&overview.status), Some(&overview)));
    let Item::Submenu { items, .. } = &model.menu[0] else {
        panic!("{:?}", model.menu[0]);
    };
    assert_eq!(
        labels(&items[..5]),
        [
            "(GET https://openrouter.ai/api/v1/models?page=7)",
            "(headers Content-Type, X-Title)",
            "(body 15 bytes: {\"model\": \"x\"})",
            "(Allow for this session covers GET requests to https://openrouter.ai)",
            "(Expires in 42s)",
        ]
    );
}

#[test]
fn a_long_session_scope_is_cut_in_the_middle() {
    let mut long = approval(7, true);
    let host = format!("https://{}.example.com:8443", "a".repeat(80));
    long.session_scope = Some(format!("POST requests to {host}"));
    let overview = overview(vec![long]);
    let model = Model::new(view(Some(&overview.status), Some(&overview)));
    let Item::Submenu { items, .. } = &model.menu[0] else {
        panic!("{:?}", model.menu[0]);
    };
    let Item::Text(line) = &items[1] else {
        panic!("{:?}", items[1]);
    };
    assert_eq!(line.chars().count(), 100, "{line}");
    assert!(
        line.starts_with("Allow for this session covers POST"),
        "{line}"
    );
    assert!(line.ends_with("a.example.com:8443"), "{line}");
    assert!(line.contains('…'), "{line}");
}

#[test]
fn a_request_from_an_older_daemon_says_the_grant_covers_the_handle() {
    let mut older = approval(7, true);
    older.session_scope = None;
    let overview = overview(vec![older]);
    let model = Model::new(view(Some(&overview.status), Some(&overview)));
    let Item::Submenu { items, .. } = &model.menu[0] else {
        panic!("{:?}", model.menu[0]);
    };
    assert_eq!(
        labels(&items[1..2]),
        ["(Allow for this session covers any use of the handle (older kv daemon))"]
    );
}
