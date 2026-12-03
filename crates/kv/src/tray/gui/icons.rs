//! kv's icons: the Lucide glyphs kv 1.9's page drew (`assets/icons`, ISC
//! license in `assets/icons/LICENSE`), embedded in the binary and drawn in
//! the text colour through gpui-component's `Icon`. kv's logo is here too.
//!
//! `Assets` is the app's asset source: kv's own files, and gpui-kit's icon
//! bundle for the icons gpui-component's widgets draw. Nothing is loaded
//! from anywhere else.

use std::borrow::Cow;

use gpui::{AssetSource, Result, SharedString};
use gpui_component::IconNamed;

/// One of kv's icons.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum KvIcon {
    AppWindow,
    ArrowRight,
    ArrowUpRight,
    Bell,
    Bot,
    Check,
    ChevronRight,
    CircleAlert,
    CircleCheck,
    CircleX,
    Clock,
    Copy,
    Database,
    Download,
    Ellipsis,
    Eye,
    File,
    FileUp,
    Fingerprint,
    Folder,
    Globe,
    Hourglass,
    House,
    Inbox,
    Info,
    KeyRound,
    Keyboard,
    Layers,
    Lock,
    LockOpen,
    LogOut,
    Monitor,
    Moon,
    Pencil,
    Plus,
    Power,
    ScrollText,
    Search,
    Send,
    Settings,
    Share2,
    ShieldCheck,
    ShieldX,
    SlidersHorizontal,
    Sparkles,
    Sun,
    Terminal,
    Trash2,
    TriangleAlert,
    User,
    UserRound,
    X,
}

impl KvIcon {
    pub const ALL: [KvIcon; 52] = [
        KvIcon::AppWindow,
        KvIcon::ArrowRight,
        KvIcon::ArrowUpRight,
        KvIcon::Bell,
        KvIcon::Bot,
        KvIcon::Check,
        KvIcon::ChevronRight,
        KvIcon::CircleAlert,
        KvIcon::CircleCheck,
        KvIcon::CircleX,
        KvIcon::Clock,
        KvIcon::Copy,
        KvIcon::Database,
        KvIcon::Download,
        KvIcon::Ellipsis,
        KvIcon::Eye,
        KvIcon::File,
        KvIcon::FileUp,
        KvIcon::Fingerprint,
        KvIcon::Folder,
        KvIcon::Globe,
        KvIcon::Hourglass,
        KvIcon::House,
        KvIcon::Inbox,
        KvIcon::Info,
        KvIcon::KeyRound,
        KvIcon::Keyboard,
        KvIcon::Layers,
        KvIcon::Lock,
        KvIcon::LockOpen,
        KvIcon::LogOut,
        KvIcon::Monitor,
        KvIcon::Moon,
        KvIcon::Pencil,
        KvIcon::Plus,
        KvIcon::Power,
        KvIcon::ScrollText,
        KvIcon::Search,
        KvIcon::Send,
        KvIcon::Settings,
        KvIcon::Share2,
        KvIcon::ShieldCheck,
        KvIcon::ShieldX,
        KvIcon::SlidersHorizontal,
        KvIcon::Sparkles,
        KvIcon::Sun,
        KvIcon::Terminal,
        KvIcon::Trash2,
        KvIcon::TriangleAlert,
        KvIcon::User,
        KvIcon::UserRound,
        KvIcon::X,
    ];

    /// Its name, as kv 1.9's page called it (`i-<name>`).
    pub fn name(self) -> &'static str {
        match self {
            KvIcon::AppWindow => "app-window",
            KvIcon::ArrowRight => "arrow-right",
            KvIcon::ArrowUpRight => "arrow-up-right",
            KvIcon::Bell => "bell",
            KvIcon::Bot => "bot",
            KvIcon::Check => "check",
            KvIcon::ChevronRight => "chevron-right",
            KvIcon::CircleAlert => "circle-alert",
            KvIcon::CircleCheck => "circle-check",
            KvIcon::CircleX => "circle-x",
            KvIcon::Clock => "clock",
            KvIcon::Copy => "copy",
            KvIcon::Database => "database",
            KvIcon::Download => "download",
            KvIcon::Ellipsis => "ellipsis",
            KvIcon::Eye => "eye",
            KvIcon::File => "file",
            KvIcon::FileUp => "file-up",
            KvIcon::Fingerprint => "fingerprint",
            KvIcon::Folder => "folder",
            KvIcon::Globe => "globe",
            KvIcon::Hourglass => "hourglass",
            KvIcon::House => "house",
            KvIcon::Inbox => "inbox",
            KvIcon::Info => "info",
            KvIcon::KeyRound => "key-round",
            KvIcon::Keyboard => "keyboard",
            KvIcon::Layers => "layers",
            KvIcon::Lock => "lock",
            KvIcon::LockOpen => "lock-open",
            KvIcon::LogOut => "log-out",
            KvIcon::Monitor => "monitor",
            KvIcon::Moon => "moon",
            KvIcon::Pencil => "pencil",
            KvIcon::Plus => "plus",
            KvIcon::Power => "power",
            KvIcon::ScrollText => "scroll-text",
            KvIcon::Search => "search",
            KvIcon::Send => "send",
            KvIcon::Settings => "settings",
            KvIcon::Share2 => "share-2",
            KvIcon::ShieldCheck => "shield-check",
            KvIcon::ShieldX => "shield-x",
            KvIcon::SlidersHorizontal => "sliders-horizontal",
            KvIcon::Sparkles => "sparkles",
            KvIcon::Sun => "sun",
            KvIcon::Terminal => "terminal",
            KvIcon::Trash2 => "trash-2",
            KvIcon::TriangleAlert => "triangle-alert",
            KvIcon::User => "user",
            KvIcon::UserRound => "user-round",
            KvIcon::X => "x",
        }
    }
}

impl IconNamed for KvIcon {
    fn path(self) -> SharedString {
        format!("kv/icons/{}.svg", self.name()).into()
    }
}

/// kv's logo, in colour: drawn as an image, not as an icon.
pub const LOGO: &str = "kv/logo.svg";
/// The waiting spinner's track and its turning arc.
pub const RING: &str = "kv/ring.svg";
pub const ARC: &str = "kv/arc.svg";

/// kv's files by path.
const FILES: &[(&str, &[u8])] = &[
    ("kv/logo.svg", include_bytes!("../../../assets/logo.svg")),
    ("kv/ring.svg", include_bytes!("../../../assets/ring.svg")),
    ("kv/arc.svg", include_bytes!("../../../assets/arc.svg")),
    (
        "kv/icons/app-window.svg",
        include_bytes!("../../../assets/icons/app-window.svg"),
    ),
    (
        "kv/icons/arrow-right.svg",
        include_bytes!("../../../assets/icons/arrow-right.svg"),
    ),
    (
        "kv/icons/arrow-up-right.svg",
        include_bytes!("../../../assets/icons/arrow-up-right.svg"),
    ),
    (
        "kv/icons/bell.svg",
        include_bytes!("../../../assets/icons/bell.svg"),
    ),
    (
        "kv/icons/bot.svg",
        include_bytes!("../../../assets/icons/bot.svg"),
    ),
    (
        "kv/icons/check.svg",
        include_bytes!("../../../assets/icons/check.svg"),
    ),
    (
        "kv/icons/chevron-right.svg",
        include_bytes!("../../../assets/icons/chevron-right.svg"),
    ),
    (
        "kv/icons/circle-alert.svg",
        include_bytes!("../../../assets/icons/circle-alert.svg"),
    ),
    (
        "kv/icons/circle-check.svg",
        include_bytes!("../../../assets/icons/circle-check.svg"),
    ),
    (
        "kv/icons/circle-x.svg",
        include_bytes!("../../../assets/icons/circle-x.svg"),
    ),
    (
        "kv/icons/clock.svg",
        include_bytes!("../../../assets/icons/clock.svg"),
    ),
    (
        "kv/icons/copy.svg",
        include_bytes!("../../../assets/icons/copy.svg"),
    ),
    (
        "kv/icons/database.svg",
        include_bytes!("../../../assets/icons/database.svg"),
    ),
    (
        "kv/icons/download.svg",
        include_bytes!("../../../assets/icons/download.svg"),
    ),
    (
        "kv/icons/ellipsis.svg",
        include_bytes!("../../../assets/icons/ellipsis.svg"),
    ),
    (
        "kv/icons/eye.svg",
        include_bytes!("../../../assets/icons/eye.svg"),
    ),
    (
        "kv/icons/file.svg",
        include_bytes!("../../../assets/icons/file.svg"),
    ),
    (
        "kv/icons/file-up.svg",
        include_bytes!("../../../assets/icons/file-up.svg"),
    ),
    (
        "kv/icons/fingerprint.svg",
        include_bytes!("../../../assets/icons/fingerprint.svg"),
    ),
    (
        "kv/icons/folder.svg",
        include_bytes!("../../../assets/icons/folder.svg"),
    ),
    (
        "kv/icons/globe.svg",
        include_bytes!("../../../assets/icons/globe.svg"),
    ),
    (
        "kv/icons/hourglass.svg",
        include_bytes!("../../../assets/icons/hourglass.svg"),
    ),
    (
        "kv/icons/house.svg",
        include_bytes!("../../../assets/icons/house.svg"),
    ),
    (
        "kv/icons/inbox.svg",
        include_bytes!("../../../assets/icons/inbox.svg"),
    ),
    (
        "kv/icons/info.svg",
        include_bytes!("../../../assets/icons/info.svg"),
    ),
    (
        "kv/icons/key-round.svg",
        include_bytes!("../../../assets/icons/key-round.svg"),
    ),
    (
        "kv/icons/keyboard.svg",
        include_bytes!("../../../assets/icons/keyboard.svg"),
    ),
    (
        "kv/icons/layers.svg",
        include_bytes!("../../../assets/icons/layers.svg"),
    ),
    (
        "kv/icons/lock.svg",
        include_bytes!("../../../assets/icons/lock.svg"),
    ),
    (
        "kv/icons/lock-open.svg",
        include_bytes!("../../../assets/icons/lock-open.svg"),
    ),
    (
        "kv/icons/log-out.svg",
        include_bytes!("../../../assets/icons/log-out.svg"),
    ),
    (
        "kv/icons/monitor.svg",
        include_bytes!("../../../assets/icons/monitor.svg"),
    ),
    (
        "kv/icons/moon.svg",
        include_bytes!("../../../assets/icons/moon.svg"),
    ),
    (
        "kv/icons/pencil.svg",
        include_bytes!("../../../assets/icons/pencil.svg"),
    ),
    (
        "kv/icons/plus.svg",
        include_bytes!("../../../assets/icons/plus.svg"),
    ),
    (
        "kv/icons/power.svg",
        include_bytes!("../../../assets/icons/power.svg"),
    ),
    (
        "kv/icons/scroll-text.svg",
        include_bytes!("../../../assets/icons/scroll-text.svg"),
    ),
    (
        "kv/icons/search.svg",
        include_bytes!("../../../assets/icons/search.svg"),
    ),
    (
        "kv/icons/send.svg",
        include_bytes!("../../../assets/icons/send.svg"),
    ),
    (
        "kv/icons/settings.svg",
        include_bytes!("../../../assets/icons/settings.svg"),
    ),
    (
        "kv/icons/share-2.svg",
        include_bytes!("../../../assets/icons/share-2.svg"),
    ),
    (
        "kv/icons/shield-check.svg",
        include_bytes!("../../../assets/icons/shield-check.svg"),
    ),
    (
        "kv/icons/shield-x.svg",
        include_bytes!("../../../assets/icons/shield-x.svg"),
    ),
    (
        "kv/icons/sliders-horizontal.svg",
        include_bytes!("../../../assets/icons/sliders-horizontal.svg"),
    ),
    (
        "kv/icons/sparkles.svg",
        include_bytes!("../../../assets/icons/sparkles.svg"),
    ),
    (
        "kv/icons/sun.svg",
        include_bytes!("../../../assets/icons/sun.svg"),
    ),
    (
        "kv/icons/terminal.svg",
        include_bytes!("../../../assets/icons/terminal.svg"),
    ),
    (
        "kv/icons/trash-2.svg",
        include_bytes!("../../../assets/icons/trash-2.svg"),
    ),
    (
        "kv/icons/triangle-alert.svg",
        include_bytes!("../../../assets/icons/triangle-alert.svg"),
    ),
    (
        "kv/icons/user.svg",
        include_bytes!("../../../assets/icons/user.svg"),
    ),
    (
        "kv/icons/user-round.svg",
        include_bytes!("../../../assets/icons/user-round.svg"),
    ),
    (
        "kv/icons/x.svg",
        include_bytes!("../../../assets/icons/x.svg"),
    ),
];

/// kv's asset source.
pub struct Assets;

impl AssetSource for Assets {
    fn load(&self, path: &str) -> Result<Option<Cow<'static, [u8]>>> {
        if path.starts_with("kv/") {
            return Ok(FILES
                .iter()
                .find(|(name, _)| *name == path)
                .map(|(_, data)| Cow::Borrowed(*data)));
        }
        gpui_kit_assets::Assets.load(path)
    }

    fn list(&self, path: &str) -> Result<Vec<SharedString>> {
        let mut listed: Vec<SharedString> = FILES
            .iter()
            .filter(|(name, _)| name.starts_with(path))
            .map(|(name, _)| SharedString::from(*name))
            .collect();
        listed.extend(gpui_kit_assets::Assets.list(path)?);
        Ok(listed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_icon_has_its_file_and_every_file_its_icon() {
        for icon in KvIcon::ALL {
            let data = Assets
                .load(&icon.path())
                .unwrap()
                .unwrap_or_else(|| panic!("{}", icon.name()));
            assert!(data.starts_with(b"<svg"), "{}", icon.name());
        }
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/assets/icons");
        let on_disk = std::fs::read_dir(dir)
            .unwrap()
            .filter_map(|entry| entry.unwrap().file_name().into_string().ok())
            .filter(|name| name.ends_with(".svg"))
            .count();
        assert_eq!(on_disk, KvIcon::ALL.len());
    }

    #[test]
    fn the_icons_are_the_pages() {
        // kv 1.9's page. It goes in kv 2.0's last step; the icons stay.
        let css = include_str!("fixtures/app-1.9.css");
        let mut page: Vec<&str> = css
            .lines()
            .filter_map(|line| line.strip_prefix(".i-"))
            .filter_map(|line| line.split_once(' ').map(|(name, _)| name))
            .collect();
        page.sort_unstable();
        let mut ours: Vec<&str> = KvIcon::ALL.iter().map(|icon| icon.name()).collect();
        ours.sort_unstable();
        assert_eq!(page, ours);
    }

    #[test]
    fn the_logo_loads_and_an_unknown_kv_file_is_none() {
        for path in [LOGO, RING, ARC] {
            assert!(Assets.load(path).unwrap().is_some(), "{path}");
        }
        assert!(Assets.load("kv/icons/nothing.svg").unwrap().is_none());
    }

    #[test]
    fn gpui_components_own_icons_come_from_gpui_kit() {
        let path = gpui_kit_assets::IconName::Check.path();
        assert!(Assets.load(&path).unwrap().is_some(), "{path}");
    }
}
