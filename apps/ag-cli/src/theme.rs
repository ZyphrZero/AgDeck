use ratatui::style::Color as RColor;
use ratatui::symbols::border;
use ratatui::widgets::Borders;
use std::io::IsTerminal;
use std::sync::OnceLock;
use std::time::Duration;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UiStyle {
    Rounded,
    Bento,
    Editorial,
    Hud,
    Studio,
    Atelier,
    Heavy,
    Ascii,
}

impl UiStyle {
    pub const ALL: [Self; 8] = [
        Self::Rounded,
        Self::Bento,
        Self::Editorial,
        Self::Hud,
        Self::Studio,
        Self::Atelier,
        Self::Heavy,
        Self::Ascii,
    ];

    pub const fn id(self) -> &'static str {
        match self {
            Self::Rounded => "rounded",
            Self::Bento => "bento",
            Self::Editorial => "editorial",
            Self::Hud => "hud",
            Self::Studio => "studio",
            Self::Atelier => "atelier",
            Self::Heavy => "heavy",
            Self::Ascii => "ascii",
        }
    }

    pub const fn name_key(self) -> &'static str {
        match self {
            Self::Rounded => "style.rounded.name",
            Self::Bento => "style.bento.name",
            Self::Editorial => "style.editorial.name",
            Self::Hud => "style.hud.name",
            Self::Studio => "style.studio.name",
            Self::Atelier => "style.atelier.name",
            Self::Heavy => "style.heavy.name",
            Self::Ascii => "style.ascii.name",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|s| s.id().eq_ignore_ascii_case(raw.trim()))
    }

    pub fn border_set(self) -> border::Set<'static> {
        match self {
            Self::Rounded => border::ROUNDED,
            Self::Bento => border::ROUNDED,
            Self::Editorial => border::PLAIN,
            Self::Hud => border::DOUBLE,
            Self::Studio => border::ONE_EIGHTH_TALL,
            Self::Atelier => border::PLAIN,
            Self::Heavy => border::THICK,
            Self::Ascii => border::Set {
                top_left: "+",
                top_right: "+",
                bottom_left: "+",
                bottom_right: "+",
                vertical_left: "|",
                vertical_right: "|",
                horizontal_top: "-",
                horizontal_bottom: "-",
            },
        }
    }

    pub fn card_borders(self) -> Borders {
        match self {
            Self::Editorial => Borders::TOP | Borders::BOTTOM,
            Self::Studio => Borders::TOP | Borders::LEFT | Borders::RIGHT,
            _ => Borders::ALL,
        }
    }

    pub fn format_title(self, title: &str) -> String {
        match self {
            Self::Hud => format!(" [ {title} ] "),
            Self::Bento => format!(" ◈ {title} "),
            Self::Atelier => format!(" ▎{title} "),
            Self::Ascii => format!(" [{title}] "),
            _ => format!(" {title} "),
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Palette {
    pub canvas: RColor,
    pub sidebar: RColor,
    pub surface: RColor,
    pub surface_alt: RColor,
    pub selection: RColor,
    pub selection_fg: RColor,
    pub border: RColor,
    pub border_focus: RColor,
    pub text1: RColor,
    pub text2: RColor,
    pub text3: RColor,
    pub accent: RColor,
    pub accent2: RColor,
    pub on_accent: RColor,
    pub info: RColor,
    pub success: RColor,
    pub warning: RColor,
    pub danger: RColor,
}

const fn rgb(hex: u32) -> RColor {
    RColor::Rgb(
        ((hex >> 16) & 0xFF) as u8,
        ((hex >> 8) & 0xFF) as u8,
        (hex & 0xFF) as u8,
    )
}

pub const OBSIDIAN: Palette = Palette {
    canvas: rgb(0x0d1117),
    sidebar: rgb(0x121821),
    surface: rgb(0x161e2a),
    surface_alt: rgb(0x1e293b),
    selection: rgb(0x18313a),
    selection_fg: rgb(0x5eead4),
    border: rgb(0x2b394d),
    border_focus: rgb(0x5eead4),
    text1: rgb(0xedf2f7),
    text2: rgb(0xa3b3c6),
    text3: rgb(0x73869c),
    accent: rgb(0x5eead4),
    accent2: rgb(0x7dd3fc),
    on_accent: rgb(0x091318),
    info: rgb(0x7dd3fc),
    success: rgb(0x4ade80),
    warning: rgb(0xfbbf24),
    danger: rgb(0xfb7185),
};

pub const DAYLIGHT: Palette = Palette {
    canvas: rgb(0xf1f5f9),
    sidebar: rgb(0xe8eef5),
    surface: rgb(0xffffff),
    surface_alt: rgb(0xe6ecf3),
    selection: rgb(0xd6f3ee),
    selection_fg: rgb(0x0b665f),
    border: rgb(0xcbd5e1),
    border_focus: rgb(0x0b665f),
    text1: rgb(0x0f172a),
    text2: rgb(0x334155),
    text3: rgb(0x52637a),
    accent: rgb(0x0b665f),
    accent2: rgb(0x035c8e),
    on_accent: rgb(0xffffff),
    info: rgb(0x035c8e),
    success: rgb(0x146c35),
    warning: rgb(0x8f5200),
    danger: rgb(0xb81038),
};

pub const TOKYO_NIGHT: Palette = Palette {
    canvas: rgb(0x16161e),
    sidebar: rgb(0x1a1b26),
    surface: rgb(0x1f2335),
    surface_alt: rgb(0x292e42),
    selection: rgb(0x283457),
    selection_fg: rgb(0x7aa2f7),
    border: rgb(0x3b4261),
    border_focus: rgb(0x7aa2f7),
    text1: rgb(0xe4eafd),
    text2: rgb(0xa9b1d6),
    text3: rgb(0x7c86b0),
    accent: rgb(0x7aa2f7),
    accent2: rgb(0xbb9af7),
    on_accent: rgb(0x121521),
    info: rgb(0x7dcfff),
    success: rgb(0x9ece6a),
    warning: rgb(0xe0af68),
    danger: rgb(0xf7768e),
};

pub const CATPPUCCIN: Palette = Palette {
    canvas: rgb(0x181825),
    sidebar: rgb(0x1e1e2e),
    surface: rgb(0x24273a),
    surface_alt: rgb(0x313244),
    selection: rgb(0x2a3d49),
    selection_fg: rgb(0x94e2d5),
    border: rgb(0x45475a),
    border_focus: rgb(0x94e2d5),
    text1: rgb(0xcdd6f4),
    text2: rgb(0xbac2de),
    text3: rgb(0x8890ae),
    accent: rgb(0x94e2d5),
    accent2: rgb(0xcba6f7),
    on_accent: rgb(0x11111b),
    info: rgb(0x89dceb),
    success: rgb(0xa6e3a1),
    warning: rgb(0xf9e2af),
    danger: rgb(0xf38ba8),
};

pub const ROSE_PINE: Palette = Palette {
    canvas: rgb(0x191724),
    sidebar: rgb(0x1f1d2e),
    surface: rgb(0x26233a),
    surface_alt: rgb(0x312d4a),
    selection: rgb(0x3d3048),
    selection_fg: rgb(0xebbcba),
    border: rgb(0x44415a),
    border_focus: rgb(0xebbcba),
    text1: rgb(0xe0def4),
    text2: rgb(0xb5b0cc),
    text3: rgb(0x908caa),
    accent: rgb(0xebbcba),
    accent2: rgb(0x9ccfd8),
    on_accent: rgb(0x191724),
    info: rgb(0x9ccfd8),
    success: rgb(0x95d5b2),
    warning: rgb(0xf6c177),
    danger: rgb(0xf27c9d),
};

pub const HIGH_CONTRAST: Palette = Palette {
    canvas: rgb(0x000000),
    sidebar: rgb(0x080808),
    surface: rgb(0x0f0f0f),
    surface_alt: rgb(0x1e1e1e),
    selection: rgb(0xffd400),
    // Pure black foreground on #ffd400 yellow selection guarantees AAA contrast (15:1).
    selection_fg: rgb(0x000000),
    border: rgb(0xd8d8d8),
    border_focus: rgb(0xffd400),
    text1: rgb(0xffffff),
    text2: rgb(0xe5e5e5),
    text3: rgb(0xbdbdbd),
    accent: rgb(0xffd400),
    accent2: rgb(0x6cc7ff),
    on_accent: rgb(0x000000),
    info: rgb(0x6cc7ff),
    success: rgb(0x00ff66),
    warning: rgb(0xffb020),
    danger: rgb(0xff6b6b),
};

pub const PLAIN: Palette = Palette {
    canvas: RColor::Reset,
    sidebar: RColor::Reset,
    surface: RColor::Reset,
    surface_alt: RColor::Reset,
    selection: RColor::DarkGray,
    selection_fg: RColor::White,
    border: RColor::Gray,
    border_focus: RColor::White,
    text1: RColor::Reset,
    text2: RColor::Gray,
    text3: RColor::DarkGray,
    accent: RColor::Cyan,
    accent2: RColor::Blue,
    on_accent: RColor::Black,
    info: RColor::Cyan,
    success: RColor::Green,
    warning: RColor::Yellow,
    danger: RColor::Red,
};

pub const THEME_IDS: [&str; 8] = [
    "auto",
    "obsidian",
    "daylight",
    "tokyo-night",
    "catppuccin",
    "rose-pine",
    "high-contrast",
    "plain",
];

fn detect_terminal_is_light() -> bool {
    static DETECTED: OnceLock<bool> = OnceLock::new();
    *DETECTED.get_or_init(|| {
        if !std::io::stdout().is_terminal() || !std::io::stdin().is_terminal() {
            return false;
        }
        let mut opts = terminal_colorsaurus::QueryOptions::default();
        opts.timeout = Duration::from_millis(120);
        matches!(
            terminal_colorsaurus::theme_mode(opts),
            Ok(terminal_colorsaurus::ThemeMode::Light)
        )
    })
}

/// Prime OSC 11 terminal light/dark detection BEFORE enabling raw mode so crossterm's event reader
/// never races with terminal query responses.
pub fn prime_terminal_theme_detection() {
    let _ = detect_terminal_is_light();
}

#[derive(Clone, Debug)]
pub struct ResolvedTheme {
    pub theme_id: String,
    pub style: UiStyle,
    pub palette: Palette,
}

impl ResolvedTheme {
    pub fn resolve(theme_id: &str, style_id: &str, transparent_bg: bool) -> Self {
        let tid = theme_id.trim().to_ascii_lowercase();
        let (mut palette, default_style) = match tid.as_str() {
            "daylight" => (DAYLIGHT, UiStyle::Editorial),
            "tokyo-night" => (TOKYO_NIGHT, UiStyle::Hud),
            "catppuccin" => (CATPPUCCIN, UiStyle::Studio),
            "rose-pine" => (ROSE_PINE, UiStyle::Atelier),
            "high-contrast" => (HIGH_CONTRAST, UiStyle::Heavy),
            "plain" => (PLAIN, UiStyle::Ascii),
            "auto" => {
                if detect_terminal_is_light() {
                    (DAYLIGHT, UiStyle::Rounded)
                } else {
                    (OBSIDIAN, UiStyle::Rounded)
                }
            }
            _ => (OBSIDIAN, UiStyle::Bento),
        };
        let style = if style_id.eq_ignore_ascii_case("auto") {
            default_style
        } else {
            UiStyle::parse(style_id).unwrap_or(default_style)
        };
        if transparent_bg || style == UiStyle::Ascii {
            palette.canvas = RColor::Reset;
            palette.sidebar = RColor::Reset;
            palette.surface = RColor::Reset;
            palette.surface_alt = RColor::Reset;
        }
        Self {
            theme_id: if THEME_IDS.contains(&tid.as_str()) {
                tid
            } else {
                "obsidian".into()
            },
            style,
            palette,
        }
    }
}
