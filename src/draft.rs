use super::prompt_input;
use anyhow::{Context, Result, ensure};
use console::{measure_text_width, truncate_str};
use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use kee::{
    config::{self, Config, Scope},
    input, read,
    ui::{self, Frame},
    vault::{self, Draft},
};
use std::{
    io::{self, IsTerminal},
    path::PathBuf,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

const FIELDS: [&str; 5] = [
    "Name → Title",
    "Username → UserName",
    "URL",
    "Entry password → Password",
    "Notes → Notes",
];

pub struct Alias {
    pub scope: Scope,
    pub path: PathBuf,
    pub name: String,
    pub source: read::BindSource,
}

#[derive(Clone, Copy)]
enum Action {
    Save,
    Files,
    Attribute,
    Notes,
    EditAttribute,
    RemoveAttribute,
    RemoveFile,
}

impl Action {
    fn label(self) -> &'static str {
        match self {
            Self::Save => "Save entry",
            Self::Files => "F · Add files",
            Self::Attribute => "A · Add attribute",
            Self::Notes => "N · Notes",
            Self::EditAttribute => "Edit attribute",
            Self::RemoveAttribute => "Remove attribute",
            Self::RemoveFile => "Remove file",
        }
    }
}

#[derive(Clone, Copy)]
enum Focus {
    Field(usize),
    Action(usize),
}

fn fields(draft: &Draft) -> [&str; 5] {
    [
        &draft.title,
        &draft.username,
        &draft.url,
        &draft.password,
        &draft.notes,
    ]
}

fn field(draft: &mut Draft, index: usize) -> &mut String {
    match index {
        0 => &mut draft.title,
        1 => &mut draft.username,
        2 => &mut draft.url,
        3 => &mut draft.password,
        _ => &mut draft.notes,
    }
}

fn actions(draft: &Draft) -> Vec<Action> {
    use Action::*;
    let mut list = vec![Save, Files, Attribute, Notes];
    if !draft.attributes.is_empty() {
        list.extend([EditAttribute, RemoveAttribute]);
    }
    if !draft.attachments.is_empty() {
        list.push(RemoveFile);
    }
    list
}

struct Editor {
    focus: Focus,
    cursor: usize,
}

impl Editor {
    fn focus(&mut self, draft: &Draft, focus: Focus) {
        self.focus = focus;
        if let Focus::Field(index) = focus {
            self.cursor = fields(draft)[index].len();
        }
    }

    fn draw(
        &self,
        frame: &mut Frame,
        header: &[String],
        draft: &Draft,
        actions: &[Action],
        message: Option<&str>,
    ) -> Result<()> {
        let columns = Frame::columns();
        let mut rows = Vec::new();
        let mut focus_row = 0;
        let mut caret = None;
        for (index, (label, value)) in FIELDS.into_iter().zip(fields(draft)).enumerate() {
            let active = matches!(self.focus, Focus::Field(active) if active == index);
            let marker = if active { "›" } else { " " };
            let label_width = if columns >= 55 {
                25
            } else {
                measure_text_width(label)
            };
            let prefix = format!("  {marker} {label:<label_width$} ");
            let prefix_width = measure_text_width(&prefix);
            let available = columns.saturating_sub(prefix_width);
            let (display, position) = if !active && index != 0 {
                let state = if value.is_empty() { "Empty" } else { "Present" };
                (state.into(), 0)
            } else if index == 3 {
                let mask = "*".repeat(value.chars().take(available).count());
                let position = value[..self.cursor]
                    .chars()
                    .take(available.saturating_sub(1))
                    .count();
                (mask, position)
            } else if active {
                let shown = if index == 4 {
                    ui::one_line(value)
                } else {
                    value.to_owned()
                };
                ui::edit_window(&shown, self.cursor.min(shown.len()), available)
            } else {
                (truncate_str(value, available, "…").into_owned(), 0)
            };
            if active {
                focus_row = rows.len();
                caret = Some(prefix_width + position);
            }
            rows.push(prefix + &display);
        }
        if !draft.attributes.is_empty() {
            rows.push("  Protected attributes".into());
            rows.extend(draft.attributes.keys().map(|name| format!("    {name}")));
        }
        if !draft.attachments.is_empty() {
            rows.push("  Files".into());
            rows.extend(
                draft
                    .attachments
                    .iter()
                    .map(|file| format!("    {}", file.name)),
            );
        }
        if !draft.notes.is_empty() {
            rows.push("  Notes · Present".into());
        }
        rows.push(String::new());
        let mut line = "  ".to_owned();
        for (index, action) in actions.iter().enumerate() {
            let active = matches!(self.focus, Focus::Action(active) if active == index);
            let label = if active {
                format!("› {}", action.label())
            } else {
                action.label().into()
            };
            if line.len() > 2 && measure_text_width(&line) + measure_text_width(&label) > columns {
                rows.push(line);
                line = "  ".to_owned();
            }
            if active {
                focus_row = rows.len();
            }
            line.push_str(&label);
            line.push_str("   ");
        }
        rows.push(line);
        let mut footer = Vec::new();
        if let Some(message) = message {
            footer.push(format!("  ! {}", ui::one_line(message)));
        }
        footer.push(match self.focus {
            Focus::Field(_) => "  Enter Save · Tab Fields · Shift+Tab Actions".into(),
            Focus::Action(_) => "  Arrows Move · Enter Select · A/F/N".into(),
        });
        footer.push("  Esc Cancel".into());
        frame.draw(header, &rows, &footer, focus_row, caret)
    }

    fn next_action(
        &mut self,
        header: &[String],
        draft: &mut Draft,
        message: Option<&str>,
    ) -> Result<Action> {
        let actions = actions(draft);
        let mut frame = Frame::open()?;
        let mut notice = message.map(str::to_owned);
        loop {
            self.draw(&mut frame, header, draft, &actions, notice.as_deref())?;
            match event::read()? {
                Event::Key(key) if key.kind != KeyEventKind::Release => {
                    ensure!(!ui::cancel_key(key), "Cancelled; nothing was saved");
                    if key.code == KeyCode::BackTab
                        || key.code == KeyCode::Tab && key.modifiers.contains(KeyModifiers::SHIFT)
                    {
                        self.focus(
                            draft,
                            match self.focus {
                                Focus::Field(0) => Focus::Action(0),
                                Focus::Field(index) => Focus::Field(index - 1),
                                Focus::Action(_) => Focus::Field(FIELDS.len() - 1),
                            },
                        );
                        continue;
                    }
                    if key.code == KeyCode::Tab {
                        self.focus(
                            draft,
                            match self.focus {
                                Focus::Field(index) if index + 1 < FIELDS.len() => {
                                    Focus::Field(index + 1)
                                }
                                Focus::Field(_) => Focus::Action(0),
                                Focus::Action(_) => Focus::Field(0),
                            },
                        );
                        continue;
                    }
                    match self.focus {
                        Focus::Field(index) => {
                            if key.code == KeyCode::Enter {
                                return Ok(Action::Save);
                            }
                            ui::edit_line(field(draft, index), &mut self.cursor, key);
                        }
                        Focus::Action(index) => match key.code {
                            KeyCode::Enter | KeyCode::Char(' ') => return Ok(actions[index]),
                            KeyCode::Left | KeyCode::Up => {
                                self.focus =
                                    Focus::Action((index + actions.len() - 1) % actions.len())
                            }
                            KeyCode::Right | KeyCode::Down => {
                                self.focus = Focus::Action((index + 1) % actions.len())
                            }
                            KeyCode::Char(ch)
                                if !key.modifiers.intersects(
                                    KeyModifiers::CONTROL | KeyModifiers::ALT | KeyModifiers::SUPER,
                                ) =>
                            {
                                match ch.to_ascii_lowercase() {
                                    'a' => return Ok(Action::Attribute),
                                    'f' => return Ok(Action::Files),
                                    'n' => return Ok(Action::Notes),
                                    _ => (),
                                }
                            }
                            _ => (),
                        },
                    }
                }
                Event::Paste(value) => {
                    let value = Zeroizing::new(value);
                    if let Focus::Field(index) = self.focus {
                        if !matches!(index, 3 | 4) && value.chars().any(char::is_control) {
                            notice = Some("Paste one line into this field".into());
                            continue;
                        }
                        field(draft, index).insert_str(self.cursor, &value);
                        self.cursor += value.len();
                    }
                }
                _ => (),
            }
        }
    }
}

fn choose(
    config: &Config,
    title: &str,
    values: impl Iterator<Item = String>,
) -> Result<Option<usize>> {
    let header = [
        format!("  Kee · {title}"),
        format!(
            "  Database · {}",
            ui::one_line(&config.database.to_string_lossy())
        ),
    ];
    let options: Vec<_> = values.collect();
    let labels: Vec<_> = std::iter::once("Back")
        .chain(options.iter().map(String::as_str))
        .collect();
    Ok(ui::pick(&header, &labels, "", "Select", "Back")?.and_then(|index| index.checked_sub(1)))
}

fn edit_action(config: &Config, draft: &mut Draft, action: Action) -> Result<Option<String>> {
    match action {
        Action::Files => {
            ui::screen("Add attachments", &config.database);
            ui::hint("Type paths or drag files · Enter Add · Esc Back");
            if let Some(paths) = prompt_input("Attachments", true)?
                && let Err(error) = input::add_attachments(&mut draft.attachments, &paths)
            {
                return Ok(Some(error.to_string()));
            }
        }
        Action::Attribute => {
            ui::screen("Add additional attribute", &config.database);
            ui::hint("Enter Next · Esc Back");
            let name = loop {
                let Some(name) = prompt_input("Attribute name", false)? else {
                    return Ok(None);
                };
                let name = name.trim();
                if name.is_empty() {
                    return Ok(None);
                }
                if vault::is_attribute_name(name) && !draft.attributes.contains_key(name) {
                    break name.to_owned();
                }
                ui::line("Choose a unique name outside the standard KeePass fields");
            };
            if let Some(value) = prompt_input("Protected value", true)? {
                draft.attributes.insert(name, value);
            }
        }
        Action::Notes => {
            ui::screen("Edit notes", &config.database);
            ui::hint("Enter on an empty field clears notes · Esc Back");
            if let Some(value) = prompt_input("Notes", true)? {
                draft.notes = value;
            }
        }
        Action::EditAttribute => {
            if let Some(index) = choose(
                config,
                "Choose attribute to edit",
                draft.attributes.keys().cloned(),
            )? && let Some((name, current)) = draft.attributes.iter_mut().nth(index)
            {
                ui::line(&format!("Attribute · {name}"));
                if let Some(value) = prompt_input("Protected value", true)? {
                    *current = value;
                }
            }
        }
        Action::RemoveAttribute => {
            if let Some(index) = choose(
                config,
                "Choose attribute to remove",
                draft.attributes.keys().cloned(),
            )? && let Some(name) = draft.attributes.keys().nth(index).cloned()
            {
                draft.attributes.remove(&name);
            }
        }
        Action::RemoveFile => {
            if let Some(index) = choose(
                config,
                "Choose attachment to remove",
                draft.attachments.iter().map(|file| file.name.clone()),
            )? {
                draft.attachments.remove(index);
            }
        }
        Action::Save => (),
    }
    Ok(None)
}

fn wait_for_writer() -> Result<()> {
    if !vault::gui_running()? {
        return Ok(());
    }
    ui::line("Save and quit KeePassXC/KeePassium to continue · Esc Cancel");
    let _raw = ui::RawMode::enter()?;
    loop {
        if event::poll(Duration::from_millis(500))?
            && let Event::Key(key) = event::read()?
            && key.kind != KeyEventKind::Release
        {
            ensure!(!ui::cancel_key(key), "Cancelled; nothing was saved");
        }
        if !vault::gui_running()? {
            return Ok(());
        }
    }
}

pub fn add(config: &Config, trash_originals: bool, alias: Option<Alias>) -> Result<()> {
    ensure!(
        io::stdin().is_terminal() && io::stderr().is_terminal(),
        "kee add needs an interactive Terminal. Secret arguments and piped input are not accepted"
    );
    config.validate()?;
    read::disable_core_dumps()?;
    let database_name = config
        .database
        .file_name()
        .unwrap_or(config.database.as_os_str());
    let mut header = vec![
        "  Kee · Entry draft".into(),
        format!(
            "  {} → _inbox",
            ui::one_line(&database_name.to_string_lossy())
        ),
        format!(
            "  Database · {}",
            ui::one_line(&config.database.to_string_lossy())
        ),
    ];
    if let Some(alias) = &alias {
        header.push(format!(
            "  Bind {} · {}",
            alias.name,
            alias.source.description()
        ));
    }
    if trash_originals {
        header.push("  Move originals to Trash after verified save".into());
    }
    let mut draft = Draft::default();
    let mut editor = Editor {
        focus: Focus::Field(0),
        cursor: 0,
    };
    let mut message = None;
    let binding = loop {
        let action = editor.next_action(&header, &mut draft, message.as_deref())?;
        if let Action::Save = action {
            draft.title = draft.title.trim().into();
            draft.url = draft.url.trim().into();
            let verify = vault::validate_draft(config, &draft).and_then(|()| {
                alias
                    .as_ref()
                    .map(|alias| {
                        read::Catalog::check_alias(&alias.path, config, &alias.name)?;
                        alias.source.draft_binding(&alias.name, &draft)
                    })
                    .transpose()
            });
            match verify {
                Ok(binding) => break binding,
                Err(error) => {
                    message = Some(error.to_string());
                    let focus = if draft.title.is_empty() {
                        Focus::Field(0)
                    } else {
                        editor.focus
                    };
                    editor.focus(&draft, focus);
                }
            }
        } else {
            message = edit_action(config, &mut draft, action)?;
            editor.focus(&draft, Focus::Action(0));
        }
    };

    ui::screen("Unlock to save", &config.database);
    wait_for_writer()?;
    let password = read::prompt(false)?;
    eprintln!();
    ui::hint("Saving and verifying…");
    let started = Instant::now();
    let saved = vault::save(
        config,
        &draft,
        &password,
        &config::state_dir()?.join("backups"),
    )?;
    drop(password);
    ui::screen("Saved entry", &config.database);
    ui::line(&format!(
        "_inbox · verified in {:.1}s",
        started.elapsed().as_secs_f64()
    ));
    ui::line(&format!("Entry {}", saved.entry_id));
    ui::line(&format!("Encrypted backup {}", saved.backup.display()));
    if let (Some(alias), Some(binding)) = (alias, binding) {
        let scope = alias.scope.to_string();
        let id = saved.entry_id.to_string();
        let mut args = vec![
            "kee",
            "match",
            "--scope",
            &scope,
            &alias.name,
            "--entry-uuid",
            &id,
        ];
        let selector;
        if let Some(name) = &binding.attachment {
            selector = format!("--attachment-name={name}");
            args.push(&selector);
        } else if let Some(env) = &binding.env {
            selector = format!("--field={}", binding.field);
            args.extend([&selector, "--env", env]);
        }
        let repair = shlex::try_join(args).unwrap_or_else(|_| format!("kee match for entry {id}"));
        read::Catalog::bind_saved(&alias.path, config, &alias.name, binding, &saved).with_context(|| {
            format!(
                "Entry {id} was saved. Binding {} failed. Fix the catalog or choose a free alias, then run {repair}",
                alias.name
            )
        })?;
        ui::line(&format!("Bound {} → {}", alias.name, saved.entry_id));
    }
    if trash_originals {
        let retained = vault::trash_sources(&draft);
        if !retained.is_empty() {
            ui::line(&format!(
                "Kept {} originals because they changed or Trash failed",
                retained.len()
            ));
        }
    }
    Ok(())
}
