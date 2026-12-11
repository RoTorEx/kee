use super::prompt_input;
use anyhow::{Context, Result, ensure};
use console::{measure_text_width, style, truncate_str};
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

const FIELDS: [&str; 5] = ["Name", "Username", "URL", "Password", "Notes"];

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
            Self::Files => "+ Files",
            Self::Attribute => "+ Attribute",
            Self::Notes => "Notes (hidden)",
            Self::EditAttribute => "Edit attr",
            Self::RemoveAttribute => "- Attr",
            Self::RemoveFile => "- File",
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
        let rule_w = columns.saturating_sub(4).clamp(24, 76);
        let rule = format!("  {}", style("─".repeat(rule_w)).dim());
        let mut rows = Vec::new();
        let mut focus_row = 0;
        let mut caret = None;

        rows.push(format!("  {}", style("FIELDS").bold().dim()));
        rows.push(String::new());

        for (index, (label, value)) in FIELDS.into_iter().zip(fields(draft)).enumerate() {
            let active = matches!(self.focus, Focus::Field(active) if active == index);
            let marker = if active {
                format!("{}", style("›").cyan().bold())
            } else {
                " ".to_owned()
            };
            let padded_label = format!("{label:<10}");
            let styled_label = if active {
                format!("{}", style(&padded_label).cyan().bold())
            } else {
                format!("{}", style(&padded_label).dim())
            };
            let sep = if active {
                format!("{}", style("│").cyan())
            } else {
                format!("{}", style("│").dim())
            };
            let prefix = format!("  {marker} {styled_label} {sep} ");
            let prefix_width = measure_text_width(&prefix);
            let available = columns.saturating_sub(prefix_width).max(8);

            let (display, position) = if index == 3 {
                if value.is_empty() && !active {
                    (format!("{}", style("(empty)").dim()), 0)
                } else {
                    let mask = "•".repeat(value.chars().take(available).count());
                    let pos = value[..self.cursor]
                        .chars()
                        .take(available.saturating_sub(1))
                        .count();
                    let rendered = if active {
                        format!("{}", style(&mask).bold())
                    } else {
                        format!("{}", style(&mask).green())
                    };
                    (rendered, pos)
                }
            } else if active {
                let shown = if index == 4 {
                    ui::one_line(value)
                } else {
                    value.to_owned()
                };
                let (win, pos) = ui::edit_window(&shown, self.cursor.min(shown.len()), available);
                (format!("{}", style(win).bold()), pos)
            } else if value.is_empty() {
                (format!("{}", style("(empty)").dim()), 0)
            } else {
                let shown = if index == 4 {
                    ui::one_line(value)
                } else {
                    value.to_owned()
                };
                (truncate_str(&shown, available, "…").into_owned(), 0)
            };

            if active {
                focus_row = rows.len();
                caret = Some(prefix_width + position);
            }
            rows.push(format!("{prefix}{display}"));
        }

        rows.push(String::new());
        rows.push(format!("  {}", style("EXTRAS").bold().dim()));
        let files_summary = if draft.attachments.is_empty() {
            format!("{}", style("(none)").dim())
        } else {
            let names = draft
                .attachments
                .iter()
                .map(|f| f.name.as_str())
                .collect::<Vec<_>>()
                .join(", ");
            format!("{}", style(names).cyan())
        };
        rows.push(format!(
            "    {} {} {}",
            style(format!("{:<10}", "Files")).dim(),
            style("│").dim(),
            files_summary
        ));

        let attrs_summary = if draft.attributes.is_empty() {
            format!("{}", style("(none)").dim())
        } else {
            let names = draft
                .attributes
                .keys()
                .cloned()
                .collect::<Vec<_>>()
                .join(", ");
            format!("{} {}", style(names).magenta(), style("[hidden]").dim())
        };
        rows.push(format!(
            "    {} {} {}",
            style(format!("{:<10}", "Attributes")).dim(),
            style("│").dim(),
            attrs_summary
        ));

        rows.push(String::new());
        rows.push(rule);
        rows.push(String::new());

        let mut line = "  ".to_owned();
        for (index, action) in actions.iter().enumerate() {
            let active = matches!(self.focus, Focus::Action(active) if active == index);
            let raw_pill = format!("[ {} ]", action.label());
            let styled_pill = if active {
                if matches!(action, Action::Save) {
                    format!("{}", style(&raw_pill).black().on_green().bold())
                } else {
                    format!("{}", style(&raw_pill).black().on_cyan().bold())
                }
            } else if matches!(action, Action::Save) {
                format!("{}", style(&raw_pill).green())
            } else {
                format!("{}", style(&raw_pill).dim())
            };
            let cur_w = measure_text_width(&line);
            let pill_w = measure_text_width(&raw_pill);
            if cur_w > 2 && cur_w + pill_w + 2 > columns {
                rows.push(line);
                line = "  ".to_owned();
            }
            if active {
                focus_row = rows.len();
            }
            line.push_str(&styled_pill);
            line.push_str("  ");
        }
        rows.push(line);

        let mut footer = Vec::new();
        if let Some(message) = message {
            footer.push(format!(
                "  {} {}",
                style("!").red().bold(),
                style(ui::one_line(message)).yellow()
            ));
        }
        footer.push(format!(
            "  {}",
            style(match self.focus {
                Focus::Field(_) => "Enter Next · ↑↓ Move · ←→ Cursor",
                Focus::Action(_) => "←→ Switch · ↑ Fields · Enter Run · F/A/N",
            })
            .dim()
        ));
        footer.push(format!("  {}", style("Ctrl+S Save · Esc Cancel").dim()));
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
                    if key.code == KeyCode::Char('s')
                        && key.modifiers.contains(KeyModifiers::CONTROL)
                    {
                        return Ok(Action::Save);
                    }
                    if key.code == KeyCode::BackTab
                        || (key.code == KeyCode::Tab && key.modifiers.contains(KeyModifiers::SHIFT))
                    {
                        self.focus(
                            draft,
                            match self.focus {
                                Focus::Field(0) => Focus::Action(0),
                                Focus::Field(index) => Focus::Field(index - 1),
                                Focus::Action(_) => Focus::Field(FIELDS.len() - 1),
                            },
                        );
                        notice = None;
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
                        notice = None;
                        continue;
                    }
                    match self.focus {
                        Focus::Field(index) => match key.code {
                            KeyCode::Enter | KeyCode::Down => {
                                if index + 1 < FIELDS.len() {
                                    self.focus(draft, Focus::Field(index + 1));
                                } else {
                                    self.focus(draft, Focus::Action(0));
                                }
                                notice = None;
                            }
                            KeyCode::Up => {
                                if index > 0 {
                                    self.focus(draft, Focus::Field(index - 1));
                                } else {
                                    self.focus(draft, Focus::Action(0));
                                }
                                notice = None;
                            }
                            _ => ui::edit_line(field(draft, index), &mut self.cursor, key),
                        },
                        Focus::Action(index) => match key.code {
                            KeyCode::Enter | KeyCode::Char(' ') => return Ok(actions[index]),
                            KeyCode::Left => {
                                self.focus =
                                    Focus::Action((index + actions.len() - 1) % actions.len());
                            }
                            KeyCode::Right => {
                                self.focus = Focus::Action((index + 1) % actions.len());
                            }
                            KeyCode::Up => {
                                self.focus(draft, Focus::Field(FIELDS.len() - 1));
                            }
                            KeyCode::Down => {
                                self.focus(draft, Focus::Field(0));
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
    let rule_w = ui::Frame::columns().saturating_sub(4).clamp(24, 76);
    let mut header = vec![
        String::new(),
        format!(
            "  {}  {}   {}   {}",
            style("Kee").cyan().bold(),
            style("New Entry").bold(),
            style("·").dim(),
            style(format!(
                "{} → _inbox",
                ui::one_line(&database_name.to_string_lossy())
            ))
            .green()
        ),
        format!("  {}", style("─".repeat(rule_w)).dim()),
        String::new(),
    ];
    if let Some(alias) = &alias {
        header.push(format!(
            "  {} {} · {}",
            style("Bind").cyan(),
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
