use anyhow::Result;
use console::{Term, measure_text_width, style, truncate_str};
use crossterm::{
    cursor::{Hide, MoveTo, Show},
    event::{
        self, DisableBracketedPaste, EnableBracketedPaste, Event, KeyCode, KeyEvent, KeyEventKind,
        KeyModifiers,
    },
    execute, queue,
    style::Print,
    terminal::{self, Clear, ClearType, EnterAlternateScreen, LeaveAlternateScreen},
};
use std::{
    io::{self, Write},
    path::Path,
};
use zeroize::Zeroize;

const INDENT: &str = "  ";

pub fn prompt(label: &str) -> String {
    format!("{INDENT}{} › ", style(label).bold())
}

pub fn one_line(text: &str) -> String {
    text.chars()
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .collect()
}

pub struct RawMode;

impl RawMode {
    pub fn enter() -> Result<Self> {
        terminal::enable_raw_mode()?;
        Ok(Self)
    }
}

impl Drop for RawMode {
    fn drop(&mut self) {
        let _ = terminal::disable_raw_mode();
    }
}

pub struct Frame {
    output: io::Stderr,
    _raw_mode: RawMode,
}

impl Frame {
    pub fn open() -> Result<Self> {
        let mut frame = Self {
            output: io::stderr(),
            _raw_mode: RawMode::enter()?,
        };
        execute!(
            frame.output,
            EnterAlternateScreen,
            EnableBracketedPaste,
            Hide
        )?;
        Ok(frame)
    }

    pub fn columns() -> usize {
        Self::dimensions().0
    }

    fn dimensions() -> (usize, usize) {
        let (width, height) = terminal::size().unwrap_or((80, 24));
        (
            usize::from(width).saturating_sub(1).max(1),
            usize::from(height).max(1),
        )
    }

    pub fn draw(
        &mut self,
        header: &[String],
        body: &[String],
        footer: &[String],
        focus: usize,
        caret: Option<usize>,
    ) -> Result<()> {
        let (columns, height) = Self::dimensions();
        let header = &header[..header.len().min(height.saturating_sub(2))];
        let footer = &footer[..footer.len().min(height.saturating_sub(header.len() + 1))];
        let room = height - header.len() - footer.len();
        let start = focus
            .saturating_sub(room - 1)
            .min(body.len().saturating_sub(room));
        let viewport = &body[start..body.len().min(start + room)];
        queue!(self.output, Hide, MoveTo(0, 0), Clear(ClearType::All))?;
        for (row, line) in header.iter().chain(viewport).chain(footer).enumerate() {
            queue!(
                self.output,
                MoveTo(0, row as u16),
                Print(truncate_str(line, columns, "…"))
            )?;
        }
        if let Some(column) = caret {
            queue!(
                self.output,
                MoveTo(
                    column.min(columns) as u16,
                    (header.len() + focus - start) as u16
                ),
                Show
            )?;
        }
        self.output.flush()?;
        Ok(())
    }
}

impl Drop for Frame {
    fn drop(&mut self) {
        let _ = execute!(
            self.output,
            Show,
            DisableBracketedPaste,
            LeaveAlternateScreen
        );
    }
}

pub fn cancel_key(key: KeyEvent) -> bool {
    key.code == KeyCode::Esc
        || matches!(key.code, KeyCode::Char('c' | 'd'))
            && key.modifiers.contains(KeyModifiers::CONTROL)
}

pub fn edit_line(value: &mut String, cursor: &mut usize, key: KeyEvent) {
    match key.code {
        KeyCode::Char('u') if key.modifiers.contains(KeyModifiers::CONTROL) => {
            value.zeroize();
            *cursor = 0;
        }
        KeyCode::Char(ch)
            if !ch.is_control()
                && !key
                    .modifiers
                    .intersects(KeyModifiers::CONTROL | KeyModifiers::SUPER) =>
        {
            value.insert(*cursor, ch);
            *cursor += ch.len_utf8();
        }
        KeyCode::Home => *cursor = 0,
        KeyCode::End => *cursor = value.len(),
        KeyCode::Left | KeyCode::Backspace => {
            if let Some((before, _)) = value[..*cursor].char_indices().next_back() {
                if key.code == KeyCode::Backspace {
                    value.replace_range(before..*cursor, "");
                }
                *cursor = before;
            }
        }
        KeyCode::Right | KeyCode::Delete => {
            if let Some(next) = value[*cursor..].chars().next() {
                let after = *cursor + next.len_utf8();
                if key.code == KeyCode::Delete {
                    value.replace_range(*cursor..after, "");
                } else {
                    *cursor = after;
                }
            }
        }
        _ => (),
    }
}

pub fn edit_window(value: &str, cursor: usize, width: usize) -> (String, usize) {
    let mut before_width = 0;
    let mut start = cursor;
    for (index, _) in value[..cursor].char_indices().rev() {
        let prefix_width = measure_text_width(&value[index..cursor]);
        if prefix_width >= width {
            break;
        }
        before_width = prefix_width;
        start = index;
    }
    (
        format!(
            "{}{}",
            &value[start..cursor],
            truncate_str(&value[cursor..], width - before_width, "")
        ),
        before_width,
    )
}

pub fn pick_numbered(title: &str, items: &[(String, String)]) -> Result<Option<usize>> {
    let mut frame = Frame::open()?;
    let mut selected = 0usize;
    let header = vec![
        String::new(),
        format!(
            "{INDENT}{}  {}",
            style("Kee").bold().cyan(),
            style(title).bold()
        ),
        format!("{INDENT}{}", style("─".repeat(56)).dim()),
        String::new(),
    ];
    let footer = vec![
        String::new(),
        format!(
            "{INDENT}{}",
            style("1-9 or first letter Instant pick · ↑↓ Move · Enter Select · Esc Cancel").dim()
        ),
    ];
    loop {
        let mut body = Vec::with_capacity(items.len());
        for (i, (name, detail)) in items.iter().enumerate() {
            let num = i + 1;
            let ptr = if i == selected {
                style("›").cyan().bold()
            } else {
                style(" ")
            };
            let badge = style(format!("{num}")).cyan().bold();
            let label = if i == selected {
                style(format!("{name:<12}")).bold()
            } else {
                style(format!("{name:<12}"))
            };
            body.push(format!(
                "{INDENT}{ptr} {badge}  {label}  {}",
                style(one_line(detail)).dim()
            ));
        }
        frame.draw(&header, &body, &footer, selected, None)?;
        match event::read()? {
            Event::Key(key) if key.kind != KeyEventKind::Release => match key.code {
                KeyCode::Esc => return Ok(None),
                KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                    return Ok(None);
                }
                KeyCode::Up => {
                    selected = selected.saturating_sub(1);
                }
                KeyCode::Down => {
                    if selected + 1 < items.len() {
                        selected += 1;
                    }
                }
                KeyCode::Enter if !items.is_empty() => return Ok(Some(selected)),
                KeyCode::Char(ch) if ch.is_ascii_digit() && ch != '0' => {
                    let idx = (ch as u8 - b'1') as usize;
                    if idx < items.len() {
                        return Ok(Some(idx));
                    }
                }
                KeyCode::Char(ch)
                    if ch.is_ascii_alphabetic()
                        && !key.modifiers.intersects(
                            KeyModifiers::CONTROL | KeyModifiers::ALT | KeyModifiers::SUPER,
                        ) =>
                {
                    let lower = ch.to_ascii_lowercase();
                    let matches: Vec<usize> = items
                        .iter()
                        .enumerate()
                        .filter(|(_, (name, _))| {
                            name.chars()
                                .next()
                                .is_some_and(|first| first.to_ascii_lowercase() == lower)
                        })
                        .map(|(i, _)| i)
                        .collect();
                    if matches.len() == 1 {
                        return Ok(Some(matches[0]));
                    } else if lower == 'q' {
                        return Ok(None);
                    } else if lower == 'k' {
                        selected = selected.saturating_sub(1);
                    } else if lower == 'j' && selected + 1 < items.len() {
                        selected += 1;
                    }
                }
                _ => {}
            },
            Event::Resize(_, _) => {}
            _ => {}
        }
    }
}

pub fn pick(
    header: &[String],
    labels: &[&str],
    query: &str,
    confirm: &str,
    escape: &str,
) -> Result<Option<usize>> {
    let mut screen = Frame::open()?;
    let mut filter = one_line(query);
    let mut cursor = filter.len();
    let mut selected = 0;
    let keys: Vec<_> = labels.iter().map(|label| label.to_lowercase()).collect();
    loop {
        let query = filter.to_lowercase();
        let results: Vec<_> = keys
            .iter()
            .enumerate()
            .filter(|(_, key)| query.split_whitespace().all(|word| key.contains(word)))
            .map(|(index, _)| index)
            .collect();
        selected = selected.min(results.len().saturating_sub(1));
        let (columns, height) = Frame::dimensions();
        let (window, _) = edit_window(&filter, cursor, columns.saturating_sub(11));
        let mut headings = header.to_vec();
        headings.push(format!("  Filter › {window}"));
        let mut rows = Vec::new();
        if results.is_empty() {
            rows.push("  No matching sources".into());
        }
        for (index, result) in results.iter().enumerate() {
            let marker = if index == selected { "›" } else { " " };
            rows.push(format!("  {marker} {}", one_line(labels[*result])));
        }
        let mut footer = vec![
            "  Type to filter · ↑↓ Move".into(),
            format!("  Enter {confirm} · Esc {escape}"),
        ];
        if let Some(result) = results.get(selected) {
            let detail = one_line(labels[*result]);
            if measure_text_width(&detail) + 4 > columns {
                footer.extend(
                    wrapped(&detail, columns.saturating_sub(2)).map(|part| format!("  {part}")),
                );
            }
        }
        let visible = columns >= 27 && height > headings.len() + footer.len();
        if visible {
            screen.draw(&headings, &rows, &footer, selected, None)?;
        } else {
            screen.draw(
                &[],
                &[
                    "  Resize to see the source".into(),
                    format!("  Esc {escape}"),
                ],
                &[],
                0,
                None,
            )?;
        }
        match event::read()? {
            Event::Key(key) if key.kind != KeyEventKind::Release => {
                if cancel_key(key) {
                    return Ok(None);
                }
                match key.code {
                    KeyCode::Enter if visible && !results.is_empty() => {
                        return Ok(Some(results[selected]));
                    }
                    KeyCode::Up => selected = selected.saturating_sub(1),
                    KeyCode::Down => selected += 1,
                    _ => {
                        edit_line(&mut filter, &mut cursor, key);
                        selected = 0;
                    }
                }
            }
            Event::Paste(value) => {
                let value = one_line(&value);
                filter.insert_str(cursor, &value);
                cursor += value.len();
                selected = 0;
            }
            _ => (),
        }
    }
}

fn wrapped(mut text: &str, columns: usize) -> impl Iterator<Item = &str> {
    std::iter::from_fn(move || {
        if text.is_empty() {
            return None;
        }
        let length = truncate_str(text, columns.max(2), "").len();
        let (part, remaining) = text.split_at(length);
        text = remaining;
        Some(part)
    })
}

fn write_wrapped(text: &str, dim: bool) {
    let columns = usize::from(Term::stderr().size().1).saturating_sub(3);
    let text = one_line(text);
    for part in wrapped(&text, columns) {
        if dim {
            eprintln!("{INDENT}{}", style(part).dim());
        } else {
            eprintln!("{INDENT}{part}");
        }
    }
}

pub fn line(text: &str) {
    write_wrapped(text, false);
}

pub fn hint(text: &str) {
    write_wrapped(text, true);
}

pub fn screen(title: &str, database: &Path) {
    eprintln!(
        "\n{INDENT}{} · {}",
        style("Kee").bold().cyan(),
        one_line(title)
    );
    let name = database.file_name().unwrap_or(database.as_os_str());
    line(&format!("Database · {}", name.to_string_lossy()));
    eprintln!();
}

pub fn section(title: &str) {
    eprintln!("\n{INDENT}{}", style(title).bold());
}
