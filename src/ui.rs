use anyhow::{Result, ensure};
use console::{Key, Term, measure_text_width, style, truncate_str};
use dialoguer::theme::Theme;
use std::{fmt, path::Path};

const INDENT: &str = "  ";

pub struct KeeTheme;

impl Theme for KeeTheme {
    fn format_input_prompt(
        &self,
        out: &mut dyn fmt::Write,
        label: &str,
        default: Option<&str>,
    ) -> fmt::Result {
        write!(out, "{INDENT}{}", style(label).bold())?;
        if let Some(value) = default {
            write!(out, " [{value}]")?;
        }
        write!(out, " › ")
    }

    fn format_error(&self, out: &mut dyn fmt::Write, error: &str) -> fmt::Result {
        write!(out, "{INDENT}{} {error}", style("!").yellow())
    }
}

pub fn prompt(label: &str) -> String {
    format!("{INDENT}{} › ", style(label).bold())
}

fn one_line(text: &str) -> String {
    text.chars()
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .collect()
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

pub fn select(
    items: &[impl AsRef<str>],
    shortcuts: &[(char, usize)],
    escape: &str,
) -> Result<Option<usize>> {
    let term = Term::stderr();
    ensure!(
        term.is_term() && !items.is_empty(),
        "Selection needs a terminal and choices"
    );
    let items: Vec<_> = items.iter().map(|item| one_line(item.as_ref())).collect();
    let mut selected = 0;
    loop {
        let (height, width) = term.size();
        let height = usize::from(height);
        let columns = usize::from(width).saturating_sub(1);
        let mut detail = Vec::new();
        if measure_text_width(&items[selected]) + 4 > columns {
            detail.extend(
                wrapped(&items[selected], columns.saturating_sub(2)).take(height.saturating_sub(8)),
            );
        }
        let page_size = height.saturating_sub(5 + detail.len()).max(1);
        let start = selected / page_size * page_size;
        let page = &items[start..items.len().min(start + page_size)];
        for (index, item) in page.iter().enumerate() {
            let active = start + index == selected;
            let marker = if active { "›" } else { " " };
            let text = format!("{INDENT}{marker} {item}");
            let text = truncate_str(&text, columns, "…");
            if active {
                term.write_line(&style(text).cyan().to_string())?;
            } else {
                term.write_line(&text)?;
            }
        }
        for line in &detail {
            term.write_line(&format!("{INDENT}{line}"))?;
        }
        let footer = format!("{INDENT}↑↓ Move · Enter Select · Esc {escape}");
        term.write_line("")?;
        term.write_line(&style(truncate_str(&footer, columns, "…")).dim().to_string())?;
        let key = term.read_key()?;
        term.clear_last_lines(page.len() + detail.len() + 2)?;
        match key {
            Key::Enter | Key::Char(' ') => return Ok(Some(selected)),
            Key::Escape | Key::Char('q') => return Ok(None),
            Key::ArrowUp | Key::Char('k') => selected = (selected + items.len() - 1) % items.len(),
            Key::ArrowDown | Key::Char('j') => selected = (selected + 1) % items.len(),
            Key::Home => selected = 0,
            Key::End => selected = items.len() - 1,
            Key::Char(ch) => {
                if let Some((_, index)) = shortcuts
                    .iter()
                    .find(|(key, _)| ch.eq_ignore_ascii_case(key))
                {
                    return Ok(Some(*index));
                }
            }
            _ => (),
        }
    }
}
