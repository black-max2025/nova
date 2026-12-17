//! Table export to CSV (UTF-8 with BOM so Excel shows Arabic correctly) and XLSX, plus read-back verification.
//! Destination is created through the PathGuard and never overwrites. Spreadsheet formula injection is neutralised.
use std::io::Write;

use nova_policy::path_guard::PathGuard;
use nova_types::{ErrorCode, NovaError, NovaResult};

pub const MAX_ROWS: usize = 1_000_000;

fn e(code: ErrorCode, k: &str) -> NovaError {
    NovaError::new(code, k)
}

fn check(cols: &[String], rows: &[Vec<String>]) -> NovaResult<()> {
    if cols.is_empty()
        || cols.len() > 16_000
        || rows.len() > MAX_ROWS
        || rows.iter().any(|r| r.len() != cols.len())
    {
        return Err(e(ErrorCode::E_VALIDATION, "export.bad_table"));
    }
    Ok(())
}

/// Cells that a spreadsheet could interpret as a formula get a leading apostrophe (OWASP CSV-injection guidance).
pub fn neutralize(cell: &str) -> String {
    match cell.chars().next() {
        Some('=' | '+' | '-' | '@' | '\t' | '\r') => format!("'{cell}"),
        _ => cell.to_string(),
    }
}

fn csv_field(s: &str) -> String {
    let s = neutralize(s);
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s
    }
}

pub fn csv_string(cols: &[String], rows: &[Vec<String>]) -> String {
    let mut out = String::new();
    let line = |cells: &[String]| {
        cells
            .iter()
            .map(|c| csv_field(c))
            .collect::<Vec<_>>()
            .join(",")
    };
    out.push_str(&line(cols));
    out.push_str("\r\n");
    for r in rows {
        out.push_str(&line(r));
        out.push_str("\r\n");
    }
    out
}

fn create_new(guard: &PathGuard, path: &str) -> NovaResult<std::path::PathBuf> {
    let p = guard.resolve(path, true)?;
    if p.exists() {
        return Err(e(ErrorCode::E_CONFLICT, "export.exists"));
    }
    Ok(p)
}

pub fn export_csv(
    guard: &PathGuard,
    path: &str,
    cols: &[String],
    rows: &[Vec<String>],
) -> NovaResult<u64> {
    check(cols, rows)?;
    let p = create_new(guard, path)?;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&p)
        .map_err(|_| e(ErrorCode::E_INTERNAL, "export.io"))?;
    let body = csv_string(cols, rows);
    f.write_all(b"\xEF\xBB\xBF")
        .and_then(|_| f.write_all(body.as_bytes()))
        .and_then(|_| f.sync_all())
        .map_err(|_| e(ErrorCode::E_INTERNAL, "export.io"))?;
    Ok(std::fs::metadata(&p).map(|m| m.len()).unwrap_or(0))
}

pub fn export_xlsx(
    guard: &PathGuard,
    path: &str,
    sheet: &str,
    cols: &[String],
    rows: &[Vec<String>],
) -> NovaResult<u64> {
    check(cols, rows)?;
    let p = create_new(guard, path)?;
    let mut wb = rust_xlsxwriter::Workbook::new();
    let name: String = sheet
        .chars()
        .filter(|c| !"[]:*?/\\".contains(*c))
        .take(31)
        .collect();
    let ws = wb.add_worksheet();
    ws.set_name(if name.trim().is_empty() {
        "Sheet1"
    } else {
        name.trim()
    })
    .map_err(|_| e(ErrorCode::E_VALIDATION, "export.bad_sheet_name"))?;
    let bold = rust_xlsxwriter::Format::new().set_bold();
    let werr = |_| e(ErrorCode::E_INTERNAL, "export.xlsx");
    for (c, h) in cols.iter().enumerate() {
        ws.write_string_with_format(0, c as u16, h, &bold)
            .map_err(werr)?;
    }
    for (r, row) in rows.iter().enumerate() {
        for (c, v) in row.iter().enumerate() {
            // write_string never creates a formula, so no apostrophe prefix is needed; text is stored verbatim.
            ws.write_string(r as u32 + 1, c as u16, v).map_err(werr)?;
        }
    }
    ws.autofit();
    wb.save(&p)
        .map_err(|_| e(ErrorCode::E_INTERNAL, "export.xlsx"))?;
    Ok(std::fs::metadata(&p).map(|m| m.len()).unwrap_or(0))
}

#[cfg(test)]
mod tests;
