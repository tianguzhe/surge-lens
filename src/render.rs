//! Share the same data and exact-host suggestions between terminal and Markdown output.
use std::{collections::BTreeSet, env};
use unicode_width::UnicodeWidthStr;

use crate::{
    audit::{Finding, Source},
    dns::{Answer, Comparison},
    score::{Action, Geo},
};

const HOST: usize = 0;
const REQUESTS: usize = 1;
const BYTES: usize = 2;
const SOURCE: usize = 3;
const REGION: usize = 4;
const ASN: usize = 5;
const SCORE: usize = 6;
const ACTION: usize = 7;
const CNAME: usize = 8;
const REASON: usize = 9;
const COLUMNS: usize = REASON + 1;
const HIDE_ORDER: [usize; 8] = [REASON, ASN, SOURCE, CNAME, BYTES, REQUESTS, REGION, SCORE];

type Row = [String; COLUMNS];
const HEADERS: [&str; COLUMNS] = [
    "完整域名",
    "请求",
    "流量",
    "来源",
    "国内 / 海外",
    "ASN",
    "评分",
    "判断",
    "CNAME",
    "依据",
];
const ACTIONS: [Action; 5] = [
    Action::Direct,
    Action::Review,
    Action::Proxy,
    Action::Failed,
    Action::Skipped,
];

impl Action {
    fn style(self) -> (&'static str, &'static str) {
        match self {
            Self::Direct => ("建议直连", "1;32"),
            Self::Review => ("待复核", "33"),
            Self::Proxy => ("保持代理", "94"),
            Self::Failed => ("查询失败", "1;31"),
            Self::Skipped => ("未查询", "90"),
        }
    }
}

fn bytes(n: u64) -> String {
    if n < 1024 {
        return format!("{n} B");
    }
    let mut amount = n as f64;
    for unit in ["KB", "MB", "GB", "TB", "PB", "EB"] {
        amount /= 1024.;
        if amount < 1024. {
            return format!("{amount:.1} {unit}");
        }
    }
    unreachable!("u64 fits in exabytes")
}

fn join(values: impl Iterator<Item = String>) -> String {
    let unique: BTreeSet<_> = values.collect();
    if unique.is_empty() {
        return "-".into();
    }
    unique.into_iter().collect::<Vec<_>>().join(", ")
}

fn regions(side: &Answer, records: &[Geo]) -> String {
    if side.failed {
        return "失败".into();
    }
    if side.ips.is_empty() {
        return "无地址".into();
    }
    join(side.ips.iter().map(|ip| {
        records
            .iter()
            .find(|g| g.ip == *ip)
            .map_or_else(|| "?".into(), |g| g.country_code.clone())
    }))
}

fn alias_comparison(pair: &Comparison) -> &'static str {
    let [cn, foreign] = pair.sides();
    match (cn.cnames.is_empty(), foreign.cnames.is_empty()) {
        _ if cn.failed || foreign.failed => "-",
        (true, true) => "-",
        (false, true) => "仅国内",
        (true, false) => "仅海外",
        (false, false) if cn.cnames == foreign.cnames => "相同",
        _ => "不同",
    }
}

fn ip_comparison(pair: &Comparison) -> Option<&'static str> {
    let [cn, foreign] = pair.sides();
    if cn.failed || foreign.failed || cn.ips.is_empty() || foreign.ips.is_empty() {
        return None;
    }
    Some(if cn.ips == foreign.ips {
        "IP 相同"
    } else if cn.ips.is_disjoint(&foreign.ips) {
        "IP 不同"
    } else {
        "IP 部分重合"
    })
}

fn cells(item: &Finding) -> Row {
    let geo = &item.evidence.geo_records;
    let pair = item.evidence.comparison.as_ref();
    let source = match (item.source, pair) {
        (Source::Cache, Some(_)) => "双源缓存".into(),
        (Source::Cache, None) => "单源缓存".into(),
        (Source::Doh, Some(pair)) => format!(
            "{}/{}",
            pair.domestic.provider.label(),
            pair.overseas.provider.label()
        ),
        (Source::Surge, _) => "Surge 缓存".into(),
        _ => "-".into(),
    };
    let region = match pair {
        Some(pair) => format!(
            "{} / {}",
            regions(&pair.domestic, geo),
            regions(&pair.overseas, geo)
        ),
        None => join(geo.iter().map(|g| g.country_code.clone())),
    };
    let reason = match pair.and_then(ip_comparison) {
        Some(overlap) => format!("{} / {overlap}", item.verdict.reason),
        None => item.verdict.reason.clone(),
    };
    [
        item.traffic.host.clone(),
        item.traffic.hits.to_string(),
        bytes(item.traffic.bytes),
        source,
        region,
        join(geo.iter().filter_map(|g| g.asn.map(|a| format!("AS{a}")))),
        item.verdict
            .score
            .map_or_else(|| "-".into(), |n| n.to_string()),
        item.verdict.action.style().0.into(),
        pair.map_or("-", alias_comparison).into(),
        reason,
    ]
}

pub fn attribution(terminal: bool) -> &'static str {
    if terminal {
        "\nIP 数据 · https://www.iplocate.io · CC BY-SA 4.0"
    } else {
        "\n\nIP 数据来自 [IPLocate.io](https://www.iplocate.io) · [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/)"
    }
}

pub fn report(items: &[Finding], tty: bool) -> String {
    if items.is_empty() {
        return "Surge 最近请求中没有待检查的 FINAL 代理域名。".into();
    }
    let rows: Vec<_> = items.iter().map(cells).collect();
    let color =
        tty && env::var_os("NO_COLOR").is_none() && env::var("TERM").as_deref() != Ok("dumb");
    let mut lines = if tty {
        let width = env::var("COLUMNS")
            .ok()
            .and_then(|s| s.parse().ok())
            .filter(|n| *n > 0)
            .or_else(|| terminal_size::terminal_size().map(|(w, _)| usize::from(w.0)))
            .unwrap_or(80);
        terminal(items, &rows, width, color)
    } else {
        markdown(items, &rows)
    };
    let rules: Vec<_> = items
        .iter()
        .filter(|f| f.verdict.action == Action::Direct)
        .map(|f| paint(&format!("DOMAIN,{},DIRECT", f.traffic.host), "32", color))
        .collect();
    if !rules.is_empty() {
        lines.push(String::new());
        lines.push(paint("直连建议 · 请先核对", "1;32", color));
        if !tty {
            lines.push("```ini".into());
        }
        lines.extend(rules);
        if !tty {
            lines.push("```".into());
        }
    } else if items.iter().any(|f| f.verdict.reason == "无缓存") {
        if !tty {
            lines.push(String::new());
        }
        lines.push("使用 --probe 可将候选域名发给国内、海外 DNS 交叉核验。".into());
    }
    lines.join("\n")
}

fn headers(items: &[Finding]) -> [&'static str; COLUMNS] {
    let mut headers = HEADERS;
    if !items.iter().any(|item| item.evidence.comparison.is_some()) {
        headers[REGION] = "地区";
    }
    headers
}

fn markdown(items: &[Finding], rows: &[Row]) -> Vec<String> {
    let mut lines = vec![
        format!("## FINAL 代理域名 · {} 个\n", rows.len()),
        format!("| {} |", headers(items).join(" | ")),
        "| :--- | ---: | ---: | :--- | :--- | :--- | ---: | :--- | :--- | :--- |".into(),
    ];
    lines.extend(
        rows.iter()
            .map(|r| format!("| `{}` | {} |", r[HOST], r[1..].join(" | "))),
    );
    if items.iter().any(|f| f.evidence.comparison.is_some()) {
        lines.extend([
            String::from("\n### 双源 DNS 明细\n"),
            String::from("| 完整域名 | 解析器 | 地区 | IP | CNAME |"),
            String::from("| :--- | :--- | :--- | :--- | :--- |"),
        ]);
        for item in items {
            let Some(pair) = &item.evidence.comparison else {
                continue;
            };
            for side in pair.sides() {
                lines.push(format!(
                    "| `{}` | {} | {} | {} | {} |",
                    item.traffic.host,
                    side.provider.label(),
                    regions(side, &item.evidence.geo_records),
                    join(side.ips.iter().map(ToString::to_string)),
                    join(side.cnames.iter().cloned())
                ));
            }
        }
    }
    lines
}

fn paint(s: &str, code: &str, color: bool) -> String {
    if color && !code.is_empty() {
        format!("\x1b[{code}m{s}\x1b[0m")
    } else {
        s.to_owned()
    }
}

struct Table {
    visible: Vec<usize>,
    widths: [usize; COLUMNS],
    color: bool,
}

impl Table {
    fn fit(headers: [&str; COLUMNS], rows: &[Row], width: usize, color: bool) -> Self {
        let mut widths = headers.map(UnicodeWidthStr::width);
        for row in rows {
            for (w, cell) in widths.iter_mut().zip(row) {
                *w = (*w).max(cell.width());
            }
        }
        let host = widths[HOST].max(18);
        widths[HOST] = host.min(36);
        let mut visible: Vec<_> = (0..COLUMNS).collect();
        if rows.iter().all(|row| row[CNAME] == "-") {
            visible.retain(|&i| i != CNAME);
        }
        let mut space = 1 + visible.iter().map(|&i| widths[i] + 3).sum::<usize>();
        // Drop detail, ASN and other secondary columns before splitting the hostname.
        for optional in HIDE_ORDER {
            if space <= width {
                break;
            }
            if let Some(pos) = visible.iter().position(|&i| i == optional) {
                visible.remove(pos);
                space -= widths[optional] + 3;
            }
        }
        widths[HOST] = host.min(width.saturating_sub(space - widths[HOST]));
        Self {
            visible,
            widths,
            color,
        }
    }

    fn border(&self, left: char, joint: &str, right: char) -> String {
        let line = self
            .visible
            .iter()
            .map(|&i| "─".repeat(self.widths[i] + 2))
            .collect::<Vec<_>>()
            .join(joint);
        paint(&format!("{left}{line}{right}"), "90", self.color)
    }

    fn row(&self, cells: [&str; COLUMNS], action: Option<Action>) -> String {
        let bar = paint("│", "90", self.color);
        let mut line = bar.clone();
        for &i in &self.visible {
            let text = cells[i];
            let padding = " ".repeat(self.widths[i].saturating_sub(text.width()));
            let code = match action {
                None => "1;36",
                Some(a) if matches!(i, SCORE | ACTION) => a.style().1,
                _ if text == "-" || i == REASON => "90",
                _ => "",
            };
            let value = paint(text, code, self.color);
            let cell = if matches!(i, REQUESTS | BYTES | SCORE) {
                format!("{padding}{value}")
            } else {
                format!("{value}{padding}")
            };
            line.push_str(&format!(" {cell} {bar}"));
        }
        line
    }
}

fn terminal(items: &[Finding], rows: &[Row], width: usize, color: bool) -> Vec<String> {
    let title = format!("FINAL · {} 个域名", items.len());
    let mut lines = vec![format!(
        "{}  {}",
        paint("SurgeLens", "1;36", color),
        paint(&title, "1", color)
    )];
    let mut summary = Vec::new();
    let mut used = 0;
    for action in ACTIONS {
        let count = items
            .iter()
            .filter(|item| item.verdict.action == action)
            .count();
        if count == 0 {
            continue;
        }
        let (name, code) = action.style();
        let label = format!("{name} {count}");
        used += label.width() + 3;
        summary.push(paint(&label, code, color));
    }
    if used <= width.saturating_add(3) {
        lines.push(summary.join("   "));
    }

    let headers = headers(items);
    let table = Table::fit(headers, rows, width, color);
    let host_width = table.widths[HOST];
    if host_width < HEADERS[HOST].width() {
        lines.extend(rows.iter().map(|r| format!("{}\n{}", r[HOST], r[ACTION])));
        return lines;
    }
    lines.push(table.border('╭', "┬", '╮'));
    lines.push(table.row(headers, None));
    lines.push(table.border('├', "┼", '┤'));
    for (item, row) in items.iter().zip(rows) {
        // All normalized hosts are ASCII, including Punycode.
        let mut values = row.each_ref().map(String::as_str);
        let mut host = values[HOST];
        while !host.is_empty() {
            (values[HOST], host) = host.split_at(host_width.min(host.len()));
            lines.push(table.row(values, Some(item.verdict.action)));
            values.fill("");
        }
    }
    lines.push(table.border('╰', "┴", '╯'));
    lines
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        score::{Evidence, Verdict},
        surge::Traffic,
    };

    #[test]
    fn narrow_and_wide_tables_align_and_keep_full_hostnames() {
        let host = "abc.".repeat(30) + "example.com";
        let items = [Finding {
            traffic: Traffic {
                host: host.clone(),
                hits: 38,
                bytes: 4096,
            },
            verdict: Verdict::unscored(Action::Review, "跨境服务"),
            source: Source::None,
            evidence: Evidence::default(),
        }];
        let rows: Vec<_> = items.iter().map(cells).collect();
        for width in [28, 42, 60, 80, 105, 160] {
            let lines = terminal(&items, &rows, width, false);
            let widths: BTreeSet<_> = lines
                .iter()
                .filter(|l| l.starts_with(['╭', '├', '╰', '│']))
                .map(|l| l.width())
                .collect();
            assert_eq!(widths.len(), 1);
            assert!(widths.iter().all(|w| *w <= width));
            let full: String = lines
                .iter()
                .filter(|l| l.starts_with('│'))
                .skip(1)
                .map(|s| s.split('│').nth(1).unwrap().trim())
                .collect();
            assert_eq!(full, host);
            assert!(!lines.join("").contains('\x1b'));
            assert!(
                terminal(&items, &rows, width, true)
                    .join("")
                    .contains("\x1b[33m")
            );
        }
        let md = report(&items, false);
        assert!(md.contains("| :---") && md.contains(&host) && !md.contains('\x1b'));
    }
}
