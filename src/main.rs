mod audit;
mod dns;
mod host;
mod iplocate;
mod render;
mod score;
mod store;
mod surge;

use anyhow::{Context, Result};
use clap::{Args, Parser, Subcommand, ValueEnum};
use std::{
    io::{self, IsTerminal, Write},
    path::PathBuf,
};

#[derive(Parser)]
#[command(version, about = "检查 Surge Mac 最近走代理的 FINAL 请求")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// 审计最近的 FINAL 代理请求，自动下载并每 7 天检查 IPLocate 数据库
    Audit(AuditArgs),
    /// 标记已处理的域名，之后跳过该域名及其子域
    Mark(MarkArgs),
}

#[derive(Args)]
struct AuditArgs {
    /// 禁止下载或更新数据库，也不发起外部 DNS 查询
    #[arg(long, conflicts_with = "probe")]
    offline: bool,
    /// 外部 MMDB 文件夹，默认 ~/Library/Caches/SurgeLens
    #[arg(long)]
    mmdb_dir: Option<PathBuf>,
    /// 并行向阿里 DNS（备用 DNSPod）和 Google Public DNS 发送候选域名，包括已有公网缓存的域名
    #[arg(long)]
    probe: bool,
    /// 最多主动查询的域名数
    #[arg(long, default_value_t = 10)]
    top: usize,
    #[arg(long, default_value = surge::DEFAULT_CLI)]
    surge_cli: PathBuf,
    /// 人工标记数据库，默认按当前 macOS 用户共享
    #[arg(long)]
    db: Option<PathBuf>,
    /// DNS 探测缓存，默认位于 ~/Library/Caches/SurgeLens
    #[arg(long)]
    probe_cache: Option<PathBuf>,
}

#[derive(Copy, Clone, ValueEnum)]
enum Mark {
    KeepProxy,
    AddedDirect,
    Ignore,
}

#[derive(Args)]
#[command(group(clap::ArgGroup::new("operation").required(true).args(["list", "remove", "action"])))]
struct MarkArgs {
    #[arg(required_unless_present = "list", conflicts_with = "list")]
    domain: Option<String>,
    #[arg(value_enum)]
    action: Option<Mark>,
    #[arg(long, requires = "action")]
    note: Option<String>,
    #[arg(long)]
    list: bool,
    #[arg(long)]
    remove: bool,
    /// 人工标记数据库，默认按当前 macOS 用户共享
    #[arg(long)]
    db: Option<PathBuf>,
}

impl Mark {
    fn database_value(self) -> &'static str {
        match self {
            Self::KeepProxy => "keep_proxy",
            Self::AddedDirect => "added_direct",
            Self::Ignore => "ignore",
        }
    }
}

impl MarkArgs {
    fn run(self) -> Result<String> {
        let db = store::marks_path(self.db.as_deref())?;
        if self.list {
            return store::list_marks(&db);
        }
        let domain = self.domain.context("请指定域名")?;
        let action = if self.remove {
            None
        } else {
            Some(self.action.context("请指定标记操作")?.database_value())
        };
        store::mark(
            &db,
            &domain,
            action,
            self.note.as_deref().unwrap_or_default(),
        )
    }
}

impl AuditArgs {
    fn run(self) -> Result<String> {
        let databases = iplocate::Databases::open(self.mmdb_dir.as_deref(), self.offline);
        let findings = audit::run(&self, &databases, dns::lookup)?;
        let terminal = io::stdout().is_terminal();
        let mut output = render::report(&findings, terminal);
        if databases.available() {
            output.push_str(render::attribution(terminal));
        }
        Ok(output)
    }
}

fn main() -> Result<()> {
    let report = match Cli::parse().command {
        Command::Audit(args) => args.run()?,
        Command::Mark(args) => args.run()?,
    };
    if let Err(err) = writeln!(io::stdout().lock(), "{report}")
        && err.kind() != io::ErrorKind::BrokenPipe
    {
        return Err(err.into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn cli_validates_budget_and_mutually_exclusive_mark_actions() {
        Cli::command().debug_assert();
        for args in [
            "audit",
            "audit --probe --top 2",
            "mark --list",
            "mark site.com keep-proxy",
            "mark site.com --remove",
        ] {
            assert!(
                Cli::try_parse_from(std::iter::once("surgelens").chain(args.split_whitespace()))
                    .is_ok(),
                "{args}"
            );
        }
        for args in [
            "audit --top -1",
            "audit --offline --probe",
            "audit --prob",
            "mark --remove",
            "mark --list --remove",
            "mark site.com",
            "mark site.com ignore --remove",
        ] {
            assert!(
                Cli::try_parse_from(std::iter::once("surgelens").chain(args.split_whitespace()))
                    .is_err(),
                "{args}"
            );
        }
    }
}
