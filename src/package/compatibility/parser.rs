// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 astech team
//! Compile shell syntax to a deliberately limited native action language.
//! The syntax parser has no runtime: substitutions and unknown commands never run.
use crate::error::{SpmError, SpmResult};
use conch_parser::{ast::*, lexer::Lexer, parse::DefaultParser};
use serde::{Deserialize, Serialize};
use std::path::{Component, Path};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum NativeAction {
    ReloadServices,
    Service {
        operation: String,
        unit: String,
    },
    Group {
        name: String,
        gid: Option<u32>,
    },
    User {
        name: String,
        uid: Option<u32>,
        group: String,
        home: String,
        shell: String,
    },
    Directory {
        path: String,
        mode: u32,
        uid: u32,
        gid: u32,
    },
    LinkerCache,
    ApplicationLink { source: String, target: String },
    DesktopRegistration { source: String },
    DesktopDatabase { directory: String },
    MimeRegistration { source: String },
    MimeDatabase { directory: String },
    FileMode { path: String, mode: u32 },
    RequireSetid { path: String, mode: u32 },
    RequireHostIntegration { description: String },
    DeferredUserNamespace { available: Vec<NativeAction>, unavailable: Vec<NativeAction> },
    WithOutput { action: Box<NativeAction>, output: OutputPolicy },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum OutputTarget { Stdout, Stderr, Null }
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutputPolicy { pub stdout: OutputTarget, pub stderr: OutputTarget }
impl Default for OutputPolicy {
    fn default() -> Self { Self { stdout: OutputTarget::Stdout, stderr: OutputTarget::Stderr } }
}
impl NativeAction {
    pub fn unwrapped(&self) -> &Self { match self { Self::WithOutput { action, .. } => action.unwrapped(), _ => self } }
    pub fn managed_effect(&self) -> bool {
        matches!(self.unwrapped(), Self::LinkerCache | Self::FileMode { .. } | Self::ApplicationLink { .. } | Self::DesktopRegistration { .. } | Self::DesktopDatabase { .. } | Self::MimeRegistration { .. } | Self::MimeDatabase { .. } | Self::DeferredUserNamespace { .. })
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Step {
    Action(NativeAction),
    Exit,
    Success,
    Errexit,
    If {
        branches: Vec<(Condition, Vec<Step>)>,
        otherwise: Vec<Step>,
    },
    Case {
        arms: Vec<(Vec<String>, Vec<Step>)>,
    },
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Condition {
    Constant(bool),
    Phase(String, bool),
    Not(Box<Condition>),
    And(Box<Condition>, Box<Condition>),
    Or(Box<Condition>, Box<Condition>),
    File { path: String, kind: FilePredicate },
    SystemdDirectory,
    Executable(String),
    UserNamespace { negated: bool },
}
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub enum FilePredicate { Exists, Regular, Directory, Executable, Symlink }
impl Condition {
    fn uses_phase(&self) -> bool {
        match self {
            Self::Phase(..) => true,
            Self::Not(c) => c.uses_phase(),
            Self::And(a, b) | Self::Or(a, b) => a.uses_phase() || b.uses_phase(),
            _ => false,
        }
    }
    fn reads_payload(&self) -> bool {
        match self {
            Self::File { .. } | Self::Executable(_) | Self::SystemdDirectory => true,
            Self::Not(c) => c.reads_payload(),
            Self::And(a, b) | Self::Or(a, b) => a.reads_payload() || b.reads_payload(),
            _ => false,
        }
    }
    fn evaluate(&self, phase: &str, root: &Path) -> bool {
        use std::os::unix::fs::PermissionsExt;
        match self {
            Self::Constant(value) => *value,
            Self::Phase(value, equal) => (phase == value) == *equal,
            Self::Not(c) => !c.evaluate(phase, root),
            Self::And(a, b) => a.evaluate(phase, root) && b.evaluate(phase, root),
            Self::Or(a, b) => a.evaluate(phase, root) || b.evaluate(phase, root),
            Self::SystemdDirectory => Self::File { path: "/run/systemd/system".into(), kind: FilePredicate::Directory }.evaluate(phase, root),
            Self::Executable(path) => Self::File { path: path.clone(), kind: FilePredicate::Executable }.evaluate(phase, root),
            Self::UserNamespace { .. } => false, // Only the runtime decision machinery may evaluate this.
            Self::File { path, kind } => {
                // Resolve ancestors and absolute payload links in the managed root.
                // -L inspects the final link itself, including dangling links.
                let path = Path::new(path);
                let resolved = if matches!(kind, FilePredicate::Symlink) {
                    path.parent().and_then(|parent| super::staging::inside(root, parent).ok())
                        .zip(path.file_name()).map(|(parent, name)| parent.join(name))
                } else { super::staging::inside(root, path).ok() };
                resolved.and_then(|p| std::fs::symlink_metadata(p).ok()).is_some_and(|m| match kind {
                    FilePredicate::Exists => true,
                    FilePredicate::Regular => m.is_file(),
                    FilePredicate::Directory => m.is_dir(),
                    FilePredicate::Executable => m.permissions().mode() & 0o111 != 0,
                    FilePredicate::Symlink => m.is_symlink(),
                })
            }
        }
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompiledScript {
    pub digest: String,
    pub steps: Vec<Step>,
}
fn unsupported(reason: impl std::fmt::Display) -> SpmError {
    SpmError::invalid_format(format!("Unsupported native script recipe: {reason}"))
}
impl CompiledScript {
    pub fn actions(&self, phase: &str, root: &Path) -> Vec<NativeAction> {
        fn visit(steps: &[Step], phase: &str, root: &Path, out: &mut Vec<NativeAction>) -> bool {
            for step in steps {
                match step {
                    Step::Action(action) => out.push(action.clone()),
                    Step::Exit => return false,
                    Step::Success | Step::Errexit => {},
                    Step::If {
                        branches,
                        otherwise,
                    } => {
                        if let Some((Condition::UserNamespace { negated }, body)) = branches.first() {
                            let mut yes = Vec::new();
                            let mut no = Vec::new();
                            visit(body, phase, root, &mut yes);
                            visit(otherwise, phase, root, &mut no);
                            let (available, unavailable) = if *negated { (no, yes) } else { (yes, no) };
                            out.push(NativeAction::DeferredUserNamespace { available, unavailable });
                            continue;
                        }
                        let body = branches
                            .iter()
                            .find(|(c, _)| c.evaluate(phase, root))
                            .map(|(_, body)| body)
                            .unwrap_or(otherwise);
                        if !visit(body, phase, root, out) {
                            return false;
                        }
                    }
                    Step::Case { arms } => {
                        if let Some((_, body)) = arms
                            .iter()
                            .find(|(p, _)| p.iter().any(|p| p == phase || p == "\0ANY"))
                        {
                            if !visit(body, phase, root, out) {
                                return false;
                            }
                        }
                    }
                }
            }
            true
        }
        let mut result = Vec::new();
        visit(&self.steps, phase, root, &mut result);
        result
    }
    pub fn uses_phase_argument(&self) -> bool {
        fn visit(steps: &[Step]) -> bool {
            steps.iter().any(|s| match s {
                Step::Case { .. } => true,
                Step::If {
                    branches,
                    otherwise,
                } => {
                    branches
                        .iter()
                        .any(|(c, b)| c.uses_phase() || visit(b))
                        || visit(otherwise)
                }
                _ => false,
            })
        }
        visit(&self.steps)
    }
    pub fn service_units(&self) -> Vec<String> {
        fn visit(steps: &[Step], out: &mut Vec<String>) {
            for step in steps {
                match step {
                    Step::Action(action) => if let NativeAction::Service { unit, .. } = action.unwrapped() { out.push(unit.clone()); },
                    Step::If {
                        branches,
                        otherwise,
                    } => {
                        for (_, b) in branches {
                            visit(b, out);
                        }
                        visit(otherwise, out);
                    }
                    Step::Case { arms } => {
                        for (_, b) in arms {
                            visit(b, out);
                        }
                    }
                    _ => {}
                }
            }
        }
        let mut out = Vec::new();
        visit(&self.steps, &mut out);
        out
    }
    /// Environment loader views replace linker-cache updates, but no other
    /// host action may be discarded, including actions in inactive branches.
    pub fn has_actions_other_than_linker_cache(&self) -> bool {
        fn visit(steps: &[Step]) -> bool {
            steps.iter().any(|step| match step {
                Step::Exit | Step::Success | Step::Errexit => false,
                Step::Action(action) => !action.managed_effect(),
                Step::If { branches, otherwise } => {
                    if branches.first().is_some_and(|(condition, _)| matches!(condition, Condition::UserNamespace { .. })) { false }
                    else { branches.iter().any(|(_, steps)| visit(steps)) || visit(otherwise) }
                },
                Step::Case { arms } => arms.iter().any(|(_, steps)| visit(steps)),
            })
        }
        visit(&self.steps)
    }

    pub fn has_host_actions(&self) -> bool {
        fn visit(steps: &[Step]) -> bool {
            steps.iter().any(|s| match s {
                Step::Action(_) => true,
                Step::If {
                    branches,
                    otherwise,
                } => branches.iter().any(|(_, b)| visit(b)) || visit(otherwise),
                Step::Case { arms } => arms.iter().any(|(_, b)| visit(b)),
                Step::Exit | Step::Success | Step::Errexit => false,
            })
        }
        visit(&self.steps)
    }
}
pub fn compile(text: &str) -> SpmResult<CompiledScript> {
    if let Some(first) = text.lines().next().and_then(|l| l.strip_prefix("#!")) {
        let words: Vec<_> = first.split_whitespace().collect();
        if !matches!(
            words.as_slice(),
            ["/bin/sh" | "/usr/bin/sh" | "/bin/bash" | "/usr/bin/bash"]
                | [
                    "/bin/sh" | "/usr/bin/sh" | "/bin/bash" | "/usr/bin/bash",
                    "-e"
                ]
        ) {
            return Err(unsupported(
                "non-shell interpreter or unsupported interpreter flags",
            ));
        }
    }
    if text.contains('\0') {
        return Err(unsupported("NUL in script"));
    }
    // Bound the parser input, including recursion, before a recursive shell AST is built.
    if text.len() > 64 * 1024 || text.bytes().filter(|b| matches!(b, b'(' | b'{')).count() > 64 {
        return Err(unsupported("script exceeds native recipe parser limits"));
    }
    // Reject deeply nested shell structures before parsing. Conservative and never evaluates input.
    let nesting_tokens = text
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|s| matches!(*s, "if" | "case" | "while" | "for" | "until"));
    if nesting_tokens.count() > 64 {
        return Err(unsupported("too many control structures"));
    }
    let mut steps = if text.lines().next().is_some_and(|line| line.starts_with("#!") && line.split_whitespace().skip(1).any(|arg| arg == "-e")) { vec![Step::Errexit] } else { Vec::new() };
    for command in DefaultParser::new(Lexer::new(text.chars())) {
        let command = command.map_err(|e| unsupported(format!("shell syntax: {e}")))?;
        steps.extend(compile_command(&command, 0)?);
    }
    validate_error_semantics(&steps, false)?;
    Ok(CompiledScript {
        digest: blake3::hash(text.as_bytes()).to_hex().to_string(),
        steps,
    })
}
fn command_part(command: &TopLevelCommand<String>) -> SpmResult<&DefaultPipeableCommand> {
    let Command::List(list) = &command.0 else {
        return Err(unsupported("background job"));
    };
    if !list.rest.is_empty() {
        return Err(unsupported(
            "conditional command chain (&&/||); error suppression is not supported",
        ));
    }
    let ListableCommand::Single(part) = &list.first else {
        return Err(unsupported("pipeline or negation"));
    };
    Ok(part)
}
fn compile_commands(commands: &[TopLevelCommand<String>], depth: usize) -> SpmResult<Vec<Step>> {
    let mut result = Vec::new();
    for command in commands {
        result.extend(compile_command(command, depth)?);
    }
    Ok(result)
}
fn compile_command(command: &TopLevelCommand<String>, depth: usize) -> SpmResult<Vec<Step>> {
    if depth > 16 {
        return Err(unsupported("control nesting exceeds 16"));
    }
    match command_part(command)? {
        PipeableCommand::Simple(simple) => {
            let words = simple_words(simple, false)?;
            let output = output_policy(simple)?;
            let mut steps = compile_simple(&words)?;
            if output != OutputPolicy::default() {
                for step in &mut steps {
                    if let Step::Action(action) = step { *action = NativeAction::WithOutput { action: Box::new(action.clone()), output }; }
                }
            }
            Ok(steps)
        },
        PipeableCommand::Compound(compound) => {
            if !compound.io.is_empty() {
                return Err(unsupported("compound redirection"));
            }
            match &compound.kind {
                CompoundCommandKind::If {
                    conditionals,
                    else_branch,
                } => {
                    let mut branches = Vec::new();
                    for branch in conditionals {
                        if branch.guard.len() != 1 {
                            return Err(unsupported("compound if guard"));
                        }
                        let condition = compile_condition(&branch.guard[0])?;
                        branches.push((condition, compile_commands(&branch.body, depth + 1)?));
                    }
                    if branches.iter().any(|(condition, _)| matches!(condition, Condition::UserNamespace { .. })) && (branches.len() != 1 || branches.iter().any(|(_, body)| contains_exit(body))) {
                        return Err(unsupported("runtime namespace condition with elif/exit semantics"));
                    }
                    Ok(vec![Step::If {
                        branches,
                        otherwise: compile_commands(
                            else_branch.as_deref().unwrap_or_default(),
                            depth + 1,
                        )?,
                    }])
                }
                CompoundCommandKind::Case { word, arms } => {
                    if word_value(word, true)? != "\0PHASE" {
                        return Err(unsupported("case must inspect $1"));
                    }
                    let mut result = Vec::new();
                    for arm in arms {
                        let patterns: Vec<_> = arm
                            .patterns
                            .iter()
                            .map(|w| {
                                if matches!(
                                    &w.0,
                                    ComplexWord::Single(Word::Simple(SimpleWord::Star))
                                ) {
                                    Ok("\0ANY".into())
                                } else {
                                    word_value(w, false)
                                }
                            })
                            .collect::<SpmResult<_>>()?;
                        for p in &patterns {
                            if !matches!(
                                p.as_str(),
                                "configure"
                                    | "install"
                                    | "upgrade"
                                    | "remove"
                                    | "purge"
                                    | "abort-upgrade"
                                    | "abort-remove"
                                    | "deconfigure"
                                    | "triggered"
                                    | "\0ANY"
                            ) {
                                return Err(unsupported("unknown phase pattern"));
                            }
                        }
                        result.push((patterns, compile_commands(&arm.body, depth + 1)?));
                    }
                    Ok(vec![Step::Case { arms: result }])
                }
                _ => Err(unsupported("loop, function or subshell")),
            }
        }
        _ => Err(unsupported("function definition")),
    }
}
fn word_value(word: &TopLevelWord<String>, phase: bool) -> SpmResult<String> {
    fn simple(w: &DefaultSimpleWord, phase: bool) -> SpmResult<String> {
        match w {
            SimpleWord::Literal(s) | SimpleWord::Escaped(s) => Ok(s.clone()),
            SimpleWord::Param(Parameter::Positional(1)) if phase => Ok("\0PHASE".into()),
            SimpleWord::Colon => Ok(":".into()),
            SimpleWord::SquareOpen if phase => Ok("[".into()),
            SimpleWord::SquareClose if phase => Ok("]".into()),

            _ => Err(unsupported("variable, substitution or wildcard expansion")),
        }
    }
    fn fragment(w: &DefaultWord, phase: bool) -> SpmResult<String> {
        match w {
            Word::SingleQuoted(s) => Ok(s.clone()),
            Word::Simple(s) => simple(s, phase),
            Word::DoubleQuoted(parts) => parts.iter().map(|s| simple(s, phase)).collect(),
        }
    }
    match &word.0 {
        ComplexWord::Single(w) => fragment(w, phase),
        ComplexWord::Concat(parts) => parts.iter().map(|w| fragment(w, phase)).collect(),
    }
}
fn simple_words(command: &DefaultSimpleCommand, phase: bool) -> SpmResult<Vec<String>> {
    if command.redirects_or_env_vars.iter().any(|part| matches!(part, RedirectOrEnvVar::EnvVar(..))) {
        return Err(unsupported("environment assignment"));
    }
    output_policy(command)?;
    command
        .redirects_or_cmd_words
        .iter()
        .filter_map(|item| match item {
            RedirectOrCmdWord::CmdWord(w) => Some(word_value(w, phase)),
            RedirectOrCmdWord::Redirect(_) => None,
        })
        .collect()
}
fn condition(args: &[String]) -> SpmResult<Condition> {
    let normalized;
    let args = if args.first().is_some_and(|word| word == "test") {
        normalized = std::iter::once("[".to_string()).chain(args.iter().skip(1).cloned()).chain(std::iter::once("]".to_string())).collect::<Vec<_>>();
        normalized.as_slice()
    } else { args };
    let words: Vec<_> = args.iter().map(String::as_str).collect();
    match words.as_slice() {
        ["true" | ":"] => Ok(Condition::Constant(true)),
        ["false"] => Ok(Condition::Constant(false)),
        ["[", "\0PHASE", op @ ("=" | "!="), value, "]"]
            if matches!(
                *value,
                "configure" | "install" | "upgrade" | "remove" | "purge" | "triggered"
            ) =>
        {
            Ok(Condition::Phase((*value).into(), *op == "="))
        }
        ["[", op @ ("-e" | "-f" | "-d" | "-x" | "-L" | "-h"), path, "]"] if valid_path(path) => {
            // Kernel and host-state probes are not payload file predicates.
            if ["/proc", "/sys", "/dev", "/run"].iter().any(|prefix| Path::new(path).starts_with(prefix)) && *path != "/run/systemd/system" {
                return Err(unsupported("host/kernel file probe requires a separate runtime or integration decision"));
            }
            let kind = match *op { "-e" => FilePredicate::Exists, "-f" => FilePredicate::Regular, "-d" => FilePredicate::Directory, "-x" => FilePredicate::Executable, _ => FilePredicate::Symlink };
            Ok(Condition::File { path: (*path).into(), kind })
        },
        ["[", "-x", path, "]"] if matches!(*path, "/sbin/ldconfig" | "/usr/sbin/ldconfig") => {
            Ok(Condition::Executable((*path).into()))
        }
        _ => Err(unsupported(format!("unmodeled condition {:?}; conditional commands must be translated with their success/failure semantics before activation", words))),
    }
}
fn valid_path(path: &str) -> bool {
    Path::new(path).is_absolute()
        && !path.contains('\0')
        && !path.chars().any(char::is_control)
        && !Path::new(path)
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
}
fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 31
        && name.bytes().enumerate().all(|(i, b)| {
            b.is_ascii_lowercase() || b == b'_' || (i > 0 && (b.is_ascii_digit() || b == b'-'))
        })
}
fn numeric(s: &str) -> SpmResult<u32> {
    s.parse().map_err(|_| unsupported("expected numeric ID"))
}
fn compile_simple(args: &[String]) -> SpmResult<Vec<Step>> {
    let a: Vec<_> = args.iter().map(String::as_str).collect();
    let action = match a.as_slice() {
        [":" | "true"] => return Ok(vec![Step::Success]),
        ["set", "-e" | "-eu"] => return Ok(vec![Step::Errexit]),
        ["exit", "0"] => return Ok(vec![Step::Exit]),
        ["unshare" | "/usr/bin/unshare", ..] => return Err(SpmError::RuntimeRequirement("Namespace capability probes belong to runtime, not private installation script execution".into())),
        ["ldconfig" | "/sbin/ldconfig" | "/usr/sbin/ldconfig"] => NativeAction::LinkerCache,
        ["systemctl" | "/bin/systemctl" | "/usr/bin/systemctl", "daemon-reload"] => {
            NativeAction::ReloadServices
        }
        ["systemctl" | "/bin/systemctl" | "/usr/bin/systemctl", op @ ("start" | "stop" | "enable" | "disable" | "restart"), unit] =>
        {
            crate::integration::system::validate_unit(unit)?;
            NativeAction::Service {
                operation: (*op).into(),
                unit: (*unit).into(),
            }
        }
        ["ln" | "/bin/ln" | "/usr/bin/ln", "-s" | "-sf" | "-fs" | "-snf", source, target]
            if valid_path(source) && valid_path(target) && ["/usr/bin", "/bin", "/usr/local/bin"].iter().any(|dir| Path::new(target).parent() == Some(Path::new(dir))) => NativeAction::ApplicationLink { source: (*source).into(), target: (*target).into() },
        ["xdg-desktop-menu" | "/usr/bin/xdg-desktop-menu", "install", source]
        | ["xdg-desktop-menu" | "/usr/bin/xdg-desktop-menu", "install", "--novendor", source]
            if valid_path(source) && source.ends_with(".desktop") => NativeAction::DesktopRegistration { source: (*source).into() },
        ["update-desktop-database" | "/usr/bin/update-desktop-database"] => NativeAction::DesktopDatabase { directory: "/usr/share/applications".into() },
        ["update-desktop-database" | "/usr/bin/update-desktop-database", directory]
            if *directory == "/usr/share/applications" => NativeAction::DesktopDatabase { directory: (*directory).into() },
        ["xdg-mime" | "/usr/bin/xdg-mime", "install", "--mode", "system", source]
        | ["xdg-mime" | "/usr/bin/xdg-mime", "install", source]
            if valid_path(source) && source.ends_with(".xml") => NativeAction::MimeRegistration { source: (*source).into() },
        ["update-mime-database" | "/usr/bin/update-mime-database", directory]
            if *directory == "/usr/share/mime" => NativeAction::MimeDatabase { directory: (*directory).into() },
        ["chmod" | "/bin/chmod" | "/usr/bin/chmod", mode, path]
            if matches!(*mode, "755" | "0755" | "644" | "0644") && valid_path(path) => NativeAction::FileMode { path: (*path).into(), mode: u32::from_str_radix(mode, 8).map_err(|_| unsupported("invalid file mode"))? },
        ["chmod" | "/bin/chmod" | "/usr/bin/chmod", mode, path]
            if matches!(*mode, "4755" | "04755" | "u+s") && valid_path(path) => NativeAction::RequireSetid { path: (*path).into(), mode: if *mode == "u+s" { 0o4000 } else { 0o4755 } },
        ["apparmor_parser" | "/sbin/apparmor_parser" | "/usr/sbin/apparmor_parser", ..] => NativeAction::RequireHostIntegration { description: format!("AppArmor command {:?} requires separately reviewed host integration", a) },
        ["groupadd" | "/usr/sbin/groupadd", "--system", name] if valid_name(name) => {
            NativeAction::Group {
                name: (*name).into(),
                gid: None,
            }
        }
        ["groupadd" | "/usr/sbin/groupadd", "--system", "--gid", gid, name] if valid_name(name) => {
            NativeAction::Group {
                name: (*name).into(),
                gid: Some(numeric(gid)?),
            }
        }
        ["useradd" | "/usr/sbin/useradd", "--system", "--gid", group, "--home-dir", home, "--shell", shell, name]
            if valid_name(name)
                && valid_name(group)
                && valid_path(home)
                && matches!(*shell, "/sbin/nologin" | "/usr/sbin/nologin" | "/bin/false") =>
        {
            NativeAction::User {
                name: (*name).into(),
                uid: None,
                group: (*group).into(),
                home: (*home).into(),
                shell: (*shell).into(),
            }
        }
        ["install" | "/usr/bin/install", "-d", "-m", mode, "-o", uid, "-g", gid, path]
            if valid_path(path) && *path != "/" =>
        {
            let mode =
                u32::from_str_radix(mode, 8).map_err(|_| unsupported("invalid directory mode"))?;
            if mode & !0o777 != 0 {
                return Err(unsupported("special directory permissions"));
            }
            NativeAction::Directory {
                path: (*path).into(),
                mode,
                uid: numeric(uid)?,
                gid: numeric(gid)?,
            }
        }
        _ => {
            return Err(unsupported(format!(
                "operation {} (or its arguments)",
                a.first().unwrap_or(&"<empty>")
            )))
        }
    };
    Ok(vec![Step::Action(action)])
}

fn output_policy(command: &DefaultSimpleCommand) -> SpmResult<OutputPolicy> {
    let mut policy = OutputPolicy::default();
    let leading = command.redirects_or_env_vars.iter().filter_map(|item| match item { RedirectOrEnvVar::Redirect(r) => Some(r), _ => None });
    let trailing = command.redirects_or_cmd_words.iter().filter_map(|item| match item { RedirectOrCmdWord::Redirect(r) => Some(r), _ => None });
    for redirect in leading.chain(trailing) {
        let (fd, target) = match redirect {
            Redirect::Write(fd, word) | Redirect::Append(fd, word) if word_value(word, false)? == "/dev/null" => (fd.unwrap_or(1), OutputTarget::Null),
            Redirect::DupWrite(fd, word) => {
                let target = match word_value(word, false)?.as_str() { "1" => policy.stdout, "2" => policy.stderr, _ => return Err(unsupported("descriptor closure or duplication outside stdout/stderr")) };
                (fd.unwrap_or(1), target)
            }
            _ => return Err(unsupported("redirection must be stdout/stderr suppression to /dev/null or descriptor duplication")),
        };
        match fd { 1 => policy.stdout = target, 2 => policy.stderr = target, _ => return Err(unsupported("redirection of non-output descriptor")) }
    }
    Ok(policy)
}

fn compile_condition(command: &TopLevelCommand<String>) -> SpmResult<Condition> {
    let Command::List(list) = &command.0 else { return Err(unsupported("background condition")); };
    let mut condition = compile_guard_part(&list.first, 0)?;
    for next in &list.rest {
        let (and, part) = match next { AndOr::And(part) => (true, part), AndOr::Or(part) => (false, part) };
        let right = compile_guard_part(part, 0)?;
        // Deferred probes cannot be collapsed into an installation-time boolean.
        if runtime_condition(&condition) || runtime_condition(&right) {
            return Err(unsupported("compound runtime probe requires an explicit runtime policy"));
        }
        condition = if and { Condition::And(Box::new(condition), Box::new(right)) } else { Condition::Or(Box::new(condition), Box::new(right)) };
    }
    Ok(condition)
}
fn runtime_condition(condition: &Condition) -> bool {
    match condition {
        Condition::UserNamespace { .. } => true,
        Condition::Not(c) => runtime_condition(c),
        Condition::And(a, b) | Condition::Or(a, b) => runtime_condition(a) || runtime_condition(b),
        _ => false,
    }
}
fn compile_guard_part(command: &DefaultListableCommand, depth: usize) -> SpmResult<Condition> {
    if depth > 16 { return Err(unsupported("guard nesting exceeds 16")); }
    let (part, negated) = match command {
        ListableCommand::Single(part) => (part, false),
        ListableCommand::Pipe(negated, commands) if commands.len() == 1 => (&commands[0], *negated),
        _ => return Err(unsupported("pipeline condition")),
    };
    let mut result = match part {
        PipeableCommand::Simple(simple) => {
            let words = simple_words(simple, true)?;
            let args: Vec<_> = words.iter().map(String::as_str).collect();
            if matches!(args.as_slice(), ["unshare" | "/usr/bin/unshare", "-Ur" | "-rU" | "--user", "true" | "/bin/true" | "/usr/bin/true"]
                | ["unshare" | "/usr/bin/unshare", "-U", "-r", "true" | "/bin/true" | "/usr/bin/true"]) {
                return Ok(Condition::UserNamespace { negated });
            }
            if matches!(args.first(), Some(&"unshare" | &"/usr/bin/unshare")) {
                return Err(SpmError::RuntimeRequirement("Unmodelled user-namespace probe; do not evaluate it in the installation sandbox".into()));
            }
            condition(&words)?
        }
        PipeableCommand::Compound(compound) if compound.io.is_empty() => {
            let commands = match &compound.kind {
                CompoundCommandKind::Brace(commands) | CompoundCommandKind::Subshell(commands) if commands.len() == 1 => commands,
                _ => return Err(unsupported("guard groups must contain one pure condition list")),
            };
            // Group recursion retains the global parse-depth bound and does not run a shell.
            let Command::List(list) = &commands[0].0 else { return Err(unsupported("background guard")); };
            let mut grouped = compile_guard_part(&list.first, depth + 1)?;
            for next in &list.rest {
                let (and, part) = match next { AndOr::And(p) => (true, p), AndOr::Or(p) => (false, p) };
                let right = compile_guard_part(part, depth + 1)?;
                if runtime_condition(&grouped) || runtime_condition(&right) { return Err(unsupported("compound runtime probe requires an explicit runtime policy")); }
                grouped = if and { Condition::And(Box::new(grouped), Box::new(right)) } else { Condition::Or(Box::new(grouped), Box::new(right)) };
            }
            grouped
        }
        _ => return Err(unsupported("non-test guard")),
    };
    if negated {
        result = match result { Condition::UserNamespace { negated } => Condition::UserNamespace { negated: !negated }, other => Condition::Not(Box::new(other)) };
    }
    Ok(result)
}

fn contains_exit(steps: &[Step]) -> bool {
    steps.iter().any(|step| match step { Step::Exit => true, Step::If { branches, otherwise } => branches.iter().any(|(_, body)| contains_exit(body)) || contains_exit(otherwise), Step::Case { arms } => arms.iter().any(|(_, body)| contains_exit(body)), _ => false })
}

/// The executor is fail-fast. Reject shell sequences whose lack of errexit would
/// mask a previous failure, instead of changing their status/control semantics.
fn validate_error_semantics(steps: &[Step], mut errexit: bool) -> SpmResult<bool> {
    let mut effect = false;
    for step in steps {
        match step {
            Step::Errexit => {
                if effect && !errexit { return Err(unsupported("set -e after an effect could mask a previous failure")); }
                errexit = true;
            }
            Step::Success | Step::Exit if effect && !errexit => return Err(unsupported("success/exit after an effect without errexit")),
            Step::Action(_) => {
                if effect && !errexit { return Err(unsupported("multiple effects without explicit errexit")); }
                effect = true;
            }
            Step::If { branches, otherwise } => {
                if effect && branches.iter().any(|(condition, _)| condition.reads_payload()) {
                    return Err(unsupported("payload condition after an effect requires sequential native evaluation; preparation must not evaluate it against stale filesystem state"));
                }
                if effect && !errexit { return Err(unsupported("conditional after an effect without errexit")); }
                if branches.iter().any(|(condition, _)| matches!(condition, Condition::UserNamespace { .. })) && contains_exit(otherwise) {
                    return Err(unsupported("exit inside a deferred namespace branch"));
                }
                for (_, body) in branches { effect |= validate_error_semantics(body, errexit)?; }
                effect |= validate_error_semantics(otherwise, errexit)?;
            }
            Step::Case { arms } => {
                if effect && !errexit { return Err(unsupported("case after an effect without errexit")); }
                for (_, body) in arms { effect |= validate_error_semantics(body, errexit)?; }
            }
            _ => {},
        }
    }
    Ok(effect)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn pure_guard_lists_preserve_shell_associativity_and_grouping() {
        let root = tempfile::tempdir().unwrap();
        for (guard, expected) in [
            ("true || false && false", false),
            ("false && true || true", true),
            ("! { true || false; }", false),
            ("{ true || false; } && ! false", true),
            ("(false || true) && true", true),
        ] {
            let script = compile(&format!("if {guard}; then ldconfig; fi")).unwrap();
            assert_eq!(script.actions("configure", root.path()).len(), usize::from(expected), "{guard}");
        }
        let script = compile("if ! { [ \"$1\" != configure ] || false; }; then ldconfig; fi").unwrap();
        assert!(script.uses_phase_argument());
        assert_eq!(script.actions("configure", root.path()).len(), 1);
        assert!(script.actions("remove", root.path()).is_empty());
    }

    #[test]
    fn file_guards_use_virtual_absolute_links_and_dangling_link_semantics() {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("usr/bin")).unwrap();
        std::fs::create_dir(root.path().join("opt")).unwrap();
        std::fs::write(root.path().join("opt/tool"), "payload").unwrap();
        std::os::unix::fs::symlink("/opt/tool", root.path().join("usr/bin/tool")).unwrap();
        std::os::unix::fs::symlink("/missing", root.path().join("usr/bin/dangling")).unwrap();
        let script = compile("if [ -L /usr/bin/tool ] && test -f /usr/bin/tool && ! [ -e /usr/bin/dangling ] && [ -L /usr/bin/dangling ]; then ldconfig; fi").unwrap();
        assert_eq!(script.actions("configure", root.path()).len(), 1);
        std::fs::remove_file(root.path().join("opt/tool")).unwrap();
        assert!(script.actions("configure", root.path()).is_empty());
        std::os::unix::fs::symlink("../../../../outside", root.path().join("usr/bin/escape")).unwrap();
        let script = compile("if [ -e /usr/bin/escape ]; then ldconfig; fi").unwrap();
        assert!(script.actions("configure", root.path()).is_empty());
    }

    #[test]
    fn guard_extensions_do_not_execute_effects_or_hide_runtime_decisions() {
        for script in [
            "if true || curl https://example.invalid; then ldconfig; fi",
            "if { ldconfig; true; }; then ldconfig; fi",
            "if true | false; then ldconfig; fi",
            "if [ -e /proc/self/ns/user ]; then ldconfig; fi",
            "if true && unshare --user true; then ldconfig; fi",
            "if ! { unshare --user true; } || true; then ldconfig; fi",
            "set -e; chmod 755 /opt/tool; if [ -x /opt/tool ]; then ldconfig; fi",
        ] { assert!(compile(script).is_err(), "{script}"); }
        let script = compile("if ! { unshare --user true; }; then chmod 4755 /opt/helper; fi").unwrap();
        assert!(matches!(script.actions("configure", Path::new("/"))[0], NativeAction::DeferredUserNamespace { .. }));
    }

    #[test]
    fn masked_failures_are_rejected_instead_of_becoming_fail_fast_success() {
        for script in [
            "ldconfig; true",
            "ldconfig; exit 0",
            "systemctl daemon-reload; systemctl start app.service",
            "ldconfig; set -e",
        ] {
            assert!(compile(script).is_err(), "{script}");
        }
        assert!(compile("set -e\nldconfig; exit 0").is_ok());
    }
    #[test]
    fn phase_branches_and_exit_have_shell_control_semantics() {
        let script=compile("set -e\nif [ \"$1\" = configure ]; then systemctl start app.service; else systemctl stop app.service; fi\nexit 0\nsystemctl enable app.service").unwrap();
        assert_eq!(
            script.actions("configure", Path::new("/")),
            vec![NativeAction::Service {
                operation: "start".into(),
                unit: "app.service".into()
            }]
        );
        assert_eq!(
            script.actions("remove", Path::new("/")),
            vec![NativeAction::Service {
                operation: "stop".into(),
                unit: "app.service".into()
            }]
        );
    }
    #[test]
    fn case_preserves_order_and_validates_inactive_arms() {
        let text="case \"$1\" in configure) systemctl start app.service ;; remove|purge) systemctl stop app.service ;; *) : ;; esac";
        let script = compile(text).unwrap();
        assert_eq!(
            script.actions("purge", Path::new("/")),
            vec![NativeAction::Service {
                operation: "stop".into(),
                unit: "app.service".into()
            }]
        );
        assert!(
            compile("case \"$1\" in configure) true ;; remove) sh -c 'rpm -i x' ;; esac").is_err()
        );
    }
    #[test]
    fn injections_and_unsupported_syntax_never_compile() {
        for text in [
            "systemctl start $(echo app.service)",
            "systemctl start `echo app.service`",
            "systemctl start $UNIT",
            "systemctl start app.service > /tmp/evil",
            "systemctl start app.service; rpm -i hidden",
            "systemctl start app.service || true",
            "if [ \"$1\" = configure ]; then :; else apt-get install x; fi",
            "install -d -m 0755 -o 0 -g 0 /var/lib/*",
            "install -d -m 0755 -o 0 -g 0 /var/lib/[abc]",
            "systemctl start app.service &",
            "f() { rpm -i x; }; f",
            "eval 'true'",
            "for x in a; do true; done",
            "exit 0; /tmp/renamed-engine x",
        ] {
            assert!(compile(text).is_err(), "{text}");
        }
    }
    #[test]
    fn native_plan_creates_directory_and_records_completion_without_a_shell() {
        use std::os::unix::fs::MetadataExt;
        let t = tempfile::tempdir().unwrap();
        std::fs::create_dir(t.path().join("var")).unwrap();
        let uid = unsafe { libc::geteuid() };
        let gid = unsafe { libc::getegid() };
        let text = format!("install -d -m 0750 -o {uid} -g {gid} /var/app");
        let script = compile(&text).unwrap();
        super::super::executor::execute(&script, "configure", t.path(), &t.path().join("records"))
            .unwrap();
        let m = std::fs::metadata(t.path().join("var/app")).unwrap();
        assert_eq!(m.mode() & 0o777, 0o750);
        assert_eq!(m.uid(), uid);
        let record = std::fs::read_dir(t.path().join("records"))
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        let value: serde_json::Value =
            serde_json::from_slice(&std::fs::read(record).unwrap()).unwrap();
        assert_eq!(value["completed"], 1);
        assert_eq!(value["status"], "completed");
        assert!(compile(&(text + "; /tmp/forbidden-engine")).is_err());
    }
    #[test]
    fn native_account_recipe_applies_all_account_databases_in_an_isolated_root() {
        use std::os::unix::fs::PermissionsExt;
        let t = tempfile::tempdir().unwrap();
        std::fs::create_dir(t.path().join("etc")).unwrap();
        for (name, text) in [
            ("passwd", "root:x:0:0::/root:/bin/sh\n"),
            ("group", "root:x:0:\n"),
            ("shadow", "root:!:0:0:99999:7:::\n"),
            ("gshadow", "root:!::\n"),
        ] {
            let p = t.path().join("etc").join(name);
            std::fs::write(&p, text).unwrap();
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let script=compile("set -e\ncase \"$1\" in configure) groupadd --system app; useradd --system --gid app --home-dir /var/lib/app --shell /usr/sbin/nologin app ;; esac").unwrap();
        let dir = t.path().join("records");
        super::super::executor::execute(&script, "configure", t.path(), &dir).unwrap();
        super::super::executor::execute(&script, "configure", t.path(), &dir).unwrap();
        let passwd = std::fs::read_to_string(t.path().join("etc/passwd")).unwrap();
        assert_eq!(passwd.lines().filter(|l| l.starts_with("app:")).count(), 1);
        assert!(passwd.contains("app:x:100:100::/var/lib/app:/usr/sbin/nologin\n"));
        assert!(std::fs::read_to_string(t.path().join("etc/shadow"))
            .unwrap()
            .contains("app:!:"));
        assert!(std::fs::read_to_string(t.path().join("etc/gshadow"))
            .unwrap()
            .contains("app:!::"));
    }
    #[test]
    fn nonhost_install_rejects_actions_even_in_inactive_branch() {
        let scripts = crate::package::scripts::Scripts {
            postinst: Some("if [ \"$1\" = remove ]; then systemctl stop app.service; fi".into()),
            ..Default::default()
        };
        assert!(super::super::preflight_nonhost("app", &scripts).is_err());
    }
    #[test]
    fn directory_schema_rejects_unmodeled_tmpfile_types() {
        assert!(serde_json::from_str::<crate::types::TmpfileEntry>(r#"{"type":"f","path":"/var/app","mode":"0755","uid":"0","gid":"0","age":null,"argument":null}"#).is_err());
    }
    #[test]
    fn non_shell_interpreter_is_not_accepted_as_a_shell_recipe() {
        assert!(compile("#!/usr/bin/python3\ntrue\n").is_err());
    }
}
