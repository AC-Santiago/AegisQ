//! Installs the instructions for coding agents. See `docs/adr/0004-cli-skills.md`.

use std::ffi::OsStr;
use std::io::{self, ErrorKind, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::{env, fs};

use crate::files::Output;
use crate::{Args, Failure, Res, at, fail};

const SKILL: &str = include_str!("../skills/aegisq/SKILL.md");

struct Agent {
    name: &'static str,
    /// Where it reads skills, from the folder of the project.
    project: &'static str,
    /// The same, from the home folder.
    user: &'static str,
}

const fn agent(name: &'static str, project: &'static str, user: &'static str) -> Agent {
    Agent {
        name,
        project,
        user,
    }
}

const SHARED: &str = ".agents/skills";
const AGENTS: [Agent; 8] = [
    agent("claude-code", ".claude/skills", ".claude/skills"),
    agent("codex", SHARED, SHARED),
    agent("cursor", SHARED, SHARED),
    agent("github-copilot", SHARED, SHARED),
    agent("gemini-cli", SHARED, SHARED),
    agent("opencode", SHARED, SHARED),
    agent("pi", SHARED, SHARED),
    agent("antigravity", SHARED, ".gemini/config/skills"),
];

impl Agent {
    fn folder(&self, user: bool) -> Res<PathBuf> {
        if !user {
            return Ok(Path::new(self.project).join("aegisq"));
        }
        let moved = env::var_os("CLAUDE_CONFIG_DIR").filter(|dir| !dir.is_empty());
        if let ("claude-code", Some(dir)) = (self.name, moved) {
            return Ok(Path::new(&dir).join("skills/aegisq"));
        }
        match env::home_dir().filter(|home| !home.as_os_str().is_empty()) {
            Some(home) => Ok(home.join(self.user).join("aegisq")),
            None => fail(1, "the system does not say which is your home folder"),
        }
    }
}

/// A folder for the skill, and the agents that read it.
struct Place {
    folder: PathBuf,
    user: bool,
    agents: String,
}

/// Several agents share a folder, and each folder appears once.
fn places(chosen: &[&Agent], user: bool) -> Res<Vec<Place>> {
    let mut places: Vec<Place> = Vec::new();
    for agent in chosen {
        let folder = agent.folder(user)?;
        if places.iter().any(|place| place.folder == folder) {
            continue;
        }
        let mut readers = Vec::new();
        for other in &AGENTS {
            if other.folder(user)? == folder {
                readers.push(other.name);
            }
        }
        places.push(Place {
            folder,
            user,
            agents: readers.join(", "),
        });
    }
    Ok(places)
}

#[derive(Clone, Copy, PartialEq)]
enum State {
    Missing,
    Same,
    Different,
}

impl Place {
    fn file(&self) -> PathBuf {
        self.folder.join("SKILL.md")
    }

    fn state(&self) -> Res<State> {
        // Another tool made the link: a change here would reach the folder it points to.
        if self.folder.is_symlink() {
            return fail(
                1,
                format!("{}: is a link. Remove it first", self.folder.display()),
            );
        }
        // `.claude/skills` can be a link to `.agents/skills`, but not to the folder of the user:
        // --project would change the skill of all the projects.
        if !self.user {
            let here = fs::canonicalize(".").map_err(at(Path::new(".")))?;
            let real = self.folder.ancestors().find_map(|f| f.canonicalize().ok());
            if real.is_some_and(|real| !real.starts_with(here)) {
                return fail(
                    1,
                    format!(
                        "{}: a link takes it out of this folder. Remove the link, or use --user",
                        self.folder.display()
                    ),
                );
            }
        }
        match fs::read(self.file()) {
            Ok(text) if text == SKILL.as_bytes() => Ok(State::Same),
            Ok(_) => Ok(State::Different),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(State::Missing),
            Err(e) => Err(at(&self.file())(e)),
        }
    }
}

pub fn run(args: &Args) -> Res<String> {
    match args.action.as_deref().and_then(OsStr::to_str) {
        Some("add") => add(args),
        Some("list") => list(args),
        Some("remove") => remove(args),
        _ => fail(2, "skills needs add, list or remove"),
    }
}

const OPTIONS: [&str; 4] = ["--agent", "--user", "--project", "--force"];

/// The chosen places and their state. Any problem appears before the first change.
fn chosen(args: &Args) -> Res<Vec<(Place, State)>> {
    args.allow(&OPTIONS)?;
    if args.user && args.project {
        return fail(2, "--user and --project cannot be used together");
    }
    let mut agents = Vec::new();
    for name in &args.agents {
        match AGENTS.iter().find(|agent| agent.name == name) {
            Some(agent) => agents.push(agent),
            None => {
                let names = AGENTS.map(|agent| agent.name).join(", ");
                return fail(2, format!("--agent must be one of: {names}"));
            }
        }
    }
    if agents.is_empty() {
        agents = ask_agents()?;
    }
    let user = args.user || (!args.project && ask_user()?);

    let mut found = Vec::new();
    for place in places(&agents, user)? {
        let state = place.state()?;
        if state == State::Different && !args.force {
            return fail(
                1,
                format!(
                    "{}: is not the one in this version: it is from another one, or someone \
                     changed it (use --force to go on)",
                    place.file().display()
                ),
            );
        }
        found.push((place, state));
    }
    Ok(found)
}

fn install(place: &Place, force: bool) -> Res<()> {
    fs::create_dir_all(&place.folder).map_err(at(&place.folder))?;
    let mut output = Output::create(place.file(), false, force)?;
    output.write(SKILL.as_bytes())?;
    output.publish()
}

/// An error in one folder does not hide what was already done in the others.
fn after(done: &[String]) -> impl Fn(Failure) -> Failure + '_ {
    move |Failure(code, text)| Failure(code, [done, &[text]].concat().join("\n"))
}

fn add(args: &Args) -> Res<String> {
    let mut lines = Vec::new();
    for (place, state) in chosen(args)? {
        let (file, agents) = (place.file(), &place.agents);
        if state == State::Same {
            lines.push(format!("{}: already up to date", file.display()));
            continue;
        }
        install(&place, args.force).map_err(after(&lines))?;
        lines.push(format!(
            "{}: installed for {agents}. Start a new session to use it",
            file.display()
        ));
    }
    Ok(lines.join("\n"))
}

fn remove(args: &Args) -> Res<String> {
    let mut lines = Vec::new();
    for (place, state) in chosen(args)? {
        let (file, agents) = (place.file(), &place.agents);
        if state == State::Missing {
            lines.push(format!("{}: not installed", file.display()));
            continue;
        }
        fs::remove_file(&file)
            .map_err(at(&file))
            .map_err(after(&lines))?;
        // It fails if someone keeps other files there, and they must stay.
        let _ = fs::remove_dir(&place.folder);
        lines.push(format!("{}: removed for {agents}", file.display()));
    }
    Ok(lines.join("\n"))
}

fn list(args: &Args) -> Res<String> {
    args.allow(&[])?;
    let all: Vec<&Agent> = AGENTS.iter().collect();
    let mut lines = Vec::new();
    for user in [true, false] {
        for place in places(&all, user)? {
            let state = match place.state() {
                Ok(State::Missing) => continue,
                Ok(State::Same) => "up to date",
                Ok(State::Different) => "not the one in this version",
                Err(Failure(_, text)) => {
                    lines.push(text);
                    continue;
                }
            };
            let (file, agents) = (place.file(), &place.agents);
            lines.push(format!("{}: {state}, for {agents}", file.display()));
        }
    }
    if lines.is_empty() {
        lines.push("The skill is not installed for you or in this folder".into());
    }
    Ok(lines.join("\n"))
}

fn ask(question: &str) -> Res<String> {
    if !io::stdin().is_terminal() || !io::stderr().is_terminal() {
        return fail(
            2,
            "without a terminal, this needs --agent, and --user or --project",
        );
    }
    let cannot = |e| Failure(1, format!("cannot ask: {e}"));
    write!(io::stderr(), "{question}").map_err(cannot)?;
    let mut answer = String::new();
    io::stdin().read_line(&mut answer).map_err(cannot)?;
    Ok(answer.trim().to_lowercase())
}

fn ask_agents() -> Res<Vec<&'static Agent>> {
    let mut question = String::new();
    for (i, agent) in AGENTS.iter().enumerate() {
        question += &format!("  {}  {}\n", i + 1, agent.name);
    }
    question += "Which agents? Write one or more numbers: ";
    let answer = ask(&question)?;
    let words = answer.split([' ', ',']).filter(|word| !word.is_empty());
    let agents: Option<Vec<_>> = words
        .map(|word| AGENTS.get(word.parse::<usize>().ok()?.checked_sub(1)?))
        .collect();
    match agents {
        Some(agents) if !agents.is_empty() => Ok(agents),
        _ => fail(2, format!("expected numbers from 1 to {}", AGENTS.len())),
    }
}

fn ask_user() -> Res<bool> {
    match ask("For you, in all your projects (u), or only in this folder (p)? ")?.as_str() {
        "u" => Ok(true),
        "p" => Ok(false),
        _ => fail(2, "expected u or p"),
    }
}
