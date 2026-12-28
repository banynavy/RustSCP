//! Whole scripts run against the `local://` protocol, in temporary directories only.

use rscp_core::AcceptAllHostKeyVerifier;
use rscp_script::ScriptEngine;
use rscp_storage::Vault;
use std::path::{Path, PathBuf, MAIN_SEPARATOR};
use std::sync::{Arc, Mutex};

struct Fixture {
    engine: ScriptEngine,
    local: PathBuf,
    remote: PathBuf,
    xml: PathBuf,
    _dir: tempfile::TempDir,
}

impl Fixture {
    /// Engine with an opened session, `local` and `remote` are empty directories.
    async fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let local = dir.path().join("local");
        let remote = dir.path().join("remote");
        let xml = dir.path().join("session.xml");
        std::fs::create_dir_all(&local).unwrap();
        std::fs::create_dir_all(&remote).unwrap();
        let mut engine = ScriptEngine::new(
            Arc::new(AcceptAllHostKeyVerifier),
            None,
            Vault::new_machine_default(),
            Some(xml.clone()),
        );
        engine
            .execute_line(&format!("lcd \"{}{MAIN_SEPARATOR}\"", local.display()))
            .await
            .unwrap();
        engine.open_target(&url(&remote)).await.unwrap();
        Self {
            engine,
            local,
            remote,
            xml,
            _dir: dir,
        }
    }

    async fn ok(&mut self, line: &str) {
        if let Err(e) = self.engine.execute_line(line).await {
            panic!("'{line}' failed: {e}");
        }
    }

    async fn fails(&mut self, line: &str) {
        assert!(self.engine.execute_line(line).await.is_err(), "{line}");
    }

    fn output_has(&self, text: &str) -> bool {
        self.engine.output_lines().iter().any(|l| l.contains(text))
    }
}

fn url(path: &Path) -> String {
    format!("local://{}", path.to_string_lossy().replace('\\', "/"))
}

fn read(path: impl AsRef<Path>) -> String {
    std::fs::read_to_string(path).unwrap()
}

#[tokio::test]
async fn script_transfers_files_and_writes_xml_log() {
    let mut f = Fixture::new().await;
    std::fs::write(f.local.join("deploy.txt"), "hello script!").unwrap();
    f.engine.set_parameters(vec!["sub".into()]);
    let script = r#"
; both kinds of comments
# are skipped
option batch abort
option transfer binary
mkdir %1%
put deploy.txt %1%/
find *.txt
ls %1%/*.txt
get sub/deploy.txt downloaded.txt
rm sub/deploy.txt
exit
echo never printed
"#;
    f.engine.execute_script(script).await.unwrap();

    assert!(f.engine.is_exited());
    assert_eq!(read(f.local.join("downloaded.txt")), "hello script!");
    assert!(f.remote.join("sub").exists() && !f.remote.join("sub/deploy.txt").exists());
    assert!(f.output_has("deploy.txt") && !f.output_has("never printed"));
    let xml = read(&f.xml);
    assert!(xml.contains("xmlns=\"http://winscp.net/schema/session/1.0\""));
    for tag in ["<upload>", "<download>", "<rm>", "<mkdir>", "<ls>"] {
        assert!(xml.contains(tag), "{tag}");
    }
    // These are not in the schema.
    for text in ["<find>", "message=", "nosession", "<failure>"] {
        assert!(!xml.contains(text), "{text}: {xml}");
    }
}

#[tokio::test]
async fn commands_work_with_local_paths() {
    let mut f = Fixture::new().await;
    for name in ["a.txt", "b.txt", "-dash.txt", "it's here.txt"] {
        std::fs::write(f.local.join(name), name).unwrap();
    }
    std::fs::create_dir(f.remote.join("dest")).unwrap();

    f.ok("put *.txt dest/").await;
    f.ok("put -- -dash.txt dest/copy.*").await;
    f.ok("put \"it's here.txt\" dest/quoted.txt").await;
    for name in ["a.txt", "b.txt", "-dash.txt", "copy.txt", "quoted.txt"] {
        assert!(f.remote.join("dest").join(name).exists(), "{name}");
    }

    f.ok(&format!("get dest/*.txt dl{MAIN_SEPARATOR}")).await;
    assert_eq!(read(f.local.join("dl").join("b.txt")), "b.txt");

    // An existing file is never overwritten by mv and cp.
    let (a, b) = (f.remote.join("dest/a.txt"), f.remote.join("dest/b.txt"));
    f.fails("mv dest/a.txt dest/b.txt").await;
    f.fails("cp dest/a.txt dest/b.txt").await;
    f.fails("mv dest/a.txt dest/copy.txt dest/b.txt").await;
    assert_eq!((read(&a), read(&b)), ("a.txt".into(), "b.txt".into()));
    f.ok("mv dest/a.txt dest/b.txt ./").await;
    assert!(!a.exists() && f.remote.join("a.txt").exists());

    f.ok("checksum sha-1 a.txt").await;
    assert!(f.engine.output_lines().last().unwrap().ends_with(" a.txt"));
    f.fails("checksum sha-1 dest").await;
    f.ok("stat a.txt").await;
    f.fails("stat *.txt").await;

    f.ok("rm dest/*").await;
    assert!(f.remote.join("dest").exists() && f.remote.join("a.txt").exists());
    f.ok("rmdir dest").await;
    assert!(!f.remote.join("dest").exists());
}

#[tokio::test]
async fn mistakes_are_reported() {
    let mut f = Fixture::new().await;
    std::fs::write(f.remote.join("a.txt"), "a").unwrap();
    for line in [
        "put -bogus a.txt x/",
        "get -bogus a.txt",
        "get",
        "put",
        "rm",
        "rmdir",
        "call   ",
        "mv a.txt",
        "cd a b",
        "lcd missing",
        "synchronize",
        "synchronize bogus",
        "synchronize remote -criteria=bogus",
        "copyid key.pub",
        "open local:///no/such/directory",
    ] {
        f.fails(line).await;
    }
    f.fails("get does_not_exist.txt").await;
    let xml = f.engine.render_xml_log();
    assert!(xml.contains("does_not_exist.txt") && xml.contains("success=\"false\""));

    // The file listed after the missing one stays, nothing starts before all files are found.
    let script = "option batch continue\nrm missing.txt a.txt\necho after_error";
    assert!(f.engine.execute_script(script).await.is_err());
    let xml = read(&f.xml);
    assert_eq!(xml.matches("<failure>").count(), 1, "{xml}");
    assert!(f.remote.join("a.txt").exists() && f.output_has("after_error"));
}

#[tokio::test]
async fn file_is_not_transferred_onto_itself() {
    let mut f = Fixture::new().await;
    std::fs::write(f.remote.join("a.txt"), "content").unwrap();
    f.ok(&format!("lcd \"{}\"", f.remote.display())).await;
    f.fails("get a.txt").await;
    f.fails("put a.txt").await;
    f.fails("get -delete a.txt").await;
    assert_eq!(read(f.remote.join("a.txt")), "content");
}

#[tokio::test]
async fn opening_keeps_previous_sessions() {
    let mut f = Fixture::new().await;
    let second = f.local.clone();
    f.ok(&format!("open \"{}\"", url(&second))).await;
    assert!(f.output_has("Active session: [2]"));
    std::fs::write(f.remote.join("first.txt"), "1").unwrap();
    f.ok("close").await;
    f.ok("ls first.txt*").await;
    assert!(f.output_has("Active session: [1]") && f.output_has("first.txt"));
}

#[tokio::test]
async fn output_goes_to_the_sink_with_masked_secrets() {
    let mut f = Fixture::new().await;
    let lines = Arc::new(Mutex::new(Vec::new()));
    let sink = lines.clone();
    f.engine
        .set_output_sink(Arc::new(move |line| sink.lock().unwrap().push(line.to_string())));
    let script = "option echo on\noption batch on\nopen nosuch://joe:s3cret@h -password=s3cret";
    assert!(f.engine.execute_script(script).await.is_err());
    let output = lines.lock().unwrap().join("\n");
    assert!(output.contains("open nosuch://joe:***@h -password=***"), "{output}");
    assert!(!output.contains("s3cret"), "{output}");
    assert!(!f.engine.render_xml_log().contains("s3cret"));
}
