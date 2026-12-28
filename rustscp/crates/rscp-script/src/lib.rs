pub mod connector;
pub mod console;
pub mod engine;
pub mod url;
pub mod xmllog;

pub use connector::{connect_session, connect_session_with_known_hosts};
pub use console::{console_error_prompt, AnswerLimit};
pub use engine::{
    check_sync_roots, decode_script, describe_failure, describe_item, expand_command,
    mask_command_secrets, split_args, split_switch, sync_end_error, sync_failures, BatchMode,
    ErrorChoice, ErrorPromptFn, OutputSink, ScriptEngine, WatchInterrupt, DEFAULT_RECONNECT_SECS,
};
pub use url::{
    generate_code_snippet, generate_script_snippet, generate_session_url,
    generate_session_url_with_options, mask_session_url, parse_session_url, CodeGenFormat,
    UrlGenOptions,
};
pub use xmllog::XmlSessionLogger;
