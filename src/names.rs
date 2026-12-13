//! Names that appear in user-facing output and in manifests.
//!
//! The command is called `kekkai`, while the manifest format keeps the names
//! of the design document. Every other module takes these names from here.

/// The command name, used in usage text and in error prefixes.
pub const COMMAND: &str = "kekkai";

/// The manifest file name looked up from the current directory upwards.
pub const MANIFEST_FILE: &str = "harness.yaml";

/// The directory that holds the tool's state next to the manifest.
pub const STATE_DIR: &str = ".harness";

/// The prefix of every rule ID, as in `HARNESS-E008`.
pub const RULE_ID_PREFIX: &str = "HARNESS";

/// The only `apiVersion` this version of the tool accepts.
pub const API_VERSION: &str = "harness/v1";

/// The only `kind` a manifest may declare.
pub const MANIFEST_KIND: &str = "AgentEnvironment";
