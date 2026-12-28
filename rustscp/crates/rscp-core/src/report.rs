//! What has become of the single items of a transfer or a synchronization.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ItemAction {
    Upload,
    Download,
    MkDirRemote,
    MkDirLocal,
    DeleteRemote,
    DeleteLocal,
    SetTimeRemote,
    SetTimeLocal,
}

/// Comes for every item that was done or that has failed. Items that were skipped have none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ItemReport {
    pub action: ItemAction,
    /// The source of a transfer, or what was created, changed or deleted.
    pub path: String,
    /// Where a transfer has written to.
    pub target: Option<String>,
    /// How many bytes were transferred, or the reason why it has failed.
    pub result: Result<u64, String>,
}
