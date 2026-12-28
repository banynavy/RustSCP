//! Sessions that the transfer queue opens for its own, so that the panel can be used meanwhile.

use crate::error::{CoreError, CoreResult};
use crate::fs::{RemoteFileSystem, RepeatPolicy};
use crate::queue::SessionNoticeFn;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::Duration;
use tokio::runtime::Handle;
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tracing::warn;

/// How long a session is kept for the next item.
const IDLE_LIMIT: Duration = Duration::from_secs(60);

/// Pause before another login when there was no connection. It doubles each time.
const FIRST_PAUSE: Duration = Duration::from_secs(60);
const LONGEST_PAUSE: Duration = Duration::from_secs(600);

/// How long servers may take to say goodbye.
const CLOSE_LIMIT: Duration = Duration::from_secs(3);

type Session = Arc<dyn RemoteFileSystem>;

#[derive(Default)]
struct State {
    /// The session that the others stand in for. A queue has only one.
    main: Option<Weak<dyn RemoteFileSystem>>,
    /// Since when nobody needs them, the longest first.
    idle: Vec<(Session, Instant)>,
    lent: Vec<Session>,
    /// Never two at once, so that a server that refuses another session is asked only once.
    is_opening: bool,
    /// The server has refused to have more than this many.
    most: Option<usize>,
    /// There was no connection, so none is tried before this.
    retry_at: Option<Instant>,
    /// How many times in a row there was no connection.
    failures: u32,
    /// Why the last login has failed.
    refusal: String,
    is_told: bool,
    closed: bool,
    closing: Vec<JoinHandle<()>>,
}

impl State {
    fn count(&self) -> usize {
        self.idle.len() + self.lent.len()
    }

    /// None could be opened, or restored. A login that was refused is not repeated, because servers
    /// block addresses with too many of them. Neither is one that needs an answer of the user.
    fn remember_refusal(&mut self, error: &CoreError) {
        self.refusal = error.to_string();
        if is_login_refused(error) || matches!(error, CoreError::Cancelled) {
            self.most = Some(self.count());
        } else if self.retry_at.is_none_or(|time| time <= Instant::now()) {
            // Sessions that are lost at the same time count only once.
            let pause = FIRST_PAUSE * (1 << self.failures.min(4));
            self.retry_at = Some(Instant::now() + pause.min(LONGEST_PAUSE));
            self.failures += 1;
        }
    }

    /// `false` if `close_all` did not wait for it.
    fn take_back(&mut self, session: &Session) -> bool {
        let position = self.lent.iter().position(|lent| Arc::ptr_eq(lent, session));
        if let Some(position) = position {
            self.lent.swap_remove(position);
        }
        position.is_some()
    }

    /// Without a runtime the connection is only dropped.
    fn close(&mut self, session: Session) {
        self.closing.retain(|task| !task.is_finished());
        if let Ok(runtime) = Handle::try_current() {
            self.closing.push(runtime.spawn(async move {
                let _ = tokio::time::timeout(CLOSE_LIMIT, session.close()).await;
            }));
        }
    }
}

enum Step {
    Use(Session),
    Open,
    /// Another session is not needed, or cannot be had. The user may have to be told why.
    UseMain(Option<String>),
    /// Until a session is free, but not after this.
    Wait(Option<Instant>),
}

/// Sessions of one queue.
#[derive(Default)]
pub(crate) struct TransferSessions {
    state: Mutex<State>,
    /// A session was given back or given up, or an attempt to open one has ended.
    freed: Notify,
    notice: Mutex<Option<SessionNoticeFn>>,
}

impl TransferSessions {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn set_notice(&self, notice: Option<SessionNoticeFn>) {
        *self.notice.lock().unwrap_or_else(PoisonError::into_inner) = notice;
    }

    /// Session for one item. It is `main` itself when that can do more things at once, and when the
    /// server does not allow any other session.
    pub async fn lease(
        self: &Arc<Self>,
        main: &Session,
        cancel: &CancellationToken,
    ) -> CoreResult<Lease> {
        loop {
            let freed = self.freed.notified();
            tokio::pin!(freed);
            // Before looking what there is, so that nothing given back after that is missed.
            freed.as_mut().enable();
            let until = match self.next_step(main)? {
                Step::Use(session) => return Ok(self.lend(session)),
                Step::UseMain(refusal) => {
                    self.tell(refusal);
                    return Ok(Lease::of_main(main));
                }
                Step::Open => {
                    let _opening = Opening(self);
                    let opened = tokio::select! {
                        biased;
                        _ = cancel.cancelled() => return Err(CoreError::Cancelled),
                        opened = main.open_separate() => opened,
                    };
                    match opened {
                        Ok(Some(session)) => {
                            self.add(&session)?;
                            return Ok(self.lend(session));
                        }
                        Ok(None) => return Ok(Lease::of_main(main)),
                        Err(error) => {
                            warn!(%error, "Cannot open another session for background transfers");
                            self.state().remember_refusal(&error);
                        }
                    }
                    continue;
                }
                Step::Wait(until) => until,
            };
            let time_is_up = async {
                match until {
                    Some(until) => tokio::time::sleep_until(until).await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                biased;
                _ = cancel.cancelled() => return Err(CoreError::Cancelled),
                _ = freed => {}
                _ = time_is_up => {}
            }
        }
    }

    fn next_step(&self, main: &Session) -> CoreResult<Step> {
        let mut state = self.state();
        if state.closed {
            return Err(CoreError::Cancelled);
        }
        let main = Arc::downgrade(main);
        if !Weak::ptr_eq(state.main.get_or_insert_with(|| main.clone()), &main) {
            return Ok(Step::UseMain(None));
        }
        if let Some((session, _)) = state.idle.pop() {
            state.lent.push(Arc::clone(&session));
            return Ok(Step::Use(session));
        }
        if state.is_opening {
            return Ok(Step::Wait(None));
        }
        let is_allowed = state.most.is_none_or(|most| state.count() < most);
        if is_allowed && state.retry_at.is_none_or(|time| time <= Instant::now()) {
            state.is_opening = true;
            return Ok(Step::Open);
        }
        if !state.lent.is_empty() {
            return Ok(Step::Wait(state.retry_at.filter(|_| is_allowed)));
        }
        let is_told = std::mem::replace(&mut state.is_told, true);
        Ok(Step::UseMain((!is_told).then(|| state.refusal.clone())))
    }

    fn lend(self: &Arc<Self>, session: Session) -> Lease {
        Lease {
            session,
            owner: Some(Arc::clone(self)),
        }
    }

    /// Takes over a session that was opened for an item.
    fn add(&self, session: &Session) -> CoreResult<()> {
        let mut state = self.state();
        if state.closed {
            state.close(Arc::clone(session));
            return Err(CoreError::Cancelled);
        }
        (state.retry_at, state.failures) = (None, 0);
        state.lent.push(Arc::clone(session));
        Ok(())
    }

    fn tell(&self, refusal: Option<String>) {
        let notice = self.notice.lock().unwrap_or_else(PoisonError::into_inner).clone();
        if let (Some(refusal), Some(notice)) = (refusal, notice) {
            notice(format!(
                "Background transfers share the connection of the file panel, which may have to \
                 wait for them, because no other one could be opened: {refusal}"
            ));
        }
    }

    /// Waits until a session was not needed for some time, and closes it. Servers count it.
    pub async fn close_unneeded(&self) {
        let oldest = self.state().idle.first().map(|(_, since)| *since);
        let Some(oldest) = oldest else {
            return std::future::pending().await;
        };
        tokio::time::sleep_until(oldest + IDLE_LIMIT).await;
        self.close_idle_since(oldest);
    }

    fn close_idle_since(&self, last: Instant) {
        let mut state = self.state();
        let count = state.idle.partition_point(|(_, since)| *since <= last);
        let unneeded: Vec<_> = state.idle.drain(..count).collect();
        for (session, _) in unneeded {
            state.close(session);
        }
    }

    /// Lends no more sessions. Those that are lent are closed when they are given back.
    pub fn close(&self) {
        let mut state = self.state();
        state.closed = true;
        for (session, _) in std::mem::take(&mut state.idle) {
            state.close(session);
        }
        drop(state);
        self.freed.notify_waiters();
    }

    /// [`close`](Self::close), also of those that are still lent, and waits for it for a moment.
    pub async fn close_all(&self) {
        self.close();
        let closing = {
            let mut state = self.state();
            for session in std::mem::take(&mut state.lent) {
                state.close(session);
            }
            std::mem::take(&mut state.closing)
        };
        let _ = tokio::time::timeout(CLOSE_LIMIT, futures::future::join_all(closing)).await;
    }
}

/// Whether another login would be refused as well. Many servers answer this way also when there are
/// too many sessions.
fn is_login_refused(error: &CoreError) -> bool {
    matches!(error, CoreError::AuthFailed(_) | CoreError::HostKeyMismatch { .. })
}

/// Also when the attempt is dropped halfway.
struct Opening<'a>(&'a TransferSessions);

impl Drop for Opening<'_> {
    fn drop(&mut self) {
        self.0.state().is_opening = false;
        self.0.freed.notify_waiters();
    }
}

/// Session that an item uses. It is given back when this is dropped.
pub(crate) struct Lease {
    session: Session,
    /// `None` for the session of the panel.
    owner: Option<Arc<TransferSessions>>,
}

impl Lease {
    fn of_main(main: &Session) -> Self {
        Self {
            session: Arc::clone(main),
            owner: None,
        }
    }

    pub fn session(&self) -> &Session {
        &self.session
    }

    /// Closes the session if the item has failed because it was lost and could not be restored, so
    /// that the next item does not get it. Returns whether the server has refused it. Then this
    /// item can go on over another one. Without any connection it has waited long enough already.
    pub fn give_up_if_lost(&mut self, error: &CoreError) -> bool {
        let is_lost = matches!(error, CoreError::ConnectionLost(_));
        let is_refused = is_login_refused(error)
            || (is_lost && self.session.repeat_policy() == RepeatPolicy::Elsewhere);
        if !is_lost && !is_refused {
            return false;
        }
        let Some(owner) = self.owner.take() else {
            return false;
        };
        warn!(%error, "A lost session of background transfers cannot be opened again");
        let mut state = owner.state();
        if state.take_back(&self.session) {
            state.close(Arc::clone(&self.session));
        }
        state.remember_refusal(error);
        drop(state);
        owner.freed.notify_waiters();
        is_refused
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        let Some(owner) = self.owner.take() else {
            return;
        };
        let mut state = owner.state();
        if state.take_back(&self.session) {
            let session = Arc::clone(&self.session);
            if state.closed {
                state.close(session);
            } else {
                state.idle.push((session, Instant::now()));
            }
        }
        drop(state);
        owner.freed.notify_waiters();
    }
}

/// Server whose sessions can be watched and controlled.
#[cfg(test)]
pub(crate) mod host {
    use super::*;
    use crate::fs::mem::MemFs;
    use crate::reconnect::{FsFactory, ReconnectingFileSystem};
    use crate::transfer::hooked::HookedFs;
    use futures::future::BoxFuture;
    use std::sync::atomic::{AtomicUsize, Ordering};

    type Log = Arc<Mutex<Vec<(usize, &'static str, String)>>>;

    pub(crate) struct Host {
        pub server: Arc<MemFs>,
        /// Session of the panel, with the number 0.
        pub main: Session,
        logins: Arc<AtomicUsize>,
        log: Log,
    }

    impl Host {
        /// `hook` gets the number of the session, the operation and its path. There is no session
        /// when it fails for the operation `login`.
        pub fn new(
            hook: impl Fn(usize, &'static str, &str) -> BoxFuture<'static, CoreResult<()>>
                + Send
                + Sync
                + 'static,
        ) -> Self {
            let (server, hook) = (Arc::new(MemFs::new()), Arc::new(hook));
            let (logins, log) = (Arc::<AtomicUsize>::default(), Log::default());
            let connect = {
                let (server, hook, log) = (Arc::clone(&server), Arc::clone(&hook), Arc::clone(&log));
                move |number: usize| -> Session {
                    let (hook, log) = (Arc::clone(&hook), Arc::clone(&log));
                    let mut fs = HookedFs::new(move |operation, path| {
                        log.lock().unwrap().push((number, operation, path.to_string()));
                        hook(number, operation, path)
                    });
                    fs.fs = server.connection();
                    Arc::new(fs)
                }
            };
            let main = ReconnectingFileSystem::from_existing(
                connect(0),
                Arc::new(|| panic!("the panel was connected again")),
            );
            let (count, connect) = (Arc::clone(&logins), Arc::new(connect));
            let factory: FsFactory = Arc::new(move || {
                let number = count.fetch_add(1, Ordering::SeqCst) + 1;
                let (login, connect) = (hook(number, "login", ""), Arc::clone(&connect));
                Box::pin(async move {
                    login.await?;
                    Ok(connect(number))
                })
            });
            Self {
                server,
                main: Arc::new(main.with_separate_sessions(factory)),
                logins,
                log,
            }
        }

        /// How many times another session was asked for.
        pub fn logins(&self) -> usize {
            self.logins.load(Ordering::SeqCst)
        }

        /// Numbers of the sessions that have begun this operation, in ascending order.
        pub fn sessions_with(&self, operation: &str) -> Vec<usize> {
            let log = self.log.lock().unwrap();
            let mut numbers: Vec<_> =
                log.iter().filter(|(_, o, _)| *o == operation).map(|(n, _, _)| *n).collect();
            numbers.sort_unstable();
            numbers
        }

        pub fn is_main_used(&self) -> bool {
            self.log.lock().unwrap().iter().any(|(number, _, _)| *number == 0)
        }

        pub fn has_begun(&self, operation: &str, path: &str) -> bool {
            self.log.lock().unwrap().iter().any(|(_, o, p)| *o == operation && p == path)
        }
    }

    pub(crate) fn ready(result: CoreResult<()>) -> BoxFuture<'static, CoreResult<()>> {
        Box::pin(std::future::ready(result))
    }
}

#[cfg(test)]
mod tests {
    use super::host::{ready, Host};
    use super::*;

    const LIMIT: Duration = Duration::from_secs(20);

    async fn lease(sessions: &Arc<TransferSessions>, host: &Host) -> Lease {
        let cancel = CancellationToken::new();
        let lease = sessions.lease(&host.main, &cancel);
        tokio::time::timeout(LIMIT, lease).await.expect("in time").unwrap()
    }

    fn is_main(lease: &Lease, host: &Host) -> bool {
        Arc::ptr_eq(lease.session(), &host.main)
    }

    async fn closed(sessions: &TransferSessions) {
        let closing = std::mem::take(&mut sessions.state().closing);
        futures::future::join_all(closing).await;
    }

    #[tokio::test]
    async fn session_is_used_again_until_nobody_needs_it() {
        let host = Host::new(|_, _, _| ready(Ok(())));
        let sessions = Arc::new(TransferSessions::default());
        let first = lease(&sessions, &host).await;
        let second = lease(&sessions, &host).await;
        assert!(!is_main(&first, &host) && !Arc::ptr_eq(first.session(), second.session()));
        drop(second);
        drop(lease(&sessions, &host).await);
        assert_eq!(host.logins(), 2);

        // Only the one that is not lent.
        sessions.close_idle_since(Instant::now());
        closed(&sessions).await;
        assert_eq!(host.sessions_with("close"), [2]);
        drop(first);
        drop(lease(&sessions, &host).await);
        assert_eq!(host.logins(), 2);
    }

    #[tokio::test]
    async fn refused_login_limits_the_number_of_sessions() {
        let host = Host::new(|number, operation, _| {
            ready(match (operation, number) {
                ("login", 2) => Err(CoreError::AuthFailed("too many connections".into())),
                _ => Ok(()),
            })
        });
        let sessions = Arc::new(TransferSessions::default());
        let first = lease(&sessions, &host).await;
        let cancel = CancellationToken::new();
        {
            let waiting = sessions.lease(&host.main, &cancel);
            tokio::pin!(waiting);
            assert!(futures::poll!(&mut waiting).is_pending());
            assert_eq!(host.logins(), 2);
            drop(first);
            let second = tokio::time::timeout(LIMIT, waiting).await.expect("in time").unwrap();
            assert!(!is_main(&second, &host));
        }
        assert_eq!(host.logins(), 2);

        // One is still allowed after the last one was closed.
        sessions.close_idle_since(Instant::now());
        assert!(!is_main(&lease(&sessions, &host).await, &host));
        assert_eq!(host.logins(), 3);
    }

    #[tokio::test]
    async fn login_without_a_connection_is_tried_again_later() {
        let host = Host::new(|number, operation, _| {
            ready(match (operation, number) {
                ("login", 1 | 2) => Err(CoreError::ConnectionLost("no route".into())),
                _ => Ok(()),
            })
        });
        let sessions = Arc::new(TransferSessions::default());
        let mut pauses = Vec::new();
        for login in 1..=2 {
            let before = Instant::now();
            assert!(is_main(&lease(&sessions, &host).await, &host));
            assert!(is_main(&lease(&sessions, &host).await, &host));
            assert_eq!(host.logins(), login);
            let mut state = sessions.state();
            pauses.push(state.retry_at.unwrap() - before);
            state.retry_at = Some(before);
        }
        assert!(pauses[0] >= FIRST_PAUSE && pauses[1] >= FIRST_PAUSE * 2, "{pauses:?}");
        let separate = lease(&sessions, &host).await;
        assert!(!is_main(&separate, &host));
        let state = sessions.state();
        assert!(state.retry_at.is_none() && state.failures == 0);
    }

    #[tokio::test]
    async fn lost_sessions_are_not_lent_again() {
        let host = Host::new(|_, _, _| ready(Ok(())));
        let sessions = Arc::new(TransferSessions::default());
        let mut good = lease(&sessions, &host).await;
        let mut lost = [lease(&sessions, &host).await, lease(&sessions, &host).await];
        assert!(!good.give_up_if_lost(&CoreError::PermissionDenied("/a".into())));
        let before = Instant::now();
        for lease in &mut lost {
            assert!(!lease.give_up_if_lost(&CoreError::ConnectionLost("no route".into())));
        }
        {
            let state = sessions.state();
            assert_eq!((state.count(), state.failures), (1, 1));
            assert!(state.retry_at.unwrap() - before < FIRST_PAUSE * 2);
        }
        closed(&sessions).await;
        assert_eq!(host.sessions_with("close"), [2, 3]);
        drop((good, lost));

        // The next one gets what is left, and then there is only that of the panel.
        let mut last = lease(&sessions, &host).await;
        assert!(!is_main(&last, &host));
        assert!(last.give_up_if_lost(&CoreError::AuthFailed("too many connections".into())));
        assert!(is_main(&lease(&sessions, &host).await, &host));
        assert_eq!(host.logins(), 3);
    }

    #[tokio::test]
    async fn closing_does_not_wait_for_what_is_lent() {
        let host = Host::new(|_, _, _| ready(Ok(())));
        let sessions = Arc::new(TransferSessions::default());
        let (lent, given_back) = (lease(&sessions, &host).await, lease(&sessions, &host).await);
        drop(given_back);
        sessions.close_all().await;
        assert_eq!(host.sessions_with("close"), [1, 2]);
        drop(lent);
        closed(&sessions).await;
        assert_eq!(host.sessions_with("close"), [1, 2]);
        let result = sessions.lease(&host.main, &CancellationToken::new()).await;
        assert!(matches!(result.map(|_| ()), Err(CoreError::Cancelled)));
        assert_eq!(host.logins(), 2);

        // Without `close_all`, when it is given back.
        let sessions = Arc::new(TransferSessions::default());
        let lent = lease(&sessions, &host).await;
        sessions.close();
        closed(&sessions).await;
        assert_eq!(host.sessions_with("close"), [1, 2]);
        drop(lent);
        closed(&sessions).await;
        assert_eq!(host.sessions_with("close"), [1, 2, 3]);
    }

    #[tokio::test]
    async fn other_sessions_do_not_get_those_of_the_first_one() {
        let (host, other) = (
            Host::new(|_, _, _| ready(Ok(()))),
            Host::new(|_, _, _| ready(Ok(()))),
        );
        let sessions = Arc::new(TransferSessions::default());
        drop(lease(&sessions, &host).await);
        assert!(is_main(&lease(&sessions, &other).await, &other));
    }
}
