//! The server half of the directory subsystem: [`DirectoryServer`] — the `GetEpoch` actor
//! over a read-only [`EpochDirectory`], refreshed as reshare generations finalize.

use commonware_codec::{DecodeExt, Encode};
use commonware_cryptography::ed25519::PublicKey;
use commonware_p2p::{Receiver, Recipients, Sender};
use commonware_runtime::Spawner;
use fp_state::management::EpochDirectory;
use futures::channel::mpsc;
use futures::{FutureExt, StreamExt};

use super::ingress::{directory_refresh_channel, DirFrame, FetchedEpoch};
use crate::Suite;

/// Serve `GetEpoch` for an [`EpochDirectory`] that **refreshes as generations advance**: an
/// actor that selects over incoming `(epoch, day)` queries AND a `refresh` feed carrying a
/// re-snapshotted directory. When a reshare finalizes generation `g+1`, the caller pushes the
/// fresh directory through `refresh` (a [`DirectoryRefresher`](super::DirectoryRefresher)),
/// and subsequent `GetEpoch` replies serve the new generation's committee (same `PK_e`,
/// refreshed `Y_i`) — so a storage-less light node that fetches *after* a reshare bootstraps
/// its gateway against the current committee.
///
/// Actor + channels (the `refresh` mpsc), never a shared lock: the server owns the current
/// directory alone and swaps it on a refresh. Runs until the p2p receiver closes. The
/// directory is published mgmt-plane state, so this handler holds no secrets and every peer
/// reads the same record.
pub struct DirectoryServer<S, R> {
    sender: S,
    receiver: R,
    directory: EpochDirectory<Suite>,
    refresh: mpsc::Receiver<EpochDirectory<Suite>>,
}

impl<S, R> DirectoryServer<S, R>
where
    S: Sender<PublicKey = PublicKey>,
    R: Receiver<PublicKey = PublicKey>,
{
    /// Start the refreshing `GetEpoch` server (the production form), owning its spawn: serve
    /// `(epoch, day)` queries from `directory`, swapping in each snapshot pushed through
    /// `refresh`. Detached — the actor runs until the p2p channel closes; when `refresh`
    /// closes, the last snapshot keeps serving.
    pub fn start<E>(
        context: E,
        sender: S,
        receiver: R,
        directory: EpochDirectory<Suite>,
        refresh: mpsc::Receiver<EpochDirectory<Suite>>,
    ) where
        E: Spawner,
    {
        drop(context.child("directory_server").spawn(move |_| {
            Self {
                sender,
                receiver,
                directory,
                refresh,
            }
            .run()
        }));
    }

    /// Serve `GetEpoch` for a (read-only) [`EpochDirectory`]: receive `(epoch, day)`
    /// queries and reply with the canonical epoch record (or an `unknown` frame).
    /// Runs until the receiver closes.
    ///
    /// This is the static-snapshot form of [`Self::start`]: a never-firing refresh feed, so
    /// the initial snapshot is served for the server's lifetime (unchanged behavior).
    ///
    /// Test-support: production servers run [`Self::start`] (fed by the marshal's
    /// directory snapshots); this static-snapshot wrapper is called from tests only.
    pub async fn serve_static(sender: S, receiver: R, directory: EpochDirectory<Suite>) {
        // A never-firing refresh feed: drop the sender so the refresh branch is inert and the
        // initial snapshot is served for the server's lifetime (unchanged behavior).
        let (tx, refresh) = directory_refresh_channel();
        drop(tx);
        Self {
            sender,
            receiver,
            directory,
            refresh,
        }
        .run()
        .await;
    }

    /// The serve loop. The refresh branch is biased first, so a just-finalized generation is
    /// installed before the next query is answered. When `refresh` closes, the last snapshot
    /// keeps serving (the fused stream is then skipped, no busy-loop).
    async fn run(self) {
        let Self {
            mut sender,
            mut receiver,
            mut directory,
            refresh,
        } = self;
        let mut refresh = refresh.fuse();
        loop {
            futures::select_biased! {
                // Prefer installing a freshly-finalized generation before answering the next query.
                newdir = refresh.next() => {
                    if let Some(d) = newdir {
                        directory = d;
                    }
                    // `None` ⇒ the refresh feed closed; keep serving the last snapshot. The fused
                    // stream is then skipped by `select_biased!`, so this branch can't busy-loop.
                }
                msg = receiver.recv().fuse() => {
                    let Ok((from, buf)) = msg else { break };
                    // Only a `Get` frame is answered; a malformed / other frame is simply ignored.
                    let Ok(DirFrame::Get { epoch, day }) = DirFrame::decode(buf.as_ref()) else {
                        continue;
                    };
                    let reply = match directory.get(epoch, day) {
                        Some(info) => DirFrame::Found(Box::new(FetchedEpoch::from_info(&info))).encode(),
                        None => DirFrame::Unknown { epoch }.encode(),
                    };
                    sender.send(Recipients::One(from), reply, false);
                }
            }
        }
    }
}
