//! Job sources (07 §7.8, D164): where the Stratum server takes its templates from and where it
//! hands the hashes that meet a template's target. The daemon upstream
//! ([`crate::upstream::Upstream`], solo mining) is one source; a P2Pool node is another (its
//! templates carry the share target, and every hash that meets it is a share).

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use crate::job::Template;
use crate::upstream::TemplateRx;

/// A boxed `Send` future.
pub type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send + 'static>>;

/// A source of jobs for the Stratum server.
pub trait JobSource: Send + Sync + std::fmt::Debug + 'static {
    /// Receiver of template changes (a new job is pushed to every miner on each change).
    fn subscribe(&self) -> TemplateRx;

    /// The current template, if any.
    fn current(&self) -> Option<Arc<Template>>;

    /// Ask for a new template now (extra nonces exhausted, or after a found hash).
    fn refresh(&self);

    /// A hash whose proof-of-work value `pow` meets `template.target`: `blob` is the solved
    /// header. Returns the outcome for the log (e.g. `new-tip`, `share`).
    fn found(
        &self,
        template: Arc<Template>,
        blob: Vec<u8>,
        pow: [u8; 32],
    ) -> BoxFuture<Result<String, String>>;

    /// Whether jobs on `template` are stale (their hashes are refused as "Block expired").
    /// Default: the current template builds on another main block.
    fn is_stale(&self, template: &Template) -> bool {
        self.current().is_none_or(|c| c.prev_id != template.prev_id)
    }
}
