use std::time::Duration;

use super::{DOWNLOAD_MAX_ATTEMPTS, DOWNLOAD_RETRY_BACKOFFS, UpdateFailure};

/// Returns the backoff duration to sleep before retrying after a failed download attempt.
/// Retries ONLY transient [`UpdateFailure::Network`] errors, up to [`DOWNLOAD_MAX_ATTEMPTS`].
pub(super) fn next_download_retry_delay(
    failure: &UpdateFailure,
    failed_attempt_idx: usize,
) -> Option<Duration> {
    if !matches!(failure, UpdateFailure::Network) {
        return None;
    }
    if failed_attempt_idx + 1 >= DOWNLOAD_MAX_ATTEMPTS {
        return None;
    }
    Some(
        DOWNLOAD_RETRY_BACKOFFS
            .get(failed_attempt_idx)
            .copied()
            .unwrap_or(Duration::from_millis(1500)),
    )
}

/// Runs a download closure with bounded retries on [`UpdateFailure::Network`] only.
/// Non-network failures (`Signature`, `NoRelease`, `Install`, `InstallRestored`) return immediately.
#[cfg(test)]
pub(super) async fn download_with_retries<T, F, Fut, S, SFut>(
    mut attempt_fn: F,
    mut sleep_fn: S,
) -> Result<T, UpdateFailure>
where
    F: FnMut(usize) -> Fut,
    Fut: std::future::Future<Output = Result<T, UpdateFailure>>,
    S: FnMut(Duration) -> SFut,
    SFut: std::future::Future<Output = ()>,
{
    let mut attempt = 0usize;
    loop {
        match attempt_fn(attempt).await {
            Ok(value) => return Ok(value),
            Err(failure) => {
                let Some(delay) = next_download_retry_delay(&failure, attempt) else {
                    return Err(failure);
                };
                attempt += 1;
                sleep_fn(delay).await;
            }
        }
    }
}
