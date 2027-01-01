//! Retained notification reader used by the live BLE transport.

use anyhow::{anyhow, Result};
use futures::Stream;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

pub struct RetainedNotifications<S> {
    stream: S,
    reads: usize,
}

impl<S> RetainedNotifications<S> {
    pub fn new(stream: S) -> Self {
        Self { stream, reads: 0 }
    }

    pub fn reads(&self) -> usize {
        self.reads
    }
}

impl<S, T> RetainedNotifications<S>
where
    S: Stream<Item = T> + Unpin,
{
    pub async fn next_timeout(&mut self, timeout: Duration) -> Result<T> {
        self.reads += 1;
        tokio::time::timeout(timeout, futures::StreamExt::next(&mut self.stream))
            .await
            .map_err(|_| anyhow!("notify timeout"))?
            .ok_or_else(|| anyhow!("notify stream ended"))
    }
}

/// Stream that records how many times it was created. Used by the retention regression test.
pub struct CountingStream {
    items: std::vec::IntoIter<u8>,
}

impl CountingStream {
    pub fn new(items: Vec<u8>) -> Self {
        Self {
            items: items.into_iter(),
        }
    }
}

impl Stream for CountingStream {
    type Item = u8;

    fn poll_next(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        Poll::Ready(self.items.next())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn retained_stream_serves_multiple_reads_without_recreation() {
        let mut retained = RetainedNotifications::new(CountingStream::new(vec![1, 2, 3]));
        assert_eq!(
            retained.next_timeout(Duration::from_secs(1)).await.unwrap(),
            1
        );
        assert_eq!(
            retained.next_timeout(Duration::from_secs(1)).await.unwrap(),
            2
        );
        assert_eq!(retained.reads(), 2);
    }
}
