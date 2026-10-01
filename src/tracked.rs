use crate::{BoxStream, CLOSED, Error, LIMIT};
use futures::{
    future::{AbortHandle, AbortRegistration},
    io::{AsyncRead, AsyncWrite},
    task::AtomicWaker,
};
use std::{
    collections::BTreeMap,
    pin::Pin,
    sync::{Arc, Mutex, Weak, atomic::AtomicBool},
    task::{Context, Poll},
};
#[cfg(all(test, not(target_arch = "wasm32")))]
#[path = "../tests/support/generation.rs"]
mod tests;

pub(crate) struct Generation {
    pub(crate) listening: AtomicBool,
    inner: Mutex<Inner>,
    capacity: usize,
    execution: Mutex<()>,
}
struct Inner {
    closed: bool,
    slots: usize,
    next: u64,
    operations: BTreeMap<u64, AbortHandle>,
    streams: Vec<Weak<Cell>>,
}
impl Generation {
    pub(crate) fn new(capacity: usize) -> Arc<Self> {
        Arc::new(Self {
            listening: AtomicBool::new(false),
            capacity,
            execution: Mutex::new(()),
            inner: Mutex::new(Inner {
                closed: false,
                slots: 0,
                next: 0,
                operations: BTreeMap::new(),
                streams: Vec::new(),
            }),
        })
    }
    pub(crate) fn poll<T>(
        &self,
        operation: Pin<&mut impl std::future::Future<Output = Result<T, Error>>>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<T, Error>> {
        // Serialize a driver's synchronous poll with revocation. Without this,
        // a concurrent stop can be followed by an old poll installing a client.
        let _execution = crate::locking::recover(&self.execution);
        if self.is_closed() {
            return Poll::Ready(Err(CLOSED));
        }
        operation.poll(cx)
    }
    pub(crate) fn is_closed(&self) -> bool {
        crate::locking::recover(&self.inner).closed
    }
    pub(crate) fn permit(self: &Arc<Self>) -> Result<Permit, Error> {
        let mut inner = crate::locking::recover(&self.inner);
        if inner.closed {
            return Err(CLOSED);
        }
        if inner.slots >= self.capacity {
            return Err(LIMIT);
        }
        inner.slots += 1;
        Ok(Permit(self.clone()))
    }
    pub(crate) fn operation(self: &Arc<Self>) -> Result<(Operation, AbortRegistration), Error> {
        let mut inner = crate::locking::recover(&self.inner);
        if inner.closed {
            return Err(CLOSED);
        }
        if inner.operations.len() >= self.capacity + 2 {
            return Err(LIMIT);
        }
        inner.next = inner.next.checked_add(1).ok_or(LIMIT)?;
        let id = inner.next;
        let (handle, registration) = AbortHandle::new_pair();
        inner.operations.insert(id, handle);
        Ok((
            Operation {
                generation: self.clone(),
                id,
            },
            registration,
        ))
    }
    pub(crate) fn track(
        self: &Arc<Self>,
        io: BoxStream,
        permit: Permit,
    ) -> Result<BoxStream, Error> {
        let mut inner = crate::locking::recover(&self.inner);
        if inner.closed {
            return Err(CLOSED);
        }
        let cell = Arc::new(Cell {
            io: Mutex::new(Some(io)),
            read: AtomicWaker::new(),
            write: AtomicWaker::new(),
        });
        inner.streams.retain(|s| s.strong_count() != 0);
        inner.streams.push(Arc::downgrade(&cell));
        Ok(Box::new(Tracked {
            cell,
            _permit: permit,
        }))
    }
    pub(crate) fn close(&self) {
        let _execution = crate::locking::recover(&self.execution);
        let (operations, streams) = {
            let mut inner = crate::locking::recover(&self.inner);
            inner.closed = true;
            (
                std::mem::take(&mut inner.operations),
                std::mem::take(&mut inner.streams),
            )
        };
        for handle in operations.into_values() {
            handle.abort();
        }
        for cell in streams.into_iter().filter_map(|s| s.upgrade()) {
            cell.close();
        }
    }
}
pub(crate) struct Operation {
    generation: Arc<Generation>,
    id: u64,
}
impl Drop for Operation {
    fn drop(&mut self) {
        crate::locking::recover(&self.generation.inner)
            .operations
            .remove(&self.id);
    }
}
pub(crate) struct Permit(Arc<Generation>);
impl Drop for Permit {
    fn drop(&mut self) {
        crate::locking::recover(&self.0.inner).slots -= 1;
    }
}
struct Cell {
    io: Mutex<Option<BoxStream>>,
    read: AtomicWaker,
    write: AtomicWaker,
}
impl Cell {
    fn close(&self) {
        crate::locking::recover(&self.io).take();
        self.read.wake();
        self.write.wake();
    }
}
struct Tracked {
    cell: Arc<Cell>,
    _permit: Permit,
}
impl Drop for Tracked {
    fn drop(&mut self) {
        self.cell.close();
    }
}
impl AsyncRead for Tracked {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<std::io::Result<usize>> {
        self.cell.read.register(cx.waker());
        let mut io = crate::locking::recover(&self.cell.io);
        match io.as_mut() {
            Some(io) => Pin::new(io).poll_read(cx, buf).map_err(|_| CLOSED.into()),
            None => Poll::Ready(Err(CLOSED.into())),
        }
    }
}
impl AsyncWrite for Tracked {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        self.cell.write.register(cx.waker());
        let mut io = crate::locking::recover(&self.cell.io);
        match io.as_mut() {
            Some(io) => Pin::new(io).poll_write(cx, buf).map_err(|_| CLOSED.into()),
            None => Poll::Ready(Err(CLOSED.into())),
        }
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.cell.write.register(cx.waker());
        let mut io = crate::locking::recover(&self.cell.io);
        match io.as_mut() {
            Some(io) => Pin::new(io).poll_flush(cx).map_err(|_| CLOSED.into()),
            None => Poll::Ready(Err(CLOSED.into())),
        }
    }
    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.cell.write.register(cx.waker());
        let mut io = crate::locking::recover(&self.cell.io);
        match io.as_mut() {
            Some(io) => Pin::new(io).poll_close(cx).map_err(|_| CLOSED.into()),
            None => Poll::Ready(Err(CLOSED.into())),
        }
    }
}
