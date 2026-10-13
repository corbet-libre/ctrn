//! Private JavaScript streams owned by the original Rust Node and Ferry.
use crate::{
    Address, BoxStream, CLOSED, Error, LIMIT, Listener, NETWORK, Network, OnionEndpoint, Scope,
};
use futures::io::{AsyncRead, AsyncWrite};
use js_sys::{Function, Promise, Uint8Array};
use std::{
    cell::RefCell,
    future::Future,
    io,
    pin::Pin,
    task::{Context, Poll},
};
use wasm_bindgen::{JsCast, prelude::*};
use wasm_bindgen_futures::JsFuture;

const CHUNK: usize = 65_536;

#[wasm_bindgen(module = "/browser/rust-streams.js")]
extern "C" {
    #[wasm_bindgen(catch, js_name = start)]
    fn js_start(factory: &Function, scope: &Uint8Array) -> Result<JsValue, JsValue>;
    #[wasm_bindgen(catch, js_name = listen)]
    fn js_listen(backend: &JsValue) -> Result<JsValue, JsValue>;
    #[wasm_bindgen(catch, js_name = dial)]
    fn js_dial(backend: &JsValue, bytes: &Uint8Array) -> Result<JsValue, JsValue>;
    #[wasm_bindgen(catch, js_name = accept)]
    fn js_accept(listener: &JsValue) -> Result<JsValue, JsValue>;
    #[wasm_bindgen(catch, js_name = read)]
    fn js_read(stream: &JsValue, maximum: u32) -> Result<JsValue, JsValue>;
    #[wasm_bindgen(catch, js_name = write)]
    fn js_write(stream: &JsValue, bytes: &Uint8Array) -> Result<JsValue, JsValue>;
    #[wasm_bindgen(js_name = promise)]
    fn js_promise(pending: &JsValue) -> Promise;
    #[wasm_bindgen(catch, js_name = take)]
    fn js_take(pending: &JsValue) -> Result<JsValue, JsValue>;
    #[wasm_bindgen(js_name = cancel)]
    fn js_cancel(pending: &JsValue);
    #[wasm_bindgen(js_name = close)]
    fn js_close(value: &JsValue);
    #[wasm_bindgen(js_name = stop)]
    fn js_stop(value: &JsValue);
    #[wasm_bindgen(js_name = ready)]
    fn js_ready(backend: &JsValue) -> bool;
    #[wasm_bindgen(catch, js_name = address)]
    fn js_address(listener: &JsValue) -> Result<Uint8Array, JsValue>;
}

struct Pending {
    handle: JsValue,
    future: JsFuture,
}
impl Pending {
    fn new(value: Result<JsValue, JsValue>) -> Result<Self, Error> {
        let handle = value.map_err(|_| NETWORK)?;
        Ok(Self {
            future: JsFuture::from(js_promise(&handle)),
            handle,
        })
    }
}
impl Future for Pending {
    type Output = Result<JsValue, Error>;
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        match Pin::new(&mut self.future).poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(_)) => Poll::Ready(js_take(&self.handle).map_err(|_| CLOSED)),
            Poll::Ready(Err(_)) => Poll::Ready(Err(NETWORK)),
        }
    }
}
impl Drop for Pending {
    fn drop(&mut self) {
        js_cancel(&self.handle);
    }
}

#[derive(Default)]
struct Control {
    starting: Option<JsValue>,
    backend: Option<JsValue>,
}

/// Browser platform driver for the original Tor lifecycle and message owners.
/// This is a trusted Rust composition port, never a generated product action.
/// The factory must call the qualified `createTorJsBackend` with the supplied
/// scope, `snowflake: true` and abort signal, plus its private scoped storage and
/// Keys identity capabilities. It must not override these with a gateway.
pub struct BrowserNetwork {
    factory: Function,
    scope: Scope,
    control: RefCell<Control>,
}
impl BrowserNetwork {
    /// Bind a private platform factory to one opaque community-local namespace.
    pub fn new(factory: Function, scope: Scope) -> Self {
        Self {
            factory,
            scope,
            control: RefCell::new(Control::default()),
        }
    }
    fn backend(&self) -> Result<JsValue, Error> {
        let backend = self.control.borrow().backend.clone().ok_or(CLOSED)?;
        if !js_ready(&backend) {
            return Err(NETWORK);
        }
        Ok(backend)
    }
    fn finish_start(&self, identity: &JsValue) -> bool {
        let mut control = self.control.borrow_mut();
        if control.starting.as_ref() != Some(identity) {
            return false;
        }
        control.starting = None;
        true
    }
}
#[crate::async_trait(?Send)]
impl Network for BrowserNetwork {
    async fn start(&self, scope: &Scope) -> Result<(), Error> {
        if scope != &self.scope {
            return Err(CLOSED);
        }
        {
            let control = self.control.borrow();
            if control.starting.is_some() || control.backend.is_some() {
                return Err(NETWORK);
            }
        }
        let pending = Pending::new(js_start(
            &self.factory,
            &Uint8Array::from(scope.0.as_slice()),
        ))?;
        let identity = pending.handle.clone();
        self.control.borrow_mut().starting = Some(identity.clone());
        let backend = match pending.await {
            Ok(value) => value,
            Err(error) => {
                self.finish_start(&identity);
                return Err(error);
            }
        };
        let ready = js_ready(&backend);
        let current = self.finish_start(&identity);
        if !current || !ready {
            js_stop(&backend);
            return Err(NETWORK);
        }
        let mut control = self.control.borrow_mut();
        control.backend = Some(backend);
        Ok(())
    }
    async fn listen(&self) -> Result<Box<dyn Listener>, Error> {
        let value = Pending::new(js_listen(&self.backend()?))?.await?;
        let resource = Resource(value);
        let bytes = js_address(&resource.0).map_err(|_| NETWORK)?.to_vec();
        let address = Address::new(crate::scheme(), bytes)?;
        OnionEndpoint::from_address(&address)?;
        Ok(Box::new(BrowserListener { resource, address }))
    }
    async fn dial(&self, endpoint: &OnionEndpoint) -> Result<BoxStream, Error> {
        let value = Pending::new(js_dial(
            &self.backend()?,
            &Uint8Array::from(endpoint.address().bytes()),
        ))?
        .await?;
        Ok(Box::new(Stream::new(value)))
    }
    fn ready(&self) -> bool {
        self.backend().is_ok()
    }
    fn stop(&self) {
        let previous = std::mem::take(&mut *self.control.borrow_mut());
        if let Some(pending) = previous.starting {
            js_cancel(&pending);
        }
        if let Some(backend) = previous.backend {
            js_stop(&backend);
        }
    }
}
impl Drop for BrowserNetwork {
    fn drop(&mut self) {
        self.stop();
    }
}

struct Resource(JsValue);
impl Drop for Resource {
    fn drop(&mut self) {
        js_close(&self.0);
    }
}
struct BrowserListener {
    resource: Resource,
    address: Address,
}
#[crate::async_trait(?Send)]
impl Listener for BrowserListener {
    fn address(&self) -> &Address {
        &self.address
    }
    async fn accept(&mut self) -> Result<BoxStream, Error> {
        let value = Pending::new(js_accept(&self.resource.0))?.await?;
        Ok(Box::new(Stream::new(value)))
    }
}

struct Read {
    pending: Pending,
    maximum: usize,
}
struct Write {
    pending: Pending,
    bytes: Vec<u8>,
}
struct Stream {
    resource: Resource,
    read: Option<Read>,
    write: Option<Write>,
    buffered: Vec<u8>,
    offset: usize,
    closed: bool,
    eof: bool,
}
impl Stream {
    fn new(value: JsValue) -> Self {
        Self {
            resource: Resource(value),
            read: None,
            write: None,
            buffered: Vec::new(),
            offset: 0,
            closed: false,
            eof: false,
        }
    }
    fn close(&mut self) {
        self.closed = true;
        self.read = None;
        self.write = None;
        self.buffered.clear();
        self.offset = 0;
        js_close(&self.resource.0);
    }
    fn fail<T>(&mut self, error: Error) -> Poll<io::Result<T>> {
        self.close();
        Poll::Ready(Err(error.into()))
    }
}
impl AsyncRead for Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        output: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        if output.is_empty() || self.eof {
            return Poll::Ready(Ok(0));
        }
        if self.closed {
            return Poll::Ready(Err(CLOSED.into()));
        }
        if self.buffered.len() == self.offset {
            self.buffered.clear();
            self.offset = 0;
            if self.read.is_none() {
                let maximum = output.len().min(CHUNK);
                let pending = match Pending::new(js_read(&self.resource.0, maximum as u32)) {
                    Ok(value) => value,
                    Err(error) => return self.fail(error),
                };
                self.read = Some(Read { pending, maximum });
            }
            let read = self.read.as_mut().expect("pending read installed");
            let value = match Pin::new(&mut read.pending).poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => return self.fail(error),
                Poll::Ready(Ok(value)) => value,
            };
            let maximum = read.maximum;
            self.read = None;
            let Ok(bytes) = value.dyn_into::<Uint8Array>() else {
                return self.fail(NETWORK);
            };
            if bytes.length() as usize > maximum {
                return self.fail(LIMIT);
            }
            if bytes.length() == 0 {
                self.eof = true;
                self.close();
                return Poll::Ready(Ok(0));
            }
            self.buffered = bytes.to_vec();
        }
        let count = output.len().min(self.buffered.len() - self.offset);
        output[..count].copy_from_slice(&self.buffered[self.offset..self.offset + count]);
        self.offset += count;
        Poll::Ready(Ok(count))
    }
}
impl AsyncWrite for Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        input: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.closed {
            return Poll::Ready(Err(CLOSED.into()));
        }
        if input.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let bytes = &input[..input.len().min(CHUNK)];
        if let Some(write) = &self.write {
            if write.bytes != bytes {
                return self.fail(CLOSED);
            }
        } else {
            let pending = match Pending::new(js_write(&self.resource.0, &Uint8Array::from(bytes))) {
                Ok(value) => value,
                Err(error) => return self.fail(error),
            };
            self.write = Some(Write {
                pending,
                bytes: bytes.to_vec(),
            });
        }
        let write = self.write.as_mut().expect("pending write installed");
        match Pin::new(&mut write.pending).poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(error)) => self.fail(error),
            Poll::Ready(Ok(_)) => {
                let count = write.bytes.len();
                self.write = None;
                Poll::Ready(Ok(count))
            }
        }
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.closed {
            return Poll::Ready(Err(CLOSED.into()));
        }
        let Some(write) = self.write.as_mut() else {
            return Poll::Ready(Ok(()));
        };
        match Pin::new(&mut write.pending).poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(error)) => self.fail(error),
            Poll::Ready(Ok(_)) => {
                self.write = None;
                Poll::Ready(Ok(()))
            }
        }
    }
    fn poll_close(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.close();
        Poll::Ready(Ok(()))
    }
}
