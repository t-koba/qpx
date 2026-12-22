//! WebDAV service behaviour tests.

use super::locking::if_header_tokens;
use super::parse::parse_basic_search;
use super::properties::{is_protected_live_property, parse_property_update};
use super::*;
use crate::{
    FileSystemDataStore, PersistentWebDavStore, RedbMetadataStore, WebDavDataStore,
    WebDavMetadataStore,
};
use tempfile::tempdir;

#[cfg(test)]
mod acl;

#[cfg(test)]
mod bindings;

#[cfg(test)]
mod caldav;

#[cfg(test)]
mod copy_move;

#[cfg(test)]
mod lifecycle;

#[cfg(test)]
mod propfind;

#[cfg(test)]
mod versioning;

fn status_sender(
    service: &TestService,
) -> impl Fn(&str, &str, Vec<u8>, &WebDavRequestContext) -> StatusCode + '_ {
    move |method, uri, body, context| {
        service
            .handle(
                http::Request::builder()
                    .method(method)
                    .uri(uri)
                    .body(body)
                    .map(Request::from_http)
                    .unwrap(),
                context,
            )
            .unwrap()
            .status()
    }
}

fn destination_sender<'a>(
    service: &'a TestService,
    method: &'static str,
    depth: Option<&'static str>,
) -> impl Fn(&str, &str, &WebDavRequestContext) -> StatusCode + 'a {
    move |source, destination, context| {
        let mut request = http::Request::builder()
            .method(method)
            .uri(source)
            .header("destination", destination);
        if let Some(depth) = depth {
            request = request.header("depth", depth);
        }
        service
            .handle(
                request.body(Vec::new()).map(Request::from_http).unwrap(),
                context,
            )
            .unwrap()
            .status()
    }
}

fn subject_context(subject: &str) -> WebDavRequestContext {
    WebDavRequestContext {
        subject: Some(subject.to_owned()),
        ..Default::default()
    }
}

type TestService = WebDavService<PersistentWebDavStore<FileSystemDataStore, RedbMetadataStore>>;

fn persistent_service() -> (tempfile::TempDir, TestService) {
    let directory = tempdir().unwrap();
    let data = FileSystemDataStore::open(directory.path().join("data")).unwrap();
    let metadata = RedbMetadataStore::open(directory.path().join("metadata.redb")).unwrap();
    (
        directory,
        WebDavService::new(Arc::new(PersistentWebDavStore::new(data, metadata))),
    )
}
