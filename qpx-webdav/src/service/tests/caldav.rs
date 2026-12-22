use super::*;

#[test]
fn caldav_validates_objects_and_answers_query_and_free_busy_reports() {
    let (_directory, service) = persistent_service();
    let context = WebDavRequestContext::default();
    let calendar = http::Request::builder()
        .method("MKCALENDAR")
        .uri("/events")
        .body(Vec::new())
        .map(Request::from_http)
        .unwrap();
    assert_eq!(
        service.handle(calendar, &context).unwrap().status(),
        StatusCode::CREATED
    );
    let invalid = http::Request::builder()
        .method("PUT")
        .uri("/events/wrong.ics")
        .header(http::header::CONTENT_TYPE, "application/octet-stream")
        .body(b"invalid".to_vec())
        .map(Request::from_http)
        .unwrap();
    assert_eq!(
        service.handle(invalid, &context).unwrap().status(),
        StatusCode::UNSUPPORTED_MEDIA_TYPE
    );
    let event = b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nDTSTART:20260711T010000Z\r\nDTEND:20260711T020000Z\r\nCATEGORIES:Hands,Feet\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
    let put = http::Request::builder()
        .method("PUT")
        .uri("/events/meeting.ics")
        .header(http::header::CONTENT_TYPE, "text/calendar; charset=utf-8")
        .body(event.to_vec())
        .map(Request::from_http)
        .unwrap();
    assert_eq!(
        service.handle(put, &context).unwrap().status(),
        StatusCode::CREATED
    );
    let query = http::Request::builder()
            .method("REPORT")
            .uri("/events")
            .body(br#"<C:calendar-query xmlns:C="urn:ietf:params:xml:ns:caldav"><C:filter><C:comp-filter name="VCALENDAR"><C:comp-filter name="VEVENT"><C:time-range start="20260711T000000Z" end="20260712T000000Z"/><C:prop-filter name="CATEGORIES"><C:text-match collation="i;octet">hands</C:text-match></C:prop-filter></C:comp-filter></C:comp-filter></C:filter></C:calendar-query>"#.to_vec()).map(Request::from_http)
            .unwrap();
    let response = service.handle(query, &context).unwrap();
    assert_eq!(response.status(), StatusCode::MULTI_STATUS);
    let query_body = String::from_utf8(response.into_head_and_body().1).unwrap();
    assert!(query_body.contains("meeting.ics"), "{query_body}");
    assert!(query_body.contains("C:calendar-data"), "{query_body}");
    assert!(query_body.contains("BEGIN:VCALENDAR"), "{query_body}");
    let free_busy = http::Request::builder()
            .method("REPORT")
            .uri("/events")
            .body(br#"<C:free-busy-query xmlns:C="urn:ietf:params:xml:ns:caldav"><C:time-range start="20260711T000000Z" end="20260712T000000Z"/></C:free-busy-query>"#.to_vec()).map(Request::from_http)
            .unwrap();
    let response = service.handle(free_busy, &context).unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = String::from_utf8(response.into_head_and_body().1).unwrap();
    assert!(body.contains("FREEBUSY:20260711T010000Z/20260711T020000Z"));
}

#[test]
fn caldav_reports_do_not_disclose_unreadable_members() {
    let (_directory, service) = persistent_service();
    let anonymous = WebDavRequestContext::default();
    let alice = subject_context("alice");
    let bob = subject_context("bob");
    let send = |method: &str,
                uri: &str,
                headers: &[(&str, &str)],
                body: Vec<u8>,
                context: &WebDavRequestContext| {
        let mut request = http::Request::builder().method(method).uri(uri);
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        service
            .handle(request.body(body).map(Request::from_http).unwrap(), context)
            .unwrap()
    };
    assert_eq!(
        send("MKCALENDAR", "/events", &[], Vec::new(), &anonymous).status(),
        StatusCode::CREATED
    );
    let event = b"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nBEGIN:VEVENT\r\nDTSTART:20260711T010000Z\r\nDTEND:20260711T020000Z\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
    assert_eq!(
        send(
            "PUT",
            "/events/meeting.ics",
            &[("content-type", "text/calendar; charset=utf-8")],
            event.to_vec(),
            &anonymous
        )
        .status(),
        StatusCode::CREATED
    );
    let acl = br#"<D:acl xmlns:D="DAV:"><D:ace><D:principal><D:href>alice</D:href></D:principal><D:grant><D:privilege><D:read/></D:privilege></D:grant></D:ace></D:acl>"#.to_vec();
    assert_eq!(
        send("ACL", "/events/meeting.ics", &[], acl, &anonymous).status(),
        StatusCode::OK
    );
    assert_eq!(
        send("GET", "/events/meeting.ics", &[], Vec::new(), &bob).status(),
        StatusCode::FORBIDDEN
    );
    let query = br#"<C:calendar-query xmlns:C="urn:ietf:params:xml:ns:caldav"><C:filter><C:comp-filter name="VCALENDAR"><C:comp-filter name="VEVENT"><C:time-range start="20260711T000000Z" end="20260712T000000Z"/></C:comp-filter></C:comp-filter></C:filter></C:calendar-query>"#.to_vec();
    let free_busy = br#"<C:free-busy-query xmlns:C="urn:ietf:params:xml:ns:caldav"><C:time-range start="20260711T000000Z" end="20260712T000000Z"/></C:free-busy-query>"#.to_vec();
    let response = send("REPORT", "/events", &[], query.clone(), &bob);
    assert_eq!(response.status(), StatusCode::MULTI_STATUS);
    let body = String::from_utf8(response.into_head_and_body().1).unwrap();
    assert!(!body.contains("meeting.ics"), "{body}");
    assert!(!body.contains("BEGIN:VCALENDAR"), "{body}");
    let response = send("REPORT", "/events", &[], free_busy.clone(), &bob);
    assert_eq!(response.status(), StatusCode::OK);
    let body = String::from_utf8(response.into_head_and_body().1).unwrap();
    assert!(!body.contains("FREEBUSY:2026"), "{body}");
    // A member the requester may read is still listed.
    let response = send("REPORT", "/events", &[], query, &alice);
    let body = String::from_utf8(response.into_head_and_body().1).unwrap();
    assert!(body.contains("meeting.ics"), "{body}");
    let response = send("REPORT", "/events", &[], free_busy, &alice);
    let body = String::from_utf8(response.into_head_and_body().1).unwrap();
    assert!(
        body.contains("FREEBUSY:20260711T010000Z/20260711T020000Z"),
        "{body}"
    );
}
