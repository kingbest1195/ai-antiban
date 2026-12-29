use super::*;
use std::cell::RefCell;
use std::rc::Rc;

#[tokio::test]
async fn download_with_retries_succeeds_immediately_without_sleeping() {
    let attempts = Rc::new(RefCell::new(Vec::new()));
    let sleeps = Rc::new(RefCell::new(Vec::new()));
    let a_ref = attempts.clone();
    let s_ref = sleeps.clone();

    let res = download_with_retries(
        |idx| {
            a_ref.borrow_mut().push(idx);
            async { Ok(b"pkg".to_vec()) }
        },
        |d| {
            s_ref.borrow_mut().push(d);
            async {}
        },
    )
    .await;

    assert_eq!(res.unwrap(), b"pkg");
    assert_eq!(*attempts.borrow(), vec![0]);
    assert!(sleeps.borrow().is_empty());
}

#[tokio::test]
async fn download_with_retries_retries_network_errors_with_500ms_and_1500ms_backoff() {
    let attempts = Rc::new(RefCell::new(Vec::new()));
    let sleeps = Rc::new(RefCell::new(Vec::new()));
    let a_ref = attempts.clone();
    let s_ref = sleeps.clone();

    let res = download_with_retries(
        |idx| {
            a_ref.borrow_mut().push(idx);
            async move {
                if idx < 2 {
                    Err(UpdateFailure::Network)
                } else {
                    Ok(b"ok-on-3rd".to_vec())
                }
            }
        },
        |d| {
            s_ref.borrow_mut().push(d);
            async {}
        },
    )
    .await;

    assert_eq!(res.unwrap(), b"ok-on-3rd");
    assert_eq!(*attempts.borrow(), vec![0, 1, 2]);
    assert_eq!(
        *sleeps.borrow(),
        vec![Duration::from_millis(500), Duration::from_millis(1500)]
    );
}

#[tokio::test]
async fn download_with_retries_stops_after_three_network_failures() {
    let attempts = Rc::new(RefCell::new(Vec::new()));
    let sleeps = Rc::new(RefCell::new(Vec::new()));
    let a_ref = attempts.clone();
    let s_ref = sleeps.clone();

    let res: Result<Vec<u8>, UpdateFailure> = download_with_retries(
        |idx| {
            a_ref.borrow_mut().push(idx);
            async { Err(UpdateFailure::Network) }
        },
        |d| {
            s_ref.borrow_mut().push(d);
            async {}
        },
    )
    .await;

    assert_eq!(res, Err(UpdateFailure::Network));
    assert_eq!(*attempts.borrow(), vec![0, 1, 2]);
    assert_eq!(
        *sleeps.borrow(),
        vec![Duration::from_millis(500), Duration::from_millis(1500)]
    );
}

#[tokio::test]
async fn download_with_retries_never_retries_non_network_failures() {
    let non_network_cases = vec![
        UpdateFailure::Signature,
        UpdateFailure::NoRelease,
        UpdateFailure::Install("unpack failed".to_string()),
        UpdateFailure::InstallRestored("unpack failed".to_string()),
    ];
    for expected in non_network_cases {
        let attempts = Rc::new(RefCell::new(0usize));
        let sleeps = Rc::new(RefCell::new(Vec::new()));
        let a_ref = attempts.clone();
        let s_ref = sleeps.clone();
        let err_clone = expected.clone();

        let res: Result<Vec<u8>, UpdateFailure> = download_with_retries(
            |_idx| {
                *a_ref.borrow_mut() += 1;
                let e = err_clone.clone();
                async move { Err(e) }
            },
            |d| {
                s_ref.borrow_mut().push(d);
                async {}
            },
        )
        .await;

        assert_eq!(res, Err(expected.clone()));
        assert_eq!(*attempts.borrow(), 1, "must not retry {expected:?}");
        assert!(
            sleeps.borrow().is_empty(),
            "must not sleep for {expected:?}"
        );
    }
}
