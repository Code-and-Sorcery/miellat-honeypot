use super::*;

#[cfg(target_os = "linux")]
#[test]
fn privilege_errors_are_fatal() {
    assert!(expect_refused(true).is_ok());
    assert!(expect_refused(false).is_err());
    if nix::unistd::getuid().is_root() {
        assert!(drop_privileges(Path::new("/nonexistent")).is_err());
    }
}

#[test]
fn custom_page_is_optional_and_limited() {
    let path = std::env::temp_dir().join(format!("miellat-page-{}.html", std::process::id()));
    let name = path.to_str().unwrap();
    assert_eq!(custom_page(name), None);
    std::fs::write(&path, vec![b'a'; MAX_PAGE as usize]).unwrap();
    assert_eq!(custom_page(name).unwrap().len(), MAX_PAGE as usize);
    std::fs::write(&path, vec![b'a'; MAX_PAGE as usize + 1]).unwrap();
    assert_eq!(custom_page(name), None);
    std::fs::remove_file(&path).unwrap();
}

#[tokio::test]
async fn state_is_saved_regularly() {
    let path = std::env::temp_dir().join(format!("miellat-tick-{}.json", std::process::id()));
    let hub = Arc::new(Hub::new(&Options::default(), path.clone()).unwrap());
    // Written once at the start: only the regular copy matters here.
    std::fs::remove_file(&path).unwrap();
    let task = tokio::spawn(maintain(hub, Duration::from_millis(5)));
    while !path.exists() {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    task.abort();
    std::fs::remove_file(&path).unwrap();
}
