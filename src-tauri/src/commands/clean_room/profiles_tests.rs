use super::{create_clean_profile_in, select_clean_profile_in};
use crate::clean_room::CreateCleanProfileInput;
use crate::state::AppState;

#[tokio::test]
async fn select_clean_profile_persists_active_profile_and_rejects_unknown_or_invalid_id() {
    let dir = tempfile::tempdir().unwrap();
    let state_path = dir.path().join("state.json");
    let state = AppState::load_or_default(state_path.clone());

    let p1 = create_clean_profile_in(
        CreateCleanProfileInput {
            label: "Работа NL".to_string(),
            provider: "anthropic".to_string(),
            browser_engine: "chrome".to_string(),
            bound_route_id: None,
        },
        &state,
    )
    .await
    .unwrap();

    let p2 = create_clean_profile_in(
        CreateCleanProfileInput {
            label: "Личный US".to_string(),
            provider: "openai".to_string(),
            browser_engine: "chrome".to_string(),
            bound_route_id: None,
        },
        &state,
    )
    .await
    .unwrap();

    assert_eq!(
        state.get_data().await.clean_room.active_profile_id,
        Some(p2.id.clone())
    );

    select_clean_profile_in(&p1.id, &state).await.unwrap();
    assert_eq!(
        state.get_data().await.clean_room.active_profile_id,
        Some(p1.id.clone())
    );

    let reloaded = AppState::load_or_default(state_path);
    assert_eq!(
        reloaded.get_data().await.clean_room.active_profile_id,
        Some(p1.id.clone())
    );

    let missing_err = select_clean_profile_in("nonexistent-id", &state)
        .await
        .unwrap_err();
    assert!(missing_err.contains("не найден"));
    assert_eq!(
        state.get_data().await.clean_room.active_profile_id,
        Some(p1.id.clone())
    );

    assert!(select_clean_profile_in("../bad", &state).await.is_err());
}

#[tokio::test]
async fn create_clean_profile_rejects_duplicate_labels_case_insensitively() {
    let dir = tempfile::tempdir().unwrap();
    let state = AppState::load_or_default(dir.path().join("state.json"));

    let _ = create_clean_profile_in(
        CreateCleanProfileInput {
            label: "Работа NL".to_string(),
            provider: "anthropic".to_string(),
            browser_engine: "chrome".to_string(),
            bound_route_id: None,
        },
        &state,
    )
    .await
    .unwrap();

    let err = create_clean_profile_in(
        CreateCleanProfileInput {
            label: "  работа nl  ".to_string(),
            provider: "openai".to_string(),
            browser_engine: "chrome".to_string(),
            bound_route_id: None,
        },
        &state,
    )
    .await
    .unwrap_err();
    assert!(err.contains("уже существует"), "{err}");
    assert_eq!(state.get_data().await.clean_room.profiles.len(), 1);
}
