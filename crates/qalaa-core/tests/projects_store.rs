//! Runs against a real Postgres. Set QALAA_TEST_DATABASE_URL and run
//! `cargo test -p qalaa-core -- --ignored`. CI does this with a service container.
//! Each test reads back only the rows it made: the database is shared.

#![allow(clippy::expect_used, clippy::unwrap_used)]

mod common;

use common::{new_app, pool};
use qalaa_core::projects::store::{self as ps, Assigned, Created};
use uuid::Uuid;

const DEFAULT_ENV: &str = "00000000-0000-4000-8000-000000000002";

fn unique_name() -> String {
    format!("p{}", &Uuid::new_v4().simple().to_string()[..12])
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn a_new_app_lands_in_the_default_production_environment() {
    let pool = pool().await;
    let (app, _) = new_app(&pool, &[]).await;
    let place = ps::placement(&pool, app).await.unwrap().unwrap();
    assert_eq!(place.place.environment.to_string(), DEFAULT_ENV);
    assert_eq!(
        (place.project_name.as_str(), place.environment_name.as_str()),
        ("default", "production")
    );
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn a_project_gets_two_environments_and_twins_are_found_by_component() {
    let pool = pool().await;
    let (staging_app, _) = new_app(&pool, &[]).await;
    let (prod_app, _) = new_app(&pool, &[]).await;
    let (other_app, _) = new_app(&pool, &[]).await;
    let project = Uuid::new_v4();
    let name = unique_name();
    assert_eq!(
        ps::create_project(&pool, project, &name).await.unwrap(),
        Created::Created
    );
    assert_eq!(
        ps::create_project(&pool, Uuid::new_v4(), &name)
            .await
            .unwrap(),
        Created::Duplicate
    );
    let envs = ps::list_environments(&pool, project).await.unwrap();
    let names: Vec<&str> = envs.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, ["staging", "production"]);
    let (staging, production) = (envs[0].id, envs[1].id);

    for (app, env) in [(staging_app, staging), (prod_app, production)] {
        let got = ps::assign(&pool, app, env, Some("web")).await.unwrap();
        assert_eq!(got, Assigned::Done);
    }
    // A second app of the same component in the same environment is refused.
    let got = ps::assign(&pool, other_app, production, Some("web"))
        .await
        .unwrap();
    assert_eq!(got, Assigned::Duplicate);
    // An unknown environment and an unknown app are told apart from a clash.
    let got = ps::assign(&pool, other_app, Uuid::new_v4(), None)
        .await
        .unwrap();
    assert_eq!(got, Assigned::NoEnvironment);
    let got = ps::assign(&pool, Uuid::new_v4(), production, None)
        .await
        .unwrap();
    assert_eq!(got, Assigned::NoApp);

    let twin = ps::find_twin(&pool, production, "web")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(twin.app_id, prod_app);
    assert!(
        ps::find_twin(&pool, production, "api")
            .await
            .unwrap()
            .is_none()
    );
    let place = ps::placement(&pool, staging_app).await.unwrap().unwrap();
    assert_eq!(
        (place.place.project, place.component.as_str()),
        (project, "web")
    );
    let members = ps::members(&pool, project).await.unwrap();
    assert_eq!(members.len(), 2);
    assert!(members.iter().all(|m| m.component == "web"));
}

#[tokio::test]
#[ignore = "needs Postgres: QALAA_TEST_DATABASE_URL"]
async fn environment_names_are_unique_inside_a_project() {
    let pool = pool().await;
    let project = Uuid::new_v4();
    ps::create_project(&pool, project, &unique_name())
        .await
        .unwrap();
    let made = ps::create_environment(&pool, project, Uuid::new_v4(), "qa")
        .await
        .unwrap();
    assert_eq!(made, Created::Created);
    let again = ps::create_environment(&pool, project, Uuid::new_v4(), "qa")
        .await
        .unwrap();
    assert_eq!(again, Created::Duplicate);
    let lost = ps::create_environment(&pool, Uuid::new_v4(), Uuid::new_v4(), "qa")
        .await
        .unwrap();
    assert_eq!(lost, Created::NoProject);
}
