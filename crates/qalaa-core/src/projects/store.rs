//! Persistence for projects, environments and the place of each app. All queries use
//! placeholders; names are checked by `projects::valid_name` before they get here and again
//! by the table constraints.

use sqlx::PgPool;
use uuid::Uuid;

use crate::projects::{DEFAULT_ENVIRONMENTS, Place};

#[derive(Debug, Clone)]
pub struct Project {
    pub id: Uuid,
    pub name: String,
}

#[derive(Debug, Clone)]
pub struct Environment {
    pub id: Uuid,
    pub project_id: Uuid,
    pub name: String,
}

/// One app inside a project.
#[derive(Debug, Clone)]
pub struct Member {
    pub app_id: Uuid,
    pub app_name: String,
    /// The name the app has inside the project; the app name when none was set.
    pub component: String,
    pub environment_id: Uuid,
    pub server_name: String,
    pub digest: String,
    pub running: bool,
}

/// The place of one app, with the names for a page.
#[derive(Debug, Clone)]
pub struct Placement {
    pub place: Place,
    pub project_name: String,
    pub environment_name: String,
    pub component: String,
}

/// The app of one component in one environment.
#[derive(Debug, Clone)]
pub struct TwinRow {
    pub app_id: Uuid,
    pub app_name: String,
    pub repo: String,
    pub digest: String,
    pub running: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Created {
    Created,
    Duplicate,
    NoProject,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Assigned {
    Done,
    /// Another app of this component is already in that environment.
    Duplicate,
    NoEnvironment,
    NoApp,
}

fn unique(e: &sqlx::Error) -> bool {
    e.as_database_error()
        .is_some_and(|d| d.is_unique_violation())
}

fn foreign(e: &sqlx::Error) -> bool {
    e.as_database_error()
        .is_some_and(|d| d.is_foreign_key_violation())
}

pub async fn list_projects(pool: &PgPool) -> Result<Vec<Project>, sqlx::Error> {
    let rows: Vec<(Uuid, String)> = sqlx::query_as("SELECT id, name FROM projects ORDER BY name")
        .fetch_all(pool)
        .await?;
    Ok(rows
        .into_iter()
        .map(|(id, name)| Project { id, name })
        .collect())
}

pub async fn get_project(pool: &PgPool, id: Uuid) -> Result<Option<Project>, sqlx::Error> {
    let row: Option<(Uuid, String)> = sqlx::query_as("SELECT id, name FROM projects WHERE id = $1")
        .bind(id)
        .fetch_optional(pool)
        .await?;
    Ok(row.map(|(id, name)| Project { id, name }))
}

/// How many apps each project holds, for the list page.
pub async fn app_counts(pool: &PgPool) -> Result<Vec<(Uuid, i64)>, sqlx::Error> {
    sqlx::query_as(
        "SELECT e.project_id, count(*) FROM apps a
           JOIN project_environments e ON e.id = a.environment_id
          GROUP BY e.project_id",
    )
    .fetch_all(pool)
    .await
}

pub async fn list_environments(
    pool: &PgPool,
    project: Uuid,
) -> Result<Vec<Environment>, sqlx::Error> {
    let rows: Vec<(Uuid, Uuid, String)> = sqlx::query_as(
        "SELECT id, project_id, name FROM project_environments
          WHERE project_id = $1 ORDER BY created_at, name",
    )
    .bind(project)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(id, project_id, name)| Environment {
            id,
            project_id,
            name,
        })
        .collect())
}

pub async fn get_environment(pool: &PgPool, id: Uuid) -> Result<Option<Environment>, sqlx::Error> {
    let row: Option<(Uuid, Uuid, String)> =
        sqlx::query_as("SELECT id, project_id, name FROM project_environments WHERE id = $1")
            .bind(id)
            .fetch_optional(pool)
            .await?;
    Ok(row.map(|(id, project_id, name)| Environment {
        id,
        project_id,
        name,
    }))
}

/// A new project with the environments of `DEFAULT_ENVIRONMENTS`, in one transaction.
pub async fn create_project(pool: &PgPool, id: Uuid, name: &str) -> Result<Created, sqlx::Error> {
    let mut tx = pool.begin().await?;
    match sqlx::query("INSERT INTO projects (id, name) VALUES ($1, $2)")
        .bind(id)
        .bind(name)
        .execute(&mut *tx)
        .await
    {
        Ok(_) => {}
        Err(e) if unique(&e) => return Ok(Created::Duplicate),
        Err(e) => return Err(e),
    }
    for env in DEFAULT_ENVIRONMENTS {
        sqlx::query("INSERT INTO project_environments (id, project_id, name) VALUES ($1, $2, $3)")
            .bind(Uuid::new_v4())
            .bind(id)
            .bind(env)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    Ok(Created::Created)
}

pub async fn create_environment(
    pool: &PgPool,
    project: Uuid,
    id: Uuid,
    name: &str,
) -> Result<Created, sqlx::Error> {
    match sqlx::query("INSERT INTO project_environments (id, project_id, name) VALUES ($1, $2, $3)")
        .bind(id)
        .bind(project)
        .bind(name)
        .execute(pool)
        .await
    {
        Ok(_) => Ok(Created::Created),
        Err(e) if unique(&e) => Ok(Created::Duplicate),
        Err(e) if foreign(&e) => Ok(Created::NoProject),
        Err(e) => Err(e),
    }
}

/// Every app of the project, by component and then environment.
pub async fn members(pool: &PgPool, project: Uuid) -> Result<Vec<Member>, sqlx::Error> {
    let rows: Vec<(Uuid, String, String, Uuid, String, String, bool)> = sqlx::query_as(
        "SELECT a.id, a.name, COALESCE(a.component, a.name), a.environment_id, s.name,
                a.pinned_digest, (a.current_container IS NOT NULL)
           FROM apps a
           JOIN servers s ON s.id = a.server_id
           JOIN project_environments e ON e.id = a.environment_id
          WHERE e.project_id = $1
          ORDER BY COALESCE(a.component, a.name), e.created_at, a.name",
    )
    .bind(project)
    .fetch_all(pool)
    .await?;
    Ok(rows
        .into_iter()
        .map(
            |(app_id, app_name, component, environment_id, server_name, digest, running)| Member {
                app_id,
                app_name,
                component,
                environment_id,
                server_name,
                digest,
                running,
            },
        )
        .collect())
}

/// Every app, to offer for assignment (an app can also be moved between environments).
pub async fn list_apps(pool: &PgPool) -> Result<Vec<(Uuid, String)>, sqlx::Error> {
    sqlx::query_as("SELECT id, name FROM apps ORDER BY name")
        .fetch_all(pool)
        .await
}

pub async fn placement(pool: &PgPool, app: Uuid) -> Result<Option<Placement>, sqlx::Error> {
    let row: Option<(Uuid, Uuid, String, String, String)> = sqlx::query_as(
        "SELECT e.project_id, e.id, p.name, e.name, COALESCE(a.component, a.name)
           FROM apps a
           JOIN project_environments e ON e.id = a.environment_id
           JOIN projects p ON p.id = e.project_id
          WHERE a.id = $1",
    )
    .bind(app)
    .fetch_optional(pool)
    .await?;
    Ok(row.map(
        |(project, environment, project_name, environment_name, component)| Placement {
            place: Place {
                project,
                environment,
            },
            project_name,
            environment_name,
            component,
        },
    ))
}

/// The app of `component` in `environment`, if there is one.
pub async fn find_twin(
    pool: &PgPool,
    environment: Uuid,
    component: &str,
) -> Result<Option<TwinRow>, sqlx::Error> {
    let row: Option<(Uuid, String, String, String, bool)> = sqlx::query_as(
        "SELECT id, name, image_repo, pinned_digest, (current_container IS NOT NULL) FROM apps
          WHERE environment_id = $1 AND COALESCE(component, name) = $2",
    )
    .bind(environment)
    .bind(component)
    .fetch_optional(pool)
    .await?;
    Ok(
        row.map(|(app_id, app_name, repo, digest, running)| TwinRow {
            app_id,
            app_name,
            repo,
            digest,
            running,
        }),
    )
}

/// Whether a deployment of the app is waiting or running. A promotion of such an app would
/// copy a digest that may not be the one that ends up serving.
pub async fn deploy_in_flight(pool: &PgPool, app: Uuid) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM deployments
                         WHERE app_id = $1 AND status IN ('pending', 'running'))",
    )
    .bind(app)
    .fetch_one(pool)
    .await
}

/// Puts an app into an environment under a component name (`None` keeps the app name).
pub async fn assign(
    pool: &PgPool,
    app: Uuid,
    environment: Uuid,
    component: Option<&str>,
) -> Result<Assigned, sqlx::Error> {
    match sqlx::query("UPDATE apps SET environment_id = $2, component = $3 WHERE id = $1")
        .bind(app)
        .bind(environment)
        .bind(component)
        .execute(pool)
        .await
    {
        Ok(r) if r.rows_affected() == 1 => Ok(Assigned::Done),
        Ok(_) => Ok(Assigned::NoApp),
        Err(e) if unique(&e) => Ok(Assigned::Duplicate),
        Err(e) if foreign(&e) => Ok(Assigned::NoEnvironment),
        Err(e) => Err(e),
    }
}
